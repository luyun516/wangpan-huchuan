"""中国移动云盘 139（Mobile139）客户端（Authorization 令牌登录）。

协议与 OpenList 的 drivers/139（personal_new 路径）对齐：
  * 凭据：Authorization = Base64("pc:账号:令牌")，用户在界面里粘贴整段
  * 每次请求带 mcloud-sign 签名（见 cal_sign；算法与 139cas 的
    yun139/crypto.py 一致，该模块本身又与 OpenList util.go 逐字节对齐）
  * 先调路由策略接口拿到本账号的个人云接入地址，再调 {host}/file/*

上传（personal_new）：
  1. 先流读整文件算 SHA256（两遍读：哈希一遍、上传一遍；源是流式源，
     数据不落盘）
  2. POST {host}/file/create（带前 100 个分片信息）→ 拿 fileId / uploadId /
     各分片预签名上传 URL；exist=true 表示已存在、秒传命中则直接完成
  3. 超过 100 个分片时按每 100 个一批调 POST {host}/file/getUploadUrl 补 URL
  4. 每片 PUT 到预签名 URL（100MB 一片，>30GB 的文件用 512MB 一片）
  5. POST {host}/file/complete 收尾

分片上传用生成器边读边发（8MB 一片从源里取），内存恒定，不会一次
把 100MB 读进内存。

依赖：只用到 requests + 标准库。
"""

import base64
import hashlib
import json
import os
import random
import re
import secrets
import string
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import requests

from ..core import resume as resume_core
from ..core.resume import ResumeExpired

try:
    from ..core.stream_source import StreamReadError, http_range_get
except Exception:  # pragma: no cover
    class StreamReadError(Exception):
        pass

    def http_range_get(session, url, headers, offset, length, timeout=120,
                       err_cls=None):
        raise NotImplementedError


class Mobile139Error(Exception):
    """139 云盘接口错误（已转中文）。"""


class Mobile139AuthExpired(Mobile139Error):
    """令牌失效 / 需要重新获取。"""


ROUTE_POLICY_URL = "https://user-njs.yun.139.com/user/route/qryRoutePolicy"
REFRESH_URL = "https://aas.caiyun.feixin.10086.cn:443/tellin/authTokenRefresh.do"
DEVICE_INFO_WEB = "||9|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||"
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"
PART_SIZE = 100 * 1024 * 1024        # 每片 100MB（Alist 默认）
PART_SIZE_BIG = 512 * 1024 * 1024    # >30GB 的文件用 512MB 一片
BIG_FILE_THRESHOLD = 30 * 1024 * 1024 * 1024
REFRESH_THRESHOLD_DAYS = 7

CN_TZ = timezone(timedelta(hours=8))
_ALPHABET = string.ascii_letters + string.digits


# ---------------- 签名（小片段移植，来源见模块 docstring） ----------------

def _encode_uri_component(s: str) -> str:
    """等价 Go url.QueryEscape + 手工还原（见 139cas yun139/crypto.py）。"""
    r = quote(s, safe="-_.~")
    return (r.replace("+", "%20")
             .replace("%21", "!")
             .replace("%27", "'")
             .replace("%28", "(")
             .replace("%29", ")")
             .replace("%2A", "*"))


def _md5_hex(s: str) -> str:
    return hashlib.md5(s.encode("utf-8")).hexdigest()


def _cal_sign(body: str, ts: str, rand_str: str) -> str:
    """mcloud-sign 第三段：body 编码后按 UTF-8 字节排序 → base64 → 两次 md5。

    等价 Go：strings.Split(s, "") 按 rune 切分、sort.Strings 按 UTF-8 字节
    比较；UTF-8 保持码点顺序，所以按字符的 UTF-8 字节排序与 Go 一致，
    文件名带中文时签名才正确。
    """
    encoded = _encode_uri_component(body)
    ordered = "".join(sorted(encoded, key=lambda ch: ch.encode("utf-8")))
    b64 = base64.b64encode(ordered.encode("utf-8")).decode("utf-8")
    res = _md5_hex(b64) + _md5_hex(ts + ":" + rand_str)
    return _md5_hex(res).upper()


def _compact_json(data) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


def _now_ts() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _random_str(n: int = 16) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(n))


class Mobile139Client:
    """139 云盘客户端。authorization 为整段 Base64（pc:账号:令牌）。"""

    def __init__(self, authorization="", on_token=None, timeout=(10, 30)):
        self.authorization = (authorization or "").strip()
        self.on_token = on_token      # 回调(new_authorization) 供持久化
        self.timeout = timeout
        self.account = ""
        self.personal_host = ""
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": UA})
        self._lock = threading.Lock()

    # ---------- 凭据 ----------

    def _split_authorization(self):
        """把 authorization 拆成 (前缀, 账号, 令牌)。"""
        if not self.authorization:
            raise Mobile139AuthExpired("尚未填写 139 云盘 Authorization：请先粘贴令牌")
        if self.authorization.lower().startswith("basic "):
            raise Mobile139AuthExpired("Authorization 不能带 Basic 前缀，请只填写 Basic 后面那串 Base64")
        try:
            decoded = base64.b64decode(self.authorization, validate=False).decode("utf-8")
        except Exception as e:
            raise Mobile139AuthExpired(f"Authorization 不是合法的 Base64：{e}")
        parts = decoded.split(":")
        if len(parts) < 3:
            raise Mobile139AuthExpired("Authorization 格式不正确，应为 pc:账号:令牌 的 Base64")
        return parts[0], parts[1], ":".join(parts[2:])

    def account_name(self):
        try:
            return self._split_authorization()[1]
        except Mobile139AuthExpired:
            return self.account or ""

    def get_expire_time(self):
        """令牌过期时间（北京时间），无法解析时返回 None。"""
        try:
            _, _, token = self._split_authorization()
            strs = token.split("|")
            if len(strs) < 4:
                return None
            return datetime.fromtimestamp(int(strs[3]) / 1000, CN_TZ)
        except Exception:
            return None

    def refresh_token(self, force=False):
        """续期令牌；返回 True 表示凭据已换新且已写回。

        只有剩余不足 7 天才真正调续期接口（与官方行为一致）；失败不等于
        令牌失效，继续用旧令牌，由调用方如实上报。
        """
        try:
            prefix, account, token = self._split_authorization()
        except Mobile139AuthExpired:
            return False
        self.account = account
        strs = token.split("|")
        if len(strs) < 4:
            return False
        try:
            expiration = int(strs[3])
        except ValueError:
            return False
        remain = expiration - time.time() * 1000
        if not force and remain > 1000 * 60 * 60 * 24 * REFRESH_THRESHOLD_DAYS:
            return False
        if remain < 0:
            raise Mobile139AuthExpired("Authorization 已过期，请重新获取")
        body = ("<root><token>" + token + "</token><account>" + account +
                "</account><clienttype>656</clienttype></root>")
        try:
            resp = self._session.post(
                REFRESH_URL, data=body.encode("utf-8"), timeout=self.timeout,
                headers={"Content-Type": "application/xml"})
            resp.raise_for_status()
            root = ET.fromstring(resp.text)
            if root.findtext("return") != "0":
                return False
            new_token = root.findtext("token")
            if not new_token:
                return False
        except Exception:
            return False
        self.authorization = base64.b64encode(
            f"{prefix}:{account}:{new_token}".encode("utf-8")).decode("utf-8")
        if callable(self.on_token):
            try:
                self.on_token(self.authorization)
            except Exception:
                pass
        return True

    # 139cas 配置只读挂载点（docker-compose.yml 里挂载，供本工具同步令牌）。
    # 139 的令牌与 139cas 共用同一份，且只有 139cas 负责续期：本工具绝不调
    # 续期接口——续期可能立即作废旧令牌，会把 139cas 顶下线。自动刷新对 139
    # 只做两件事：① 139cas 已续期时同步它的新令牌；② 其余时间只校验有效性。
    _CAS_CONFIG_PATH = os.environ.get(
        "MOBILE139_CAS_CONFIG", "/139cas-config/config.json")

    @staticmethod
    def _read_cas_authorization():
        """读 139cas 配置里的 authorization；挂载缺失/读不出返回 None。"""
        try:
            with open(Mobile139Client._CAS_CONFIG_PATH, "r",
                      encoding="utf-8") as f:
                data = json.load(f)
            auth = (data.get("authorization") or "").strip()
            return auth or None
        except Exception:
            return None

    def _probe_valid(self):
        """轻量探测令牌是否仍被服务端接受。

        直接调路由策略接口，不走 init()——init() 会在余量不足 7 天时触发
        续期，而续期是 139cas 的事，本工具不能抢。
        """
        try:
            self._post(ROUTE_POLICY_URL, {
                "userInfo": {
                    "userType": 1,
                    "accountType": 1,
                    "accountName": self.account_name(),
                },
                "modAddrType": 1,
            }, use_new_headers=False)
            return True
        except Exception:
            return False

    def _adopt_authorization(self, new_auth):
        """采用新令牌并回写 store；返回是否真的换了。"""
        new_auth = (new_auth or "").strip()
        if not new_auth or new_auth == self.authorization:
            return False
        self.authorization = new_auth
        self.personal_host = ""
        if callable(self.on_token):
            try:
                self.on_token(self.authorization)
            except Exception:
                pass
        return True

    def refresh_credentials(self):
        """139 令牌自动刷新（自动刷新入口）。

        不调续期接口：令牌与 139cas 共用同一份，续期只由 139cas 做。
        本轮只做：① 139cas 已续期时同步新令牌；② 校验当前令牌有效性。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self.authorization:
            return {"ok": False, "changed": False,
                    "message": "未配置 139 Authorization，无法刷新"}
        cas_auth = self._read_cas_authorization()
        exp = self.get_expire_time()
        now = datetime.now(CN_TZ)
        remain_days = (exp - now).total_seconds() / 86400 if exp else None
        # 余量充足（>7 天）：令牌健康就不用动；只在探测失败时才尝试同步。
        if remain_days is not None and remain_days > REFRESH_THRESHOLD_DAYS:
            if self._probe_valid():
                return {"ok": True, "changed": False,
                        "message": "139 令牌仍有效（续期由 139cas 负责，本工具不同步续期）"}
            if cas_auth and self._adopt_authorization(cas_auth):
                if self._probe_valid():
                    return {"ok": True, "changed": True,
                            "message": "139 令牌已失效，已同步 139cas 的新令牌"}
                return {"ok": False, "changed": True,
                        "message": "已同步 139cas 的令牌，但校验仍失败，请检查 139cas 登录状态"}
            return {"ok": False, "changed": False,
                    "message": "139 令牌校验失败（可能已失效），且未同步到 139cas 的新令牌"}
        # 余量不足 7 天或解析不出：优先同步 139cas 的令牌（它会在这个窗口续期）。
        if cas_auth and self._adopt_authorization(cas_auth):
            if self._probe_valid():
                return {"ok": True, "changed": True,
                        "message": "139 令牌已同步 139cas 的新令牌"}
            return {"ok": False, "changed": True,
                    "message": "已同步 139cas 的令牌，但校验仍失败，请检查 139cas 登录状态"}
        if remain_days is not None and remain_days > 0:
            return {"ok": True, "changed": False,
                    "message": "139 令牌有效期不足 7 天，等 139cas 续期后自动同步（本工具不主动续期，避免与 139cas 抢令牌）"}
        return {"ok": False, "changed": False,
                "message": "139 令牌已过期或无法校验，且未同步到 139cas 的新令牌"}

    # ---------- 请求头 / 底层 POST ----------

    def _client_info(self):
        # 13 = PC 客户端，单文件上限 500GB（9 = Web 端，50GB）
        return "||13|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||dW5kZWZpbmVk||"

    def _headers(self, ts, rand_str, sign):
        return {
            "Accept": "application/json, text/plain, */*",
            "Authorization": "Basic " + self.authorization,
            "Caller": "web",
            "Cms-Device": "default",
            "Mcloud-Channel": "1000101",
            "Mcloud-Client": "10701",
            "Mcloud-Route": "001",
            "Mcloud-Sign": f"{ts},{rand_str},{sign}",
            "Mcloud-Version": "7.14.0",
            "x-DeviceInfo": DEVICE_INFO_WEB,
            "x-huawei-channelSrc": "10000034",
            "x-inner-ntwk": "2",
            "x-m4c-caller": "PC",
            "x-m4c-src": "10002",
            "x-SvcType": "1",
            "X-Yun-Api-Version": "v1",
            "X-Yun-App-Channel": "10000034",
            "X-Yun-Channel-Source": "10000034",
            "X-Yun-Client-Info": self._client_info(),
            "X-Yun-Module-Type": "100",
            "X-Yun-Svc-Type": "1",
            "Content-Type": "application/json",
        }

    def _post(self, url, data, use_new_headers=True):
        """发一个带签名的 POST，返回整段 JSON；失败抛 Mobile139Error。"""
        ts = _now_ts()
        rand_str = _random_str(16)
        body = _compact_json(data)
        sign = _cal_sign(body, ts, rand_str)
        if use_new_headers:
            headers = self._headers(ts, rand_str, sign)
        else:
            headers = {
                "Accept": "application/json, text/plain, */*",
                "CMS-DEVICE": "default",
                "Authorization": "Basic " + self.authorization,
                "mcloud-channel": "1000101",
                "mcloud-client": "10701",
                "mcloud-sign": f"{ts},{rand_str},{sign}",
                "mcloud-version": "7.14.0",
                "Origin": "https://yun.139.com",
                "Referer": "https://yun.139.com/w/",
                "x-DeviceInfo": DEVICE_INFO_WEB,
                "x-huawei-channelSrc": "10000034",
                "x-inner-ntwk": "2",
                "x-m4c-caller": "PC",
                "x-m4c-src": "10002",
                "x-SvcType": "1",
                "Inner-Hcy-Router-Https": "1",
                "Content-Type": "application/json",
            }
        try:
            resp = self._session.post(url, data=body.encode("utf-8"),
                                      headers=headers, timeout=self.timeout)
        except requests.RequestException as e:
            raise Mobile139Error(f"网络错误：{e}")
        if resp.status_code >= 400:
            raise Mobile139Error(f"139 云盘接口返回 HTTP {resp.status_code}：{url}")
        try:
            result = resp.json()
        except ValueError:
            raise Mobile139Error(f"139 云盘接口返回的不是 JSON：{url}")
        if not isinstance(result, dict):
            raise Mobile139Error(f"139 云盘接口返回格式异常：{url}")
        if not result.get("success"):
            msg = result.get("message") or result.get("msg") or f"接口返回失败：{url}"
            low = str(msg).lower()
            if any(k in msg for k in ("不存在", "已删除")) or "not found" in low:
                raise Mobile139Error(msg)
            if "签名" in str(msg) or "sign" in low:
                raise Mobile139AuthExpired(f"139 云盘签名校验失败（令牌可能已过期）：{msg}")
            if "登录" in str(msg) or "token" in low or "auth" in low:
                raise Mobile139AuthExpired(f"139 云盘登录已失效：{msg}，请重新获取 Authorization")
            raise Mobile139Error(msg)
        return result

    def _ensure_hosts(self):
        if not self.personal_host:
            self.init()

    def _personal_post(self, pathname, data):
        self._ensure_hosts()
        if not self.personal_host:
            raise Mobile139Error("139 个人云接入点地址为空，请重新执行自检")
        return self._post(self.personal_host + pathname, data,
                          use_new_headers=True)

    # ---------- 初始化 ----------

    def init(self):
        """校验凭据、必要时续期，并查询个人云接入地址。"""
        if self.personal_host and self.account:
            return self
        with self._lock:
            if self.personal_host and self.account:
                return self
            self.account = self.account_name()
            try:
                self.refresh_token()
            except Mobile139AuthExpired:
                raise
            resp = self._post(ROUTE_POLICY_URL, {
                "userInfo": {
                    "userType": 1,
                    "accountType": 1,
                    "accountName": self.account,
                },
                "modAddrType": 1,
            }, use_new_headers=False)
            personal = ""
            for item in (resp.get("data") or {}).get("routePolicyList") or []:
                if not isinstance(item, dict):
                    continue
                if item.get("modName") == "personal":
                    personal = item.get("httpsUrl") or ""
            if not personal:
                raise Mobile139AuthExpired(
                    "未能从路由策略里取到 139 个人云接入地址 —— 通常意味着 "
                    "Authorization 无效或已过期（请重新抓取）。接口返回："
                    + str(resp.get("data") or resp)[:200])
            self.personal_host = personal.rstrip("/")
        return self

    def has_login(self):
        return bool(self.authorization)

    def check_login(self):
        """验证令牌可用性：能列出根目录即视为登录成功。"""
        if not self.has_login():
            return {"ok": False, "message": "请先填写 139 云盘 Authorization（整段 Base64）"}
        try:
            self.init()
            items, _ = self.list_dir("/", page_size=1)
            exp = self.get_expire_time()
            exp_txt = f"，令牌有效期至 {exp.strftime('%Y-%m-%d %H:%M')}" if exp else ""
            return {"ok": True,
                    "message": f"139 云盘登录正常（账号 {self.account}，根目录 {len(items)} 项已读到）{exp_txt}"}
        except Mobile139AuthExpired as e:
            return {"ok": False, "message": str(e)}
        except Mobile139Error as e:
            return {"ok": False, "message": str(e)}
        except Exception as e:
            return {"ok": False, "message": f"139 云盘登录校验失败：{e}"}

    # ---------- 列目录 ----------

    def list_dir(self, parent_file_id="/", page_size=100):
        """列某目录一页。返回 (items, next_cursor)。

        item: {id, name, size, is_dir}
        """
        self._ensure_hosts()
        data = {
            "imageThumbnailStyleList": ["Small", "Large"],
            "orderBy": "updated_at",
            "orderDirection": "DESC",
            "pageInfo": {"pageCursor": "", "pageSize": page_size},
            "parentFileId": parent_file_id or "/",
        }
        resp = self._personal_post("/file/list", data)
        payload = resp.get("data") or {}
        items = []
        for it in payload.get("items") or payload.get("fileList") or []:
            if not isinstance(it, dict):
                continue
            items.append({
                "id": str(it.get("fileId") or it.get("id") or ""),
                "name": str(it.get("name") or ""),
                "size": int(it.get("size") or 0),
                "is_dir": str(it.get("type") or it.get("category") or "").lower() == "folder",
            })
        return items, payload.get("nextPageCursor") or ""

    def list_all(self, parent_file_id="/", max_pages=2000):
        """分页拉完整个目录（只列当前层）。"""
        out, cursor, seen = [], "", set()
        for _ in range(max_pages):
            # _personal_list 式翻页：游标不前进立刻停，避免无限循环
            data = {
                "imageThumbnailStyleList": ["Small", "Large"],
                "orderBy": "updated_at",
                "orderDirection": "DESC",
                "pageInfo": {"pageCursor": cursor, "pageSize": 100},
                "parentFileId": parent_file_id or "/",
            }
            resp = self._personal_post("/file/list", data)
            payload = resp.get("data") or {}
            batch = payload.get("items") or payload.get("fileList") or []
            seen.add(cursor)
            for it in batch:
                if not isinstance(it, dict):
                    continue
                item = {
                    "id": str(it.get("fileId") or it.get("id") or ""),
                    "name": str(it.get("name") or ""),
                    "size": int(it.get("size") or 0),
                    "is_dir": str(it.get("type") or it.get("category") or "").lower() == "folder",
                }
                if not any(x["id"] == item["id"] and x["name"] == item["name"] for x in out):
                    out.append(item)
            nxt = payload.get("nextPageCursor") or ""
            if not nxt or not batch or nxt in seen:
                break
            cursor = nxt
        return out

    def list_dirs(self, parent_file_id="/"):
        """只返回子目录，供目标目录选择器用。"""
        return [x for x in self.list_all(parent_file_id) if x.get("is_dir")]

    # ---------- 下载直链 ----------

    def download_url(self, file_id):
        """取文件下载直链。返回 (url, headers)。"""
        resp = self._personal_post("/file/getDownloadUrl", {"fileId": file_id})
        data = resp.get("data") or {}
        cdn_url = data.get("cdnUrl") or ""
        if cdn_url and data.get("cdnSwitch"):
            url = cdn_url
        else:
            url = data.get("url") or cdn_url or data.get("downloadURL") or ""
        if not url:
            raise Mobile139Error(f"139 云盘未能获取直链：{resp}")
        headers = {"User-Agent": UA}
        return url, headers

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。"""
        return http_range_get(self._session, url, headers, offset, length,
                              timeout=timeout, err_cls=Mobile139Error)

    # ---------- 目录创建 / 删除 ----------

    def make_dir(self, parent_id, name):
        """创建目录，返回新建目录 id。"""
        resp = self._personal_post("/file/create", {
            "parentFileId": parent_id or "/",
            "name": name,
            "description": "",
            "type": "folder",
            "fileRenameMode": "force_rename",
        })
        data = resp.get("data") if isinstance(resp.get("data"), dict) else {}
        fid = data.get("fileId") or resp.get("fileId") or ""
        if not fid:
            raise Mobile139Error(f"139 云盘创建目录失败：{name}（{resp!r}）")
        return fid

    def ensure_dir(self, rel_dir, parent_id="/"):
        """按相对路径逐级建目录，返回最末级 id。rel_dir 为空直接返回 parent_id。"""
        cur = parent_id or "/"
        if not rel_dir:
            return cur
        for seg in [s for s in str(rel_dir).split("/") if s]:
            existing = None
            try:
                for it in self.list_all(cur):
                    if it.get("is_dir") and it["name"] == seg:
                        existing = it["id"]
                        break
            except Exception:
                existing = None
            cur = existing if existing else (self.make_dir(cur, seg) or cur)
        return cur

    def delete_file(self, file_id):
        """删除文件/文件夹（移入回收站）。返回 True。"""
        self._personal_post("/recyclebin/batchTrash", {"fileIds": [file_id]})
        return True

    # ---------- 上传 ----------

    def _part_size(self, size):
        return PART_SIZE_BIG if int(size) > BIG_FILE_THRESHOLD else PART_SIZE

    def _part_infos(self, size, part_size, start=1, count=100):
        """生成从 start 开始、最多 count 个分片的描述。"""
        total = max(1, (int(size) + part_size - 1) // part_size)
        infos = []
        for n in range(start, min(total, start + count - 1) + 1):
            off = (n - 1) * part_size
            infos.append({
                "partNumber": n,
                "partSize": min(part_size, int(size) - off),
                "parallelHashCtx": {"partOffset": off},
            })
        return infos, total

    def _part_iter(self, source, offset, length, chunk=8 * 1024 * 1024):
        """从 source 里按 8MB 切片流式取出一片（生成器，内存恒定）。"""
        done = 0
        while done < length:
            n = min(chunk, length - done)
            data = source.read_at(offset + done, n)
            if not data:
                raise Mobile139Error(
                    f"读取分片得到空数据（偏移 {offset + done}，源文件可能已失效）")
            done += len(data)
            yield data

    def upload_file(self, name, size, parent_id, source,
                    progress=None, cancel=None, on_stage=None,
                    resume=None, checkpoint=None):
        """把 source 的内容分片上传到 139 云盘。

        source: 需提供 read_at(offset, length) -> bytes 的对象
                （UrlStreamSource），或 iter_blocks()（算 SHA256 用）。
        progress: 回调 progress(sent, total) —— 只在真正上传阶段调用。
        on_stage: 回调 on_stage(stage, message) —— "hash" / "upload"。
        resume: 断点续传状态（fileId/uploadId/contentHash/已传片数）。
        checkpoint: checkpoint(state, sent)，每传完一片回传一次断点。
        返回 {"fid": ..., "fast": bool}，fast=True 表示秒传/已存在，未实际传字节。

        断点续传：139 的 fileId + uploadId 就是服务端的分片会话，上传地址
        每次都能用 /file/getUploadUrl 重签，所以重启后从下一片接着 PUT 即可
        （已传分片不再重传）；SHA256 也缓存，省掉整文件重算。
        """
        size = int(size)
        if size <= 0:
            raise Mobile139Error("139 云盘上传：文件大小为 0，无法上传")
        self._ensure_hosts()

        # 0) 断点：上次的会话与已传分片
        st = resume_core.load(resume, "139", size, name)
        content_hash = str(st.get("content_hash") or "")
        file_id = str(st.get("file_id") or "")
        upload_id = str(st.get("upload_id") or "")
        server_name = str(st.get("server_name") or name)
        done_parts = max(0, int(st.get("done_parts") or 0))
        part_size = int(st.get("part_size") or 0)
        session = bool(file_id and upload_id and content_hash and part_size > 0)
        if not session:
            done_parts = 0
            part_size = self._part_size(size)

        # 第 1 步：流读整文件算 SHA256（秒传凭据 + 完整性校验）。
        # 源是流式源，两遍读都只拉当前需要的字节，不落盘。
        # 续传时复用上次算好的哈希，不再读一遍源文件。
        if not content_hash:
            if on_stage:
                on_stage("hash", "正在计算 SHA256（第 1 遍读取源文件）")
            sha = hashlib.sha256()
            for blk in source.iter_blocks():
                if cancel and cancel():
                    raise Mobile139Error("上传已取消")
                sha.update(blk)
            content_hash = sha.hexdigest()
            st = resume_core.build("139", size, name, 0,
                                   content_hash=content_hash, done_parts=0)
            resume_core.ck(checkpoint, st, 0)

        total_parts = max(1, (size + part_size - 1) // part_size)

        if session:
            if done_parts > total_parts:
                # 记录和当前文件对不上：按新任务处理
                session, done_parts = False, 0
                part_size = self._part_size(size)
                total_parts = max(1, (size + part_size - 1) // part_size)

        if not session:
            part_infos, total_parts = self._part_infos(size, part_size, 1, 100)
            create_body = {
                "contentHash": content_hash,
                "contentHashAlgorithm": "SHA256",
                "contentType": "application/octet-stream",
                "parallelUpload": False,
                "partInfos": part_infos,
                "size": size,
                "parentFileId": parent_id or "/",
                "name": name,
                "type": "file",
                "fileRenameMode": "auto_rename",
            }
            resp = self._personal_post("/file/create", create_body)
            data = resp.get("data") or {}
            file_id = str(data.get("fileId") or "")
            server_name = data.get("fileName") or name
            upload_id = str(data.get("uploadId") or "")
            if not file_id:
                raise Mobile139Error(f"139 云盘创建上传任务失败：{resp!r}")
            if data.get("exist"):
                # 同名同哈希已存在：一个字节都不用传
                if progress:
                    progress(size, size)
                return {"fid": file_id, "fast": True, "name": server_name}
            done_parts = 0
            st = resume_core.build(
                "139", size, name, 0, content_hash=content_hash,
                file_id=file_id, upload_id=upload_id,
                server_name=server_name, part_size=part_size, done_parts=0)
            resume_core.ck(checkpoint, st, 0)

        # partInfos 为空 = 秒传命中：跳过所有分片，直接完成
        upload_urls = {}
        rapid = False
        if session:
            if on_stage:
                on_stage("upload", "断点续传：跳过已传 %d/%d 片，接着传…"
                         % (done_parts, total_parts))
        else:
            if on_stage:
                on_stage("upload", "正在边下边传：源云盘 → 139 云盘")
        finished = min(done_parts * part_size, size)
        if progress and finished:
            progress(finished, size)
        try:
            for idx in range(done_parts + 1, total_parts + 1):
                if cancel and cancel():
                    raise Mobile139Error("上传已取消")
                if idx not in upload_urls:
                    # 续传 / 超过前 100 片：按每 100 个一批补取上传 URL
                    batch_infos, _ = self._part_infos(size, part_size, idx, 100)
                    r2 = self._personal_post("/file/getUploadUrl", {
                        "fileId": file_id,
                        "uploadId": upload_id,
                        "partInfos": batch_infos,
                        "commonAccountInfo": {
                            "account": self.account_name(), "accountType": 1},
                    })
                    d2 = r2.get("data") or {}
                    for p in d2.get("partInfos") or []:
                        if isinstance(p, dict) and p.get("uploadUrl"):
                            upload_urls[int(p.get("partNumber") or 0)] = p["uploadUrl"]
                url = upload_urls.get(idx)
                if not url:
                    raise Mobile139Error(f"139 云盘未返回第 {idx} 片的上传地址")
                off = (idx - 1) * part_size
                ln = min(part_size, size - off)
                if ln <= 0:
                    break
                # 预签名 URL 只签了 content-length;host 两个头（见
                # X-Amz-SignedHeaders=content-length%3Bhost），多带
                # Content-Type/Origin/Referer 会让 EOS 算出的签名对不上，
                # 报 SignatureDoesNotMatch（HTTP 403）。只发 Content-Length，
                # Host 由 requests 按 URL 自动带。
                # 注意：data 绝不能传生成器——requests 对生成器用 chunked
                # 编码，不发 Content-Length 头，签名里签的 content-length
                # 就对不上，同样 403。必须把一片读成 bytes 再传，requests
                # 才会按 Content-Length 正常发（分片最大 100MB/512MB）。
                headers = {
                    "Content-Length": str(ln),
                }
                try:
                    body = b"".join(self._part_iter(source, off, ln))
                    r = self._session.put(
                        url, data=body,
                        headers=headers, timeout=self.timeout)
                except requests.RequestException as e:
                    raise Mobile139Error(f"第 {idx}/{total_parts} 片上传失败：{e}")
                if r.status_code != 200:
                    if (r.status_code in (403, 404)
                            and (done_parts > 0 or idx > 1)):
                        raise ResumeExpired(
                            f"139 分片会话已失效（HTTP {r.status_code}）")
                    raise Mobile139Error(
                        f"第 {idx}/{total_parts} 片上传失败：HTTP {r.status_code}")
                finished = min(idx * part_size, size)
                if progress:
                    progress(finished, size)
                st["done_parts"] = idx
                resume_core.ck(checkpoint, st, finished)
        except ResumeExpired:
            raise
        except (StreamReadError, Mobile139AuthExpired):
            raise
        except Exception as e:
            raise Mobile139Error(f"139 上传失败（已完成 {finished}/{size} 字节）：{e}")
        # 收尾：服务端合并分片（秒传命中时同样调 complete 确认落盘）
        if rapid and progress:
            progress(size, size)
        self._personal_post("/file/complete", {
            "contentHash": content_hash,
            "contentHashAlgorithm": "SHA256",
            "fileId": file_id,
            "uploadId": upload_id,
        })

        resume_core.ck(checkpoint, st, size)

        # 同名冲突：服务端 auto_rename 会把新文件改成「名字(1)」。
        # 按 Alist 的做法把旧文件挪走删掉、再把新文件改回原名；任一步失败
        # 也不影响已上传的文件，只如实报告实际文件名。
        actual_name = server_name
        if server_name != name:
            try:
                actual_name = self._resolve_name_conflict(
                    parent_id or "/", name, server_name, file_id)
            except Exception:
                actual_name = server_name
        return {"fid": file_id, "fast": bool(rapid), "name": actual_name}

    def _resolve_name_conflict(self, parent_id, want_name, server_name, file_id):
        """同名冲突处理：旧文件改名+删除，新文件改回原名。返回最终文件名。"""
        existing = None
        for it in self.list_all(parent_id):
            if not it.get("is_dir") and it["name"] == want_name:
                existing = it["id"]
                break
        if existing:
            suffix = "".join(random.choice(_ALPHABET) for _ in range(4))
            self._personal_post("/file/update",
                                {"fileId": existing, "name": f"{want_name}.{suffix}"})
            time.sleep(0.5)
            self._personal_post("/recyclebin/batchTrash", {"fileIds": [existing]})
            self._personal_post("/file/update",
                                {"fileId": file_id, "name": want_name})
            return want_name
        return server_name


# ---------------------------------------------------------------------------
# 浏览器登录（2026-12-08 新增，替代已下线的扫码登录；2026-12-08 晚改：
#   NAS 不装浏览器，浏览器登录只做 Windows 版，用现成的 pywebview/WebView2）
# 思路与 Openlist-139.exe 相同：不自己实现扫码轮询协议，改用真浏览器
# 打开 139 官方登录页，用户在浏览器里扫码登录，登录成功后从浏览器会话
# 里取 Authorization。浏览器是 Windows 版自带的 pywebview 独立窗口
# （Edge WebView2），另开一个“139 登录”窗口，用户在里面扫码；二维码
# 直接在那个窗口里显示，互传控制台只做轮询和状态展示，不截二维码图。
# 流程：start_browser_login() 开登录窗口 → 前端轮询
#   poll_browser_login()：没登上回 waiting，登上了回 confirmed 并带
#   credentials（与粘贴流同一 key，main.py 存凭据 + 自检）。
# 凭据提取：evaluate_js 在登录窗口里跑一段 JS，按官方网页版的真实存储
#   位置取（2026-12-08 晚按 yun.139.com 官方 JS 核实，见
#   _BROWSER139_EXTRACT_JS 上面的注释）：① window.MCloudVM.$store.state
#   .auth（authToken + accountPhone）；② Cookie "authorization"（拦截器
#   写的 "Basic base64(pc:账号:令牌)"，就是要的 Authorization 本身）；
#   ③ Cookie "auth_token"（原始令牌）+ 手机号拼装；④ qLInfo Cookie；
#   ⑤ 兜底全量扫 localStorage/sessionStorage/Cookie。
#   值本身只在内存里传，绝不写日志（日志只记来源和长度）。
# 依赖：Windows 版须有 pywebview（run_exe.py 已用它开主窗口，打包时已收
#   进 exe）。没装 / 主窗口没跑起来时 start_browser_login() 直接抛干净
#   的 RuntimeError，不静默失败。
# 注意：create_window 从 Flask 后台线程调（主线程跑 webview.start() 事件
#   循环）；pywebview 的 Windows 后端会把创建派到 UI 线程。真机（Windows）
#   上须实测窗口能弹出、evaluate_js 能取到值；本机只有 mock 测试。
# ---------------------------------------------------------------------------

_BROWSER139_URL = "https://yun.139.com"
_BROWSER139_LOGIN_TTL = 300    # 一次浏览器登录会话的上限（秒）

# 在登录窗口里跑的取凭据 JS（evaluate_js 用）。返回 JSON 字符串
# {"auth": ..., "source": ..., "url": ...}；没登上时 auth 为 ""。
#
# 2026-12-08 晚修：用户实测“登上了但抓不到 token”。按 139 官方网页版 JS
# （yun.139.com/w/static/js/app.bb3a2ae2.js、chunk-3e960ea7.c766f9c8.js，
# 2026-12-08 当晚下载核实）查到的真实存储位置重写，旧版只扫
# localStorage/sessionStorage 里 base64("pc:...") 的值，必然抓不到：
#   * 登录成功后 token 只在三处：① Vue 全局实例 window.MCloudVM.$store
#     .state.auth（authToken 原始令牌 + accountPhone 手机号；setAuthToken /
#     setAccountPhone 提交时写入，见 app.js store mutations）；
#     ② Cookie "authorization"（请求拦截器在第一次鉴权接口调用时写，
#     值就是 "Basic base64(pc:账号:令牌)"，即互传要的 Authorization 本身；
#     见 app.js enCodeToken + ua 拦截器）；③ Cookie "auth_token"（原始
#     令牌，setAuthToken 提交时同步写 Cookie）+ 手机号（Cookie
#     "ORCHES-I-ACCOUNT-ENCRYPT" 或 localStorage "encryptAccount"，都是
#     base64(手机号)）。Cookie 名以常量模块 b441 为准：
#     AUTH_TOKEN="auth_token"，AUTHORIZATION="authorization"，
#     ACCOUNT_ENCRYPT="ORCHES-I-ACCOUNT-ENCRYPT"。
#   * localStorage 里只有 simplifyAccount / encryptAccount / loginType，
#     从没有 token；sessionStorage 也没有。旧版全量扫存储是白扫。
#   * qLInfo Cookie（JSON，含 authToken）只在 QQBrowser UA 下才写
#     （handleSetCookie 里 hb() 判 QQBrowser），WebView2 里没有，只作顺带。
#   * C_TOKEN Cookie（ORCHES-C-TOKEN，AES 加密）只在 UBrowser/IE 下才写，
#     WebView2 里没有，不走这条路。
#   * 手机号 + 原始令牌拼装公式与官方一致：
#     enCodeToken：`pc:${phone}:${token}` 再 Base64，前缀 "Basic "。
#     原始令牌格式为 竖线分隔 4 段、第 4 段是过期毫秒时间戳（与 139cas
#     get_expire_time 的解析一致）。
# 值本身只在内存里传，绝不写日志（日志只记来源和长度）。
_BROWSER139_EXTRACT_JS = r"""
(function(){
  function isPc(s){
    if(!s || typeof s !== "string") return false;
    try { var d = atob(s); return d.indexOf("pc:") === 0 && (d.split(":").length >= 3); }
    catch(e){ return false; }
  }
  function isRawToken(s){
    if(!s || typeof s !== "string") return false;
    var p = s.split("|");
    return p.length >= 4 && /^[0-9]+$/.test(p[3]);
  }
  function trim(s){ return (s || "").replace(/^\s+|\s+$/g, ""); }
  function stripBasic(s){
    var t = trim(s);
    if(t.slice(0, 6).toLowerCase() === "basic ") return trim(t.slice(6));
    return "";
  }
  function decVal(v){
    if(!v) return "";
    try { return decodeURIComponent(v); } catch(e){}
    try { return unescape(v); } catch(e){}
    return v;
  }
  function getCookie(name){
    var parts = (document.cookie || "").split(";");
    for(var i = 0; i < parts.length; i++){
      var c = parts[i], eq = c.indexOf("=");
      if(eq < 0) continue;
      if(trim(c.slice(0, eq)) === name) return decVal(trim(c.slice(eq + 1)));
    }
    return "";
  }
  function lsGet(k){
    try { return window.localStorage.getItem(k) || ""; } catch(e){ return ""; }
  }
  function phoneFromEnc(enc){
    if(!enc) return "";
    try {
      var p = atob(enc);
      if(/^\d{11}$/.test(p)) return p;
      if(/^\d{5,20}$/.test(p)) return p;
    } catch(e){}
    return "";
  }
  function buildPc(phone, token){
    if(!phone || !token) return "";
    try { return btoa("pc:" + phone + ":" + token); } catch(e){ return ""; }
  }
  function fromJson(v){
    if(!v || v.charAt(0) !== "{") return "";
    try{
      var d = JSON.parse(v);
      if(d && d.account && d.token) return btoa("pc:" + d.account + ":" + d.token);
      if(d && d.authorization && isPc(d.authorization)) return d.authorization;
      if(d && d.authToken && isPc(d.authToken)) return d.authToken;
      if(d && d.authToken && d.encryptAccount){
        var ph = phoneFromEnc(d.encryptAccount);
        if(ph) return buildPc(ph, d.authToken);
      }
      if(d && d.authToken && d.account) return buildPc(d.account, d.authToken);
    }catch(e){}
    return "";
  }
  var auth = "", source = "";
  // 1) window.MCloudVM：Vue 全局实例，state.auth 有 authToken + accountPhone
  try{
    var vm = window.MCloudVM;
    var st = vm && vm.$store && vm.$store.state && vm.$store.state.auth;
    if(st){
      var tk = st.authToken || "";
      var ph = st.accountPhone || "";
      if(!ph) ph = phoneFromEnc(lsGet("encryptAccount"));
      if(tk && ph){ auth = buildPc(ph, tk); if(auth) source = "MCloudVM"; }
    }
  }catch(e){}
  // 2) authorization Cookie：拦截器写的 "Basic base64(pc:账号:令牌)"
  if(!auth){
    var b = getCookie("authorization");
    var raw = stripBasic(b);
    if(raw && isPc(raw)){ auth = raw; source = "cookie:authorization"; }
  }
  // 3) auth_token Cookie（原始令牌）+ 手机号
  if(!auth){
    var tok = getCookie("auth_token");
    if(tok && isRawToken(tok)){
      var ph3 = phoneFromEnc(getCookie("ORCHES-I-ACCOUNT-ENCRYPT")) || phoneFromEnc(lsGet("encryptAccount"));
      if(ph3){ auth = buildPc(ph3, tok); if(auth) source = "cookie:auth_token"; }
    }
  }
  // 4) qLInfo Cookie（JSON，含 authToken；只在 QQBrowser UA 下才写，顺带覆盖）
  if(!auth){
    var q = getCookie("qLInfo");
    if(q){
      var f = fromJson(q);
      if(f){ auth = f; source = "cookie:qLInfo"; }
    }
  }
  // 5) 兜底：全量扫 localStorage / sessionStorage / Cookie（旧逻辑保留）
  if(!auth){
    var stores = [window.localStorage, window.sessionStorage];
    for(var i = 0; i < stores.length && !auth; i++){
      var st2 = stores[i];
      try{
        for(var j = 0; j < st2.length; j++){
          var k = st2.key(j), v = st2.getItem(k);
          if(!v) continue;
          if(isPc(v)){ auth = v; source = (i === 0 ? "localStorage" : "sessionStorage"); break; }
          var f2 = fromJson(v);
          if(f2){ auth = f2; source = (i === 0 ? "localStorage" : "sessionStorage") + ":json"; break; }
        }
      }catch(e){}
    }
  }
  if(!auth){
    var parts = (document.cookie || "").split(";");
    for(var i2 = 0; i2 < parts.length; i2++){
      var c = parts[i2].split("=");
      var v = decVal(trim((c.slice(1).join("=") || "")));
      if(isPc(v)){ auth = v; source = "cookie"; break; }
      var rb = stripBasic(v);
      if(rb && isPc(rb)){ auth = rb; source = "cookie"; break; }
    }
  }
  return JSON.stringify({auth: auth, source: source, url: location.href});
})()
"""


def _browser139_is_pc_auth(s):
    """值是不是 base64("pc:账号:令牌") 形态的 139 Authorization。"""
    if not s or not isinstance(s, str):
        return False
    try:
        import base64
        dec = base64.b64decode(s).decode("utf-8", "ignore")
    except Exception:
        return False
    return dec.startswith("pc:") and len(dec.split(":")) >= 3


def _browser139_get_webview():
    """取 pywebview 模块。没装时抛干净的 RuntimeError。"""
    try:
        import webview
    except Exception:
        raise RuntimeError(
            "当前环境没有 pywebview，无法打开 139 登录窗口。"
            "请用已打包的 Windows 版（自带 WebView2），或粘贴 Authorization 登录")
    return webview


def start_browser_login():
    """开一个 pywebview 登录窗口（139 官方登录页），返回会话 state。

    没装 pywebview / 开窗失败时抛干净的 RuntimeError。
    窗口由主线程的 webview.start() 事件循环展示；这里只创建并返回。
    """
    webview = _browser139_get_webview()
    try:
        win = webview.create_window("139 登录", _BROWSER139_URL,
                                    width=1000, height=700)
    except Exception as e:
        raise RuntimeError("打不开 139 登录窗口：%s" % e)
    if win is None:
        raise RuntimeError("打不开 139 登录窗口（pywebview 没有返回窗口）")
    return {"window": win, "created": time.time()}


def _browser139_window_alive(webview, win):
    """登录窗口还在不在（用户关了窗口就认为登录取消）。"""
    try:
        wins = getattr(webview, "windows", None)
        if wins is not None:
            return win in list(wins)
    except Exception:
        pass
    return True


def poll_browser_login(state):
    """轮询一次浏览器登录状态。永不抛异常。

    返回 {"status", "message"}；confirmed 时多带 credentials
    {"mobile139_authorization": <值>}。值只在内存里传，不写日志。
    """
    if not state:
        return {"status": "failed", "message": "登录会话不存在"}
    win = state.get("window")
    if win is None:
        return {"status": "failed", "message": "登录窗口已关闭，请重新点浏览器登录"}
    if time.time() - float(state.get("created") or 0) > _BROWSER139_LOGIN_TTL:
        return {"status": "expired", "message": "登录超时，请重新点浏览器登录"}
    webview = _browser139_get_webview()
    try:
        res = win.evaluate_js(_BROWSER139_EXTRACT_JS)
    except Exception:
        if not _browser139_window_alive(webview, win):
            return {"status": "failed",
                    "message": "登录窗口已关闭，请重新点浏览器登录"}
        return {"status": "waiting", "message": "等待扫码…"}
    if not res or not isinstance(res, str):
        return {"status": "waiting", "message": "等待扫码…"}
    try:
        data = json.loads(res)
    except Exception:
        return {"status": "waiting", "message": "等待扫码…"}
    auth = data.get("auth") or ""
    if auth and _browser139_is_pc_auth(auth):
        return {"status": "confirmed", "message": "浏览器登录成功",
                "credentials": {"mobile139_authorization": auth}}
    return {"status": "waiting", "message": "等待扫码…"}


def stop_browser_login(state):
    """关登录窗口。任何异常都吞掉。"""
    if not state:
        return
    win = state.pop("window", None)
    if win is not None:
        try:
            win.destroy()
        except Exception:
            pass


# 分享直传（免转存）：139 分享解析与下载。
# 口径：139cas yun139/share.py（casgen 明文 V6 协议）+ OpenList 139 驱动
# 的 ShareContent 类型。列文件 POST getOutLinkInfoV6（见 _share_post），
# 成功判定 code in (0, "0", None)，分页 1 起始每页 200，caLst 子目录、
# coLst 文件，翻页总数优先 caLength+coLength，瞬时码 200000400 重试 3 次。
# 取链：没有核实到的直传取链端点，不编造；用 coLst 自带的 downloadURL，
# 没给则干净失败。分享解析必须登录态，匿名不行。
# 实测状态（2026-12-08）：未实测。VM 里没有 139 token（在 NAS 上），
# 且分享解析本身就需要登录态，VM 无法验证；按 139cas 源码实现 + 单元
# 测试 mock。
_SHARE_HOST_139 = "https://share-kd-njs.yun.139.com"
_SHARE_HEADERS_139 = {
    "caller": "web",
    "x-m4c-caller": "PC",
    "mcloud-client": "10701",
    "mcloud-version": "7.17.2",
    "mcloud-channel": "1000101",
    "Content-Type": "application/json",
}
_SHARE_PAGE_SIZE_139 = 200
_SHARE_MAX_DEPTH_139 = 10
_TRANSIENT_SHARE_CODES_139 = {"200000400", "NETWORK"}


def parse_share_link_id(text):
    """从 139 分享链接/文案解析出 (link_id, passcode)。"""
    raw = (text or "").strip()
    if not raw:
        raise Mobile139Error("分享链接不能为空")
    passcode = ""
    m = re.search(r"[?&](?:pwd|code|passwd|password)=([A-Za-z0-9]{3,8})",
                  raw, re.I)
    if m:
        passcode = m.group(1)
    else:
        m = re.search(
            r"(?:提取码|提取密码|访问码|口令|密码)[：:\s]*([A-Za-z0-9]{3,8})",
            raw)
        if m:
            passcode = m.group(1)
    m = (re.search(r"/w/i/([A-Za-z0-9_\-]+)", raw) or
         re.search(r"/i/([A-Za-z0-9_\-]+)", raw))
    if not m:
        raise Mobile139Error("无法从链接解析 139 分享 id")
    return m.group(1), passcode


# 为保持与阿里驱动的命名习惯一致，也提供类方法入口。
Mobile139Client.parse_share_link_id = staticmethod(parse_share_link_id)


class Mobile139ShareClient:
    """139 分享源适配器：登录态列分享，用 coLst 自带的 downloadURL 取链。

    UrlStreamSource 只要求 download_url(fid) 与 open_range(...)。
    必须用本盘登录 token（Mobile139Client.authorization），匿名不行。
    """

    def __init__(self, authorization="", timeout=60):
        self.authorization = (authorization or "").strip()
        self.timeout = timeout
        self.session = requests.Session()
        self._link_id = ""
        self._passcode = ""
        # fid -> downloadURL（列分享时缓存）。
        self._dl = {}
        # fid -> rel_dir（供上层排查重建用）。
        self._dirs = {}

    def set_share(self, link_id, passcode=""):
        """绑定本次要取链的分享（download_url(fid) 时用）。"""
        self._link_id = link_id
        self._passcode = passcode or ""
        return self

    @property
    def _account(self):
        """分享接口 account 字段：手机号，从 authorization 里拆。"""
        try:
            return Mobile139Client(
                authorization=self.authorization).account_name()
        except Exception:
            return ""

    def _share_post(self, body):
        """POST 到分享接口，返回 data 层；失败抛 Mobile139Error。"""
        if not self.authorization:
            raise Mobile139AuthExpired(
                "139 分享解析需要登录态：尚未填写 139 云盘 Authorization")
        headers = dict(_SHARE_HEADERS_139)
        headers["Authorization"] = "Basic " + self.authorization
        last_err = None
        for attempt in range(3):
            try:
                resp = self.session.post(
                    _SHARE_HOST_139 + "/yun-share/richlifeApp/devapp/"
                    "IOutLink/getOutLinkInfoV6",
                    json=body, headers=headers, timeout=self.timeout)
            except requests.RequestException as e:
                last_err = Mobile139Error(f"139 分享接口请求失败：{e}")
                if attempt < 2:
                    time.sleep(1 + attempt)
                    continue
                raise last_err
            try:
                data = resp.json()
            except ValueError:
                raise Mobile139Error(
                    "139 分享接口返回非 JSON（HTTP %s）" % resp.status_code)
            code = data.get("code")
            if code not in (0, "0", None):
                desc = (data.get("desc") or data.get("message") or
                        data.get("msg") or "未知错误")
                err = Mobile139Error(
                    f"139 分享接口错误 [{code}]：{desc}")
                if str(code) in _TRANSIENT_SHARE_CODES_139 and attempt < 2:
                    last_err = err
                    time.sleep(1 + attempt)
                    continue
                raise err
            return data.get("data", data) or {}
        raise last_err  # pragma: no cover - 循环内必 return 或 raise

    def share_list_page(self, link_id, passcode, p_ca_id, start=1, end=200):
        """取分享某目录下的一页。返回 (dirs, files, total)。

        dirs 为 [{id, name}]，files 为 [{fid, name, size, dl_url}]。
        """
        data = self._share_post({"getOutLinkInfoReq": {
            "account": self._account,
            "linkID": link_id,
            "passwd": passcode or "",
            "pCaID": p_ca_id,
            "caSrt": 0,
            "coSrt": 0,
            "srtDr": 1,
            "bNum": start,
            "eNum": end,
        }})
        dirs = []
        for d in data.get("caLst") or []:
            if not isinstance(d, dict):
                continue
            sub_id = str(d.get("catalogID") or d.get("caID") or "")
            sub_name = (d.get("catalogName") or d.get("caName") or
                        d.get("name") or sub_id)
            if sub_id:
                dirs.append({"id": sub_id, "name": str(sub_name)})
        files = []
        for f in data.get("coLst") or []:
            if not isinstance(f, dict):
                continue
            name = str(f.get("contentName") or f.get("coName") or "")
            cid = str(f.get("contentID") or f.get("coID") or "")
            if not name or not cid:
                continue
            try:
                size = int(f.get("contentSize") or f.get("coSize") or 0)
            except (TypeError, ValueError):
                size = 0
            dl = str(f.get("downloadURL") or f.get("presentURL") or
                     f.get("cdnDownLoadUrl") or "")
            if dl:
                self._dl[cid] = dl
            files.append({"fid": cid, "name": name, "size": size,
                          "dl_url": dl})
        try:
            ca_len = data.get("caLength")
            co_len = data.get("coLength")
            if ca_len is not None and co_len is not None:
                total = int(ca_len) + int(co_len)
            else:
                total = int(data.get("nodNum") or 0)
        except (TypeError, ValueError):
            total = 0
        return dirs, files, total

    def _share_list_into(self, link_id, passcode, p_ca_id, rel_dir, out,
                         depth, seen):
        if depth > _SHARE_MAX_DEPTH_139:
            return
        if p_ca_id in seen:
            return
        seen.add(p_ca_id)
        start = 1
        total = None
        while True:
            end = start + _SHARE_PAGE_SIZE_139 - 1
            dirs, files, total = self.share_list_page(
                link_id, passcode, p_ca_id, start, end)
            for f in files:
                self._dirs[f["fid"]] = rel_dir
                out.append({"fid": f["fid"], "name": f["name"],
                            "size": f["size"], "rel_dir": rel_dir,
                            "dl_url": f["dl_url"]})
            for d in dirs:
                sub = ((rel_dir + "/" + d["name"]) if rel_dir else d["name"])
                self._share_list_into(link_id, passcode, d["id"], sub, out,
                                      depth + 1, seen)
            if total is not None and start + _SHARE_PAGE_SIZE_139 - 1 < total:
                start += _SHARE_PAGE_SIZE_139
                continue
            break

    def share_list_recursive(self, link_id, passcode=""):
        """递归列出分享内全部文件。返回 [{fid, name, size, rel_dir, dl_url}]。"""
        out = []
        self._share_list_into(link_id, passcode, "root", "", out, 0, set())
        if not out:
            raise Mobile139Error("139 分享里没有找到文件（分享可能已失效、"
                                 "提取码错误或为空）")
        return out

    def share_download_url(self, file_id):
        """取分享文件直链。返回 (url, headers)。

        直接用列分享时 coLst 自带的 downloadURL；列表没给时干净失败，
        不编造接口调用（未核实到直传取链端点）。
        """
        url = self._dl.get(str(file_id)) or ""
        if not url:
            raise Mobile139Error(
                "139 分享未返回该文件的下载直链（coLst 里没有 downloadURL），"
                "无法直传：请确认分享仍有效，或走 139cas 转存入库")
        return url, {}

    def download_url(self, fid, name=None, size=None):
        return self.share_download_url(str(fid))

    def open_range(self, url, headers, offset, length, timeout=120):
        """按 Range 取一段字节；失败抛 Mobile139Error。"""
        h = dict(headers or {})
        h["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        try:
            r = self.session.get(url, headers=h, timeout=timeout)
        except requests.RequestException as e:
            raise Mobile139Error(f"139 分享下载失败：{e}")
        if r.status_code not in (200, 206):
            raise Mobile139Error(f"139 分享下载失败：HTTP {r.status_code}")
        if r.status_code == 200 and offset > 0:
            raise Mobile139Error("139 分享直链不支持分段读取（Range）")
        return r.content
