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
  6. 断点续传：分片上传是 S3 multipart 语义，uploadId 在服务端持续有效，
     getUploadUrl 可随时为任意分片重新取预签名 URL，complete 只认
     fileId/uploadId/contentHash、不需要分片 etag 清单——复用
     fileId/uploadId 并跳过本地已记的 done_parts 即可续传；会话失效时
     getUploadUrl 报错，静默丢弃 resume、从头新建会话重传。

分片上传用生成器边读边发（8MB 一片从源里取），内存恒定，不会一次
把 100MB 读进内存。

依赖：只用到 requests + 标准库。
"""

import base64
import hashlib
import json
import os
import random
import secrets
import string
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import requests

from ..core.crypto_util import aes_decrypt_hex, sha1_hex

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

    # ---------- 断点续传 ----------

    @staticmethod
    def _resume_state(file_id, upload_id, part_size, total_parts,
                      done_parts, etags, server_name):
        """拼一份可 JSON 序列化的续传会话：只含会话标识与分片进度，
        不含任何凭据/token。"""
        return {
            "file_id": file_id,
            "upload_id": upload_id,
            "part_size": part_size,
            "total_parts": total_parts,
            "done_parts": sorted(done_parts),
            "etags": {str(k): v for k, v in etags.items()},
            "name": server_name,
        }

    @staticmethod
    def _save_resume(on_resume_save, file_id, upload_id, part_size,
                     total_parts, done_parts, etags, server_name):
        """调 on_resume_save 存进度；回调缺失或写库失败都不影响上传本身。"""
        if not callable(on_resume_save):
            return
        try:
            on_resume_save(Mobile139Client._resume_state(
                file_id, upload_id, part_size, total_parts,
                done_parts, etags, server_name))
        except Exception:
            pass

    @staticmethod
    def _parse_resume(resume, part_size, total_parts):
        """校验 resume 字典：结构对不上 / 分片大小 / 总片数对不上返回 None
        （调用方静默丢弃、从头传）。"""
        if not isinstance(resume, dict):
            return None
        file_id = str(resume.get("file_id") or "")
        upload_id = str(resume.get("upload_id") or "")
        if not file_id or not upload_id:
            return None
        try:
            if int(resume.get("part_size") or 0) != part_size:
                return None
            if int(resume.get("total_parts") or 0) != total_parts:
                return None
        except (TypeError, ValueError):
            return None
        done = set()
        for n in resume.get("done_parts") or []:
            try:
                n = int(n)
            except (TypeError, ValueError):
                return None
            if n < 1 or n > total_parts:
                return None
            done.add(n)
        etags = {}
        raw_etags = resume.get("etags") or {}
        if isinstance(raw_etags, dict):
            for k, v in raw_etags.items():
                try:
                    etags[int(k)] = str(v)
                except (TypeError, ValueError):
                    pass
        return {"file_id": file_id, "upload_id": upload_id, "done": done,
                "etags": etags, "name": str(resume.get("name") or "")}

    def _fetch_upload_urls(self, file_id, upload_id, size, part_size,
                           start, count=100):
        """为从 start 开始的最多 count 个分片取预签名上传 URL。

        会话已过期/服务端不认时这里抛错，调用方据此判定会话不可用。
        """
        batch_infos, _ = self._part_infos(size, part_size, start, count)
        r2 = self._personal_post("/file/getUploadUrl", {
            "fileId": file_id,
            "uploadId": upload_id,
            "partInfos": batch_infos,
            "commonAccountInfo": {
                "account": self.account_name(), "accountType": 1},
        })
        d2 = r2.get("data") or {}
        urls = {}
        for p in d2.get("partInfos") or []:
            if isinstance(p, dict) and p.get("uploadUrl"):
                urls[int(p.get("partNumber") or 0)] = p["uploadUrl"]
        return urls

    def upload_file(self, name, size, parent_id, source,
                    progress=None, cancel=None, on_stage=None,
                    resume=None, on_resume_save=None):
        """把 source 的内容分片上传到 139 云盘。

        source: 需提供 read_at(offset, length) -> bytes 的对象
                （UrlStreamSource），或 iter_blocks()（算 SHA256 用）。
        progress: 回调 progress(sent, total) —— 只在真正上传阶段调用。
        on_stage: 回调 on_stage(stage, message) —— "hash" / "upload"。
        resume: 上次失败留下的会话数据（见 _resume_state）；能复用时只传
                缺的分片，不能复用（会话过期/服务端不认/结构对不上）时
                静默丢弃、从头新建会话重传。
        on_resume_save: 每成功传完一片就调一次 on_resume_save(更新后的
                resume 字典)，为 None 时不调用。
        返回 {"fid": ..., "fast": bool}，fast=True 表示秒传/已存在，未实际传字节。
        """
        size = int(size)
        if size <= 0:
            raise Mobile139Error("139 云盘上传：文件大小为 0，无法上传")
        self._ensure_hosts()
        part_size = self._part_size(size)
        _, total_parts = self._part_infos(size, part_size, 1, 1)

        # 第 1 步：流读整文件算 SHA256（秒传凭据 + 完整性校验）。
        # 源是流式源，两遍读都只拉当前需要的字节，不落盘。
        if on_stage:
            on_stage("hash", "正在计算 SHA256（第 1 遍读取源文件）")
        sha = hashlib.sha256()
        for blk in source.iter_blocks():
            if cancel and cancel():
                raise Mobile139Error("上传已取消")
            sha.update(blk)
        content_hash = sha.hexdigest()

        # 第 2 步：尝试复用上次的上传会话（fileId + uploadId）。
        # 139 的分片上传是标准 S3 multipart 语义：uploadId 在服务端持续
        # 有效（直至 complete/abort），getUploadUrl 可以随时为任意分片
        # 重新取预签名 URL；complete 只认 fileId/uploadId/contentHash，
        # 不需要传分片 etag 清单——所以已传分片由服务端自己记着，复用
        # uploadId + 跳过本地已记的 done_parts 即可续传。
        # 验证手段就是直接调一次 getUploadUrl：会话已过期/不认时该接口
        # 报错，静默丢弃 resume、走全新 create。
        resumed = None
        parsed = self._parse_resume(resume, part_size, total_parts)
        if parsed is not None:
            try:
                probe_start = next(
                    (n for n in range(1, total_parts + 1)
                     if n not in parsed["done"]), 1)
                probe_urls = self._fetch_upload_urls(
                    parsed["file_id"], parsed["upload_id"],
                    size, part_size, probe_start, 100)
                resumed = dict(parsed)
                resumed["upload_urls"] = probe_urls
            except Exception:
                resumed = None  # 会话不可用：静默丢弃，从头传

        if resumed is not None:
            file_id = resumed["file_id"]
            upload_id = resumed["upload_id"]
            server_name = resumed["name"] or name
            upload_urls = dict(resumed.pop("upload_urls"))
            done_parts = set(resumed["done"])
            etags = dict(resumed["etags"])
            rapid = False
        else:
            part_infos, _ = self._part_infos(size, part_size, 1, 100)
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

            # partInfos 为空 = 秒传命中：跳过所有分片，直接完成
            upload_urls = {}
            rapid = not data.get("partInfos")
            for p in data.get("partInfos") or []:
                if isinstance(p, dict) and p.get("uploadUrl"):
                    upload_urls[int(p.get("partNumber") or 0)] = p["uploadUrl"]
            done_parts = set()
            etags = {}

        if on_stage:
            on_stage("upload", "正在边下边传：源云盘 → 139 云盘")
        # 已传分片的字节数（续传时接着计进度）
        finished = sum(
            min(part_size, size - (n - 1) * part_size) for n in done_parts)
        if resumed is not None and finished and progress:
            progress(finished, size)
        # 新会话、且确实要传分片时，先把会话存下来：哪怕第 1 片就失败，
        # 下次重试也能接着传。
        if resumed is None and not rapid:
            self._save_resume(on_resume_save, file_id, upload_id,
                              part_size, total_parts, done_parts, etags,
                              server_name)
        try:
            for idx in range(1, total_parts + 1):
                if rapid:
                    break
                if idx in done_parts:
                    continue
                if cancel and cancel():
                    raise Mobile139Error("上传已取消")
                if idx not in upload_urls:
                    # 超过前 100 片、或续传会话：按每 100 个一批补取上传 URL
                    upload_urls.update(self._fetch_upload_urls(
                        file_id, upload_id, size, part_size, idx, 100))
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
                    raise Mobile139Error(
                        f"第 {idx}/{total_parts} 片上传失败：HTTP {r.status_code}")
                etag = r.headers.get("ETag") if hasattr(r, "headers") else None
                if etag:
                    etags[idx] = str(etag)
                done_parts.add(idx)
                finished += ln
                if progress:
                    progress(finished, size)
                self._save_resume(on_resume_save, file_id, upload_id,
                                  part_size, total_parts, done_parts, etags,
                                  server_name)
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
# 扫码登录（2026-12-03 新增）
# 流程见 ~/workspace/qr-research/mobile139.md（2026-11-06 轮询实测通过，
# 但无人扫码，成功换 token 的路径未验证）：
#   1. 本地拼二维码内容（无需调接口）：
#      https://yun.139.com/w/#/qrcLogin?sID=<16 位随机>&dID=<32 位随机设备号>&cType=9
#      二维码 300 秒过期，刷新 = 换新 sid，deviceId 保持不变。
#      deviceId 存在 VAR_DIR/qr139_deviceid.txt（调用方传 device_id_file），
#      不进凭据 store。
#   2. 每 2 秒 POST https://user-njs.yun.139.com/user/thirdlogin，
#      头 caller: web，体含 dycpwd=<sid>、secinfo=SHA1("fetion.com.cn:"+sid) 大写。
#      data 可能是明文 JSON，也可能是 AES-128-ECB 十六进制密文
#      （密钥 b"qPqDw263XgFgL3u8"，见 core/crypto_util）。
#      成功：success==true 或 account+token 齐全；
#      200059549 取消、200059542 过期、200059543/545/546/547 失败，
#      其余（含未扫时的 9999）= 等待。
#   3. Authorization = base64("pc:<account>:<token>")，与粘贴流同一 key。
# ---------------------------------------------------------------------------

_QR_BASE = "https://yun.139.com/w/#/qrcLogin"
_QR_THIRDLOGIN = "https://user-njs.yun.139.com/user/thirdlogin"
_QR_AES_KEY = b"qPqDw263XgFgL3u8"
_QR_EXPIRY_S = 300
_QR_CODE_CANCEL = "200059549"
_QR_CODE_EXPIRED = "200059542"
_QR_CODE_FAILED = {"200059543", "200059545", "200059546", "200059547"}


def _qr_random_str(n):
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(n))


def _qr_load_device_id(device_id_file):
    """读/建 32 位设备号。文件损坏或缺失就生成新的并写回（失败也不报错）。"""
    if device_id_file:
        try:
            with open(device_id_file, "r", encoding="utf-8") as f:
                did = f.read().strip()
            if len(did) == 32:
                return did
        except Exception:
            pass
    did = _qr_random_str(32)
    if device_id_file:
        try:
            with open(device_id_file, "w", encoding="utf-8") as f:
                f.write(did)
        except Exception:
            pass
    return did


def start_qr_login(device_id_file=None):
    """生成一个扫码登录会话。返回 session dict（只放内存，不进 store）。

    含 qr_kind="content" + qr_content（二维码原始 URL，调用方渲染成图）。
    """
    sid = _qr_random_str(16)
    did = _qr_load_device_id(device_id_file)
    content = f"{_QR_BASE}?sID={sid}&dID={did}&cType=9"
    return {"kind": "qr", "cloud": "mobile139", "sid": sid, "device_id": did,
            "qr_kind": "content", "qr_content": content,
            "expires_in": _QR_EXPIRY_S, "created": time.time()}


def _qr_parse_thirdlogin_data(data):
    """thirdlogin 的 data：明文 JSON 对象，或 AES-128-ECB 十六进制密文。"""
    if isinstance(data, dict):
        return data
    if isinstance(data, str):
        s = data.strip()
        if s.startswith("{"):
            try:
                return json.loads(s)
            except Exception:
                return {}
        try:
            pt = aes_decrypt_hex(_QR_AES_KEY, s)
            return json.loads(pt.decode("utf-8", "ignore"))
        except Exception:
            return {}
    return {}


def poll_qr_login(sess):
    """轮询一次扫码状态。返回 {"status", "message", "credentials"?}。"""
    if time.time() - sess.get("created", 0) > _QR_EXPIRY_S + 20:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    sid = sess["sid"]
    body = {"msisdn": "", "random": "", "dycpwd": sid, "cpid": 292,
            "clienttype": 670, "version": "mCloud_4.3.0_536", "pintype": 21,
            "secinfo": sha1_hex("fetion.com.cn:" + sid), "verType": 2,
            "loginMode": "0", "extInfo": {"ifOpenAccount": "0"}}
    try:
        r = requests.post(
            _QR_THIRDLOGIN, json=body,
            headers={"caller": "web",
                     "Content-Type": "application/json;charset=UTF-8"},
            timeout=15)
    except requests.RequestException as e:
        return {"status": "waiting", "message": f"轮询失败（网络错误），继续等待：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "waiting", "message": "轮询返回非 JSON，继续等待"}
    data = _qr_parse_thirdlogin_data(j.get("data"))
    if not isinstance(data, dict):
        data = {}
    result = str(data.get("result") or j.get("result") or "")
    if (data.get("success") is True
            or (data.get("account")
                and (data.get("token") or data.get("authToken")))):
        account = str(data.get("account") or "")
        token = str(data.get("token") or data.get("authToken") or "")
        auth = base64.b64encode(
            f"pc:{account}:{token}".encode("utf-8")).decode("ascii")
        return {"status": "confirmed", "message": "扫码登录成功",
                "credentials": {"mobile139_authorization": auth}}
    if result == _QR_CODE_CANCEL:
        return {"status": "failed", "message": "已取消扫码（手机上点了取消），请刷新重新获取"}
    if result == _QR_CODE_EXPIRED:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    if result in _QR_CODE_FAILED:
        return {"status": "failed", "message": f"扫码失败（{result}），请刷新重新获取"}
    return {"status": "waiting", "message": "等待扫码…"}
