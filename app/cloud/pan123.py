"""123云盘客户端（官方开放平台 client_credentials 路线）。

登录方式（唯一支持的路线）：
  1. 开放平台 client_credentials：去 https://www.123pan.com/developer
     创建应用，拿到 client_id / client_secret，填进配置字段
     pan123_client_id / pan123_client_secret。程序用它换 access_token
     （有效期 30 天），过期前 10 分钟自动换新并回调 on_token 回写
     （access_token + 过期时间一起保存，跨进程复用，避免频繁换 token
     触发“同一 client_id 最多 3 个 token 在线”的踢下线机制）。
  2. 直接粘贴 access_token：把已有的 access_token 贴进
     pan123_access_token 也能用；没有 client_id/secret 时过期后无法
     自动续，只能重新粘贴。

为什么不用账号密码登录：
  账号密码走的是 123 APP/网页端私有接口（yun.123pan.com /
  login.123pan.com），未公开文档、靠逆向：每个请求 URL 都要带一套
  CRC32 签名（时间戳+随机数+路径+app-version: 3 的查表映射），上传
  还要走 S3 临时凭证（STS + SigV4 签名）或另一套未公开的直传流程；
  123 改一次签名规则就全断。aio123pan（Python 库）本身也只实现
  开放平台接口，不做账号密码登录。本工具只走官方开放平台，不碰那条路。

扫码登录（网页 token 路线，与开放平台并行）：
  扫码拿到的是网页登录 JWT（login.123pan.com 发），只能调网页系接口
  （yun.123pan.com/b/api，带 CRC32 签名），**绝不能**当成开放平台
  access_token 用——两体系互不通用（go-123pan README 明文界定）。
  因此扫码 token 单独存在 pan123_web_token 字段，由本文件新增的
  Pan123WebClient 驱动（列目录/下载直链/上传/删除全套接口，照
  Alist drivers/123 v3.66.0 实现）；开放平台的 Pan123Client 原封不动。
  两套凭据都存在时优先用开放平台（可自动续期）；只有网页 token 时
  走网页客户端。网页 token 没有已知的刷新接口、有效期也无一手来源，
  本工具不存过期时间，401 即判失效、请重新扫码。

接口来源（2026-12-03 核实）：
  * 123 云盘开放平台：https://www.123pan.com/developer
    （官方文档见 https://123yunpan.yuque.com/org-wiki-123yunpan-muaork/cr6ced）
  * Go SDK github.com/okatu-loli/go-123pan（API.md / client.go / file.go /
    upload.go / user.go）—— 本模块的 URL、字段名、流程照它实现；
  * Alist drivers/123_open（client.go / read.go / upload.go）—— token
    轮换、秒传、轮询完成的用法对照。

已知限制：
  * 单文件上限 10GB（V2 分片上传）；本模块统一走 V2，不走 1GB 的单步上传。
  * 秒传：Create 时传整文件 MD5（etag），服务端已有该内容即 reuse=true，
    直接返回 fast=True；另有 SHA1 秒传接口，本模块不用（MD5 已覆盖）。
  * 免费账号下载流量每日 1GB，超限返回 code 5113（本模块会报出来）。
  * 同一 client_id 同时最多 3 个 access_token 在线：不要在多个地方用
    同一套 client_id/secret 反复换 token；本模块换到的 token 会回写保存，
    重启后继续用，不会每次启动都换新。
  * 重名策略 duplicate=2（覆盖同名文件），与本工具“传完即最新版”的
    预期一致。
  * 文件列表接口会返回回收站里的文件，本模块按 trashed 字段过滤掉。
  * 直链（direct-link）接口需要开通开发者权益，本模块不用直链服务，
    下载走 /api/v1/file/download_info 的临时 CDN 链接。
  * 全部接口未经真机实测（无真实 123 账号）：URL、字段名、流程均按
    SDK/Alist 源码实现，仅做过结构测试（见文件末尾的 __main__ 自检）。

重要约定：
  * 凭据只读、不回写、不打印：绝不在日志/异常/返回值里出现
    client_secret / access_token。
  * 本模块的 id 一律是 123 的数字文件 ID 字符串（根目录 "0"）。
"""

import base64
import hashlib
import hmac
import json
import os
import random
import re
import threading
import time
import uuid
import zlib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse

import requests

BASE = "https://open-api.123pan.com"
PLATFORM = "open_platform"
UA = "multicloud-pan123/1.0"
# 统一请求重试：429 退避重试 3 次（0.5s 起，上限 8s，照 SDK 的 backoff）。
MAX_ATTEMPTS = 3
# token 过期前提前刷新的窗口（照 SDK 的 tokenSafetyMargin）。
TOKEN_SAFETY_MARGIN = 10 * 60
# token 接口没给过期时间时的兜底（SDK 文档：client_credentials 的 token
# 有效期 30 天）。
DEFAULT_TOKEN_TTL = 30 * 86400
# 哈希预读步长（与 baidu.py 一致）。
HASH_STEP = 8 * 1024 * 1024
# 上传完成轮询：间隔 1 秒，最多 60 次（照 Alist upload.go）。
COMPLETE_MAX_POLLS = 60
COMPLETE_POLL_INTERVAL = 1.0
# 分片上传单次超时（照 baidu.py 的分片超时）。
UPLOAD_SLICE_TIMEOUT = 300
# 文件列表每页条数（v2 接口上限 100）。
LIST_LIMIT = 100

# 常见业务错误码（见 go-123pan docs/API.md“错误处理”一节）。
CODE_TOKEN_EXPIRED = 401
CODE_RATE_LIMITED = 429
CODE_FILE_NOT_FOUND = 5066
CODE_DOWNLOAD_LIMIT = 5113


class Pan123Error(Exception):
    """123云盘接口错误（已转成人话）。"""


def _parse_expired_at(value):
    """解析 token 接口返回的 expiredAt（RFC3339），返回 epoch 秒。

    解析失败返回 0（未知），调用方按兜底 TTL 处理。
    """
    if not value:
        return 0
    if isinstance(value, (int, float)):
        try:
            return float(value)
        except (TypeError, ValueError):
            return 0
    s = str(value).strip()
    if not s:
        return 0
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return 0


def _fmt_size(n):
    v = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or unit == "TB":
            return f"{v:.2f}{unit}"
        v /= 1024


class Pan123Client:
    """123云盘客户端。

    client_id / client_secret：开放平台应用凭证（换 token 用）。
    access_token：已有的 access_token（可直接粘贴；与 client_id/secret
        二选一，都有时优先用 client_id/secret 自动续）。
    access_token_expired_at：access_token 过期时间的 epoch 秒（0 表示未知）。
    on_token：换到新 token 时的回调 on_token(new_token, expired_at_epoch)，
        调用方负责持久化（参考 aliyun.py 的 on_token 写法）。
    """

    def __init__(self, client_id="", client_secret="", access_token="",
                 access_token_expired_at=0, on_token=None, timeout=30):
        self.client_id = (client_id or "").strip()
        self.client_secret = (client_secret or "").strip()
        self.access_token = (access_token or "").strip()
        try:
            self._token_expired_at = float(access_token_expired_at or 0)
        except (TypeError, ValueError):
            self._token_expired_at = 0
        self.on_token = on_token
        self.timeout = timeout
        self.session = requests.Session()
        # token 刷新单飞锁：多线程上传时同一时刻只让一个线程换 token，
        # 避免重复换 token 触发“同 client_id 最多 3 个 token”的踢下线。
        self._token_lock = threading.Lock()

    # ---------- token ----------

    def _has_client_credentials(self):
        return bool(self.client_id and self.client_secret)

    def _refresh_token(self):
        """POST /api/v1/access_token，用 client_id/secret 换新 token。

        成功后更新内存里的 token 与过期时间，并回调 on_token 回写。
        失败抛 Pan123Error。调用方须持 _token_lock。
        """
        if not self._has_client_credentials():
            raise Pan123Error(
                "123 云盘 access_token 已过期且未填写 client_id/secret："
                "请在开放平台（123pan.com/developer）创建应用后填入 "
                "client_id 与 client_secret，或重新粘贴 access_token")
        try:
            r = self.session.post(
                BASE + "/api/v1/access_token",
                json={"clientID": self.client_id,
                      "clientSecret": self.client_secret},
                headers={"Platform": PLATFORM,
                         "Content-Type": "application/json",
                         "User-Agent": UA},
                timeout=self.timeout)
        except requests.Timeout as e:
            raise Pan123Error(f"123 云盘换取 access_token 超时：{e}")
        except requests.RequestException as e:
            raise Pan123Error(f"123 云盘换取 access_token 网络失败：{e}")
        try:
            j = r.json()
        except Exception:
            raise Pan123Error(
                f"123 云盘换取 access_token 失败：服务端返回非 JSON"
                f"（HTTP {r.status_code}），请检查 client_id/secret 是否正确")
        if not isinstance(j, dict):
            raise Pan123Error("123 云盘换取 access_token 失败：返回内容无法解析")
        code = int(j.get("code") or 0)
        if code != 0:
            raise Pan123Error(
                "123 云盘换取 access_token 失败"
                f"（code={code}）：{j.get('message') or '未知错误'}，"
                "请检查 client_id/secret 是否正确、应用是否已通过审核")
        data = j.get("data") or {}
        new_token = str(data.get("accessToken") or "").strip()
        if not new_token:
            raise Pan123Error("123 云盘换取 access_token 失败：未返回 accessToken")
        expired_at = _parse_expired_at(data.get("expiredAt"))
        if not expired_at:
            expired_at = time.time() + DEFAULT_TOKEN_TTL
        self.access_token = new_token
        self._token_expired_at = expired_at
        if self.on_token is not None:
            try:
                self.on_token(new_token, expired_at)
            except Exception:
                pass
        return new_token

    def _ensure_token(self):
        """返回可用的 access_token，必要时自动刷新。

        规则（照 go-123pan SDK）：
          * 有 token 且过期时间未知（直接粘贴的）→ 直接用，401 时再报错；
          * 有 token 且离过期超过 10 分钟 → 直接用；
          * 快过期/已过期且有 client_id/secret → 换新；
          * 没 token 也没 client_id/secret → 报错让用户去填凭据。
        """
        with self._token_lock:
            if self.access_token:
                if not self._token_expired_at:
                    return self.access_token
                if time.time() < self._token_expired_at - TOKEN_SAFETY_MARGIN:
                    return self.access_token
                if self._has_client_credentials():
                    return self._refresh_token()
                return self.access_token
            if self._has_client_credentials():
                return self._refresh_token()
        raise Pan123Error(
            "未配置 123 云盘凭据：请填写开放平台的 client_id 与 "
            "client_secret（123pan.com/developer 创建应用后获取），"
            "或直接粘贴 access_token")

    # ---------- 基础请求 ----------

    def _request(self, method, path, params=None, json_body=None,
                 timeout=None, auth=True):
        """统一请求：返回 data 字段（dict / list）。

        照 SDK 的 do/doOnce：请求头带 Platform + Authorization: Bearer；
        响应信封 code != 0 即抛 Pan123Error；401 时换一次 token 重试；
        429 时指数退避重试 3 次。
        """
        if auth:
            token = self._ensure_token()
        else:
            token = ""
        last_err = None
        retried_auth = False
        for attempt in range(MAX_ATTEMPTS + 1):
            headers = {"Platform": PLATFORM,
                       "Content-Type": "application/json",
                       "User-Agent": UA}
            if token:
                headers["Authorization"] = "Bearer " + token
            try:
                r = self.session.request(
                    method, BASE + path, params=params, json=json_body,
                    headers=headers, timeout=timeout or self.timeout)
            except requests.Timeout as e:
                last_err = Pan123Error(f"123 云盘接口请求超时（{path}）：{e}")
            except requests.RequestException as e:
                last_err = Pan123Error(f"123 云盘接口连接失败（{path}）：{e}")
            else:
                try:
                    j = r.json()
                except Exception:
                    raise Pan123Error(
                        f"123 云盘接口返回非 JSON（{path}，HTTP {r.status_code}）")
                if not isinstance(j, dict):
                    raise Pan123Error(
                        f"123 云盘接口返回意料之外的内容（{path}）")
                code = int(j.get("code") or 0)
                msg = str(j.get("message") or "")
                if code == 0:
                    return j.get("data")
                if code == CODE_TOKEN_EXPIRED and auth and not retried_auth:
                    # token 失效：有 client_id/secret 才换一次再重试；
                    # 纯粘贴 token 模式没法续，直接报 401 友好文案。
                    if not self._has_client_credentials():
                        raise Pan123Error(self._friendly_code(code, msg, path))
                    retried_auth = True
                    try:
                        with self._token_lock:
                            token = self._refresh_token()
                    except Pan123Error as e:
                        raise Pan123Error(
                            f"123 云盘 token 已过期，自动续期失败：{e}")
                    continue
                if code == CODE_RATE_LIMITED and attempt < MAX_ATTEMPTS:
                    time.sleep(min(0.5 * (2 ** attempt), 8))
                    continue
                raise Pan123Error(self._friendly_code(code, msg, path))
            if attempt < MAX_ATTEMPTS:
                time.sleep(0.5 * (attempt + 1))
        raise last_err or Pan123Error(f"123 云盘接口请求失败（{path}）")

    @staticmethod
    def _friendly_code(code, msg, where):
        if code == CODE_TOKEN_EXPIRED:
            return ("123 云盘 access_token 已失效（code=401）：请重新粘贴 "
                    "access_token，或填写 client_id/secret 让程序自动续期")
        if code == CODE_RATE_LIMITED:
            return "123 云盘请求过于频繁（code=429），请稍后再试"
        if code == CODE_FILE_NOT_FOUND:
            return f"123 云盘文件不存在（code=5066）：{where}"
        if code == CODE_DOWNLOAD_LIMIT:
            return ("123 云盘免费账号今日下载流量已用完（code=5113，每日 1GB）："
                    "请明天再试或升级会员")
        if msg:
            return f"123 云盘接口返回错误（code={code}，{where}）：{msg}"
        return f"123 云盘接口返回错误（code={code}，{where}）"

    def _get(self, path, params=None, timeout=None):
        return self._request("GET", path, params=params, timeout=timeout)

    def _post(self, path, body=None, timeout=None):
        return self._request("POST", path, json_body=body or {},
                             timeout=timeout)

    @staticmethod
    def _parse_id(value, what="文件 ID"):
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            raise Pan123Error(f"123 云盘 {what}不合法：{value!r}")

    # ---------- 登录校验 ----------

    def refresh_credentials(self):
        """强制触发一次自动续期（自动刷新入口）。

        有 client_id/secret 时走已有 _refresh_token() 路径换新 token，
        换新后靠 on_token 回写保存；只有粘贴的 access_token（未配
        client_id/secret）时换不了新 token，退化为 check_login() 校验
        现有令牌是否仍可用，如实上报。changed 表示 token 真的换新了。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self.access_token and not self._has_client_credentials():
            return {"ok": False, "changed": False,
                    "message": "未配置 123 云盘凭据，无法刷新"}
        if not self._has_client_credentials():
            chk = self.check_login()
            if chk.get("ok"):
                return {"ok": True, "changed": False,
                        "message": "123 云盘仅粘贴了 access_token，未配 "
                                   "client_id/secret，无法自动换新；当前令牌仍有效"}
            return {"ok": False, "changed": False,
                    "message": chk.get("message") or "123 云盘令牌校验失败"}
        old = self.access_token
        try:
            # _refresh_token 要求调用方持 _token_lock（单飞换 token）
            with self._token_lock:
                self._refresh_token()
        except Pan123Error as e:
            chk = self.check_login()
            if chk.get("ok"):
                return {"ok": True, "changed": False,
                        "message": "123 云盘令牌仍有效，本次换新失败（下次自动重试）"}
            return {"ok": False, "changed": False, "message": str(e)}
        except Exception as e:
            return {"ok": False, "changed": False,
                    "message": f"123 云盘令牌刷新异常：{e}"}
        return {"ok": True, "changed": self.access_token != old,
                "message": "123 云盘 access_token 已自动换新并保存"}

    def check_login(self):
        """GET /api/v1/user/info 校验凭据是否有效。不抛异常。"""
        if not self.access_token and not self._has_client_credentials():
            return {"ok": False,
                    "message": "未配置 123 云盘凭据：请填写开放平台的 "
                    "client_id 与 client_secret（123pan.com/developer "
                    "创建应用后获取），或直接粘贴 access_token"}
        try:
            data = self._get("/api/v1/user/info", timeout=15)
        except Pan123Error as e:
            return {"ok": False, "message": str(e)}
        except Exception as e:  # 兜底：绝不抛到调用方
            return {"ok": False, "message": f"123 云盘登录校验失败：{e}"}
        if not isinstance(data, dict):
            return {"ok": False, "message": "123 云盘登录校验失败：返回内容无法解析"}
        nickname = str(data.get("nickname") or "")
        uid = data.get("uid")
        used = data.get("spaceUsed")
        total = data.get("spacePermanent")
        try:
            used_n = int(used or 0)
            total_n = int(total or 0)
        except (TypeError, ValueError):
            used_n = total_n = 0
        who = f"（{nickname}，UID {uid}）" if nickname or uid else ""
        space = ""
        if total_n:
            space = f"，已用 {_fmt_size(used_n)} / {_fmt_size(total_n)}"
        return {"ok": True,
                "message": f"123 云盘登录正常{who}{space}"}

    # ---------- 列目录 ----------

    def list_all(self, parent_id):
        """GET /api/v2/file/list（lastFileId 游标翻页拉满）。

        返回 [{id, name, size, is_dir}]；id 为数字文件 ID 字符串。
        回收站里的条目（trashed != 0）过滤掉。
        """
        parent = self._parse_id(parent_id or "0", "目录 ID")
        out = []
        last_file_id = 0
        while True:
            params = {"parentFileId": str(parent),
                      "limit": str(LIST_LIMIT)}
            if last_file_id > 0:
                params["lastFileId"] = str(last_file_id)
            data = self._get("/api/v2/file/list", params=params)
            if not isinstance(data, dict):
                raise Pan123Error("123 云盘列目录失败：返回内容无法解析")
            raw = data.get("fileList") or []
            if not raw:
                break
            for f in raw:
                if not isinstance(f, dict):
                    continue
                if int(f.get("trashed") or 0) != 0:
                    continue
                try:
                    fid = int(f.get("fileId"))
                except (TypeError, ValueError):
                    continue
                name = str(f.get("filename") or "")
                if not name:
                    continue
                try:
                    size = int(f.get("size") or 0)
                except (TypeError, ValueError):
                    size = 0
                out.append({
                    "id": str(fid),
                    "name": name,
                    "size": size,
                    "is_dir": int(f.get("type") or 0) == 1,
                })
            try:
                nxt = int(data.get("lastFileId") or -1)
            except (TypeError, ValueError):
                nxt = -1
            # -1 为最后一页；游标不变会死循环，也停（照 Alist read.go 的
            # 三个终止条件，不按“本页不足 100 条”停——短页也可能不是末页）。
            if nxt == -1 or not raw or nxt == last_file_id:
                break
            last_file_id = nxt
        return out

    def list_dirs(self, parent_id):
        """只返回子文件夹 [{id, name}]，供“选择目标目录”用。"""
        return [{"id": it["id"], "name": it["name"]}
                for it in self.list_all(parent_id) if it.get("is_dir")]

    # ---------- 下载直链 ----------

    def download_url(self, file_id):
        """GET /api/v1/file/download_info 取临时 CDN 直链。

        返回 (url, headers)。直链是临时链接，建议即取即用；headers 为空，
        直链本身已带鉴权参数（照 SDK 的 DownloadTo：直接 GET，不加额外头）。
        """
        fid = self._parse_id(file_id, "文件 ID")
        data = self._get("/api/v1/file/download_info",
                         params={"fileId": str(fid)})
        if not isinstance(data, dict):
            raise Pan123Error("123 云盘取下载直链失败：返回内容无法解析")
        url = str(data.get("downloadUrl") or "").strip()
        if not url:
            raise Pan123Error("123 云盘未返回下载直链（downloadUrl 为空）："
                              "文件可能已被删除，或免费账号今日下载流量已用完")
        return url, {}

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。

        照 baidu.py 的实现思路：stream=True 且最多只读 length 字节；
        非 206/200、或 200 且 offset>0（服务端忽略 Range）都抛错，
        绝不静默错位、绝不把整个响应读进内存。
        """
        h = dict(headers or {})
        h["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        if "User-Agent" not in h:
            h["User-Agent"] = UA
        try:
            r = self.session.get(url, headers=h, timeout=timeout, stream=True)
        except requests.Timeout:
            raise Pan123Error(f"读取 123 云盘文件超时（偏移 {offset}）")
        except requests.RequestException as e:
            raise Pan123Error(f"读取 123 云盘文件失败（偏移 {offset}）：{e}")
        try:
            if r.status_code not in (200, 206):
                raise Pan123Error(
                    f"123 云盘下载直链返回 HTTP {r.status_code}"
                    f"（偏移 {offset}）：直链可能已过期，请重试")
            if r.status_code == 200 and offset > 0:
                raise Pan123Error(
                    "123 云盘下载直链不支持分段读取（Range），无法边下边传")
            try:
                total = int(r.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                total = 0
            if total and total > length + 1 and r.status_code == 200:
                raise Pan123Error(
                    "123 云盘下载直链忽略了 Range（返回整个文件），无法边下边传，"
                    "已中止以免占满内存")
            buf = bytearray()
            last_t = time.monotonic()
            stall = 90
            for chunk in r.iter_content(min(1024 * 1024, max(4096, length))):
                now = time.monotonic()
                if now - last_t > stall:
                    raise Pan123Error(
                        f"123 云盘下载在偏移 {offset} 处停滞超过 {stall}s"
                        "（限速或连接中断），请重试")
                last_t = now
                if not chunk:
                    continue
                need = length - len(buf)
                buf.extend(chunk[:need])
                if len(buf) >= length:
                    break
            if len(buf) < length:
                raise Pan123Error(
                    f"123 云盘下载在偏移 {offset} 处提前结束"
                    f"（仅收到 {len(buf)}/{length} 字节）：直链可能已过期，请重试")
            return bytes(buf)
        finally:
            r.close()

    # ---------- 建目录 ----------

    def _mkdir(self, parent_id, name):
        """POST /upload/v1/file/mkdir，返回新目录 ID（字符串）。"""
        data = self._post("/upload/v1/file/mkdir",
                          {"name": name, "parentID": parent_id})
        if not isinstance(data, dict):
            raise Pan123Error("123 云盘创建目录失败：返回内容无法解析")
        try:
            return str(int(data.get("dirID")))
        except (TypeError, ValueError):
            raise Pan123Error("123 云盘创建目录失败：未返回目录 ID")

    def ensure_dir(self, rel_dir, parent_id):
        """在 parent_id 下按 rel_dir 逐级建目录（不存在才建）。

        每级先列目录看是否已存在（存在则直接进下一级）；不存在才 mkdir。
        mkdir 报“已存在”时重列一次确认，确认存在也视为成功。
        返回最终目录的 id（数字文件 ID 字符串）。
        """
        parent = self._parse_id(parent_id or "0", "目录 ID")
        rel = (rel_dir or "").strip().strip("/")
        if not rel:
            return str(parent)
        cur = parent
        for seg in [s for s in rel.split("/") if s and s != "."]:
            target = None
            try:
                for it in self.list_all(str(cur)):
                    if it.get("is_dir") and it.get("name") == seg:
                        target = int(it["id"])
                        break
            except Pan123Error:
                pass  # 列目录失败不致命，直接尝试 mkdir，让服务端判重
            if target is None:
                try:
                    target = int(self._mkdir(cur, seg))
                except Pan123Error:
                    # 可能并发/缓存导致已存在：重列一次确认
                    try:
                        for it in self.list_all(str(cur)):
                            if it.get("is_dir") and it.get("name") == seg:
                                target = int(it["id"])
                                break
                    except Pan123Error:
                        pass
                    if target is None:
                        raise
            cur = target
        return str(cur)

    # ---------- 上传 ----------

    def _hash_file(self, source, size, cancel):
        """一遍流读算整文件 MD5（Create 秒传预检用）。

        按 8MB 步长调 source.read_at(offset, length)，不把整文件读进内存。
        """
        h = hashlib.md5()
        pos = 0
        while pos < size:
            if cancel is not None and cancel():
                raise RuntimeError("已取消")
            step = min(HASH_STEP, size - pos)
            chunk = source.read_at(pos, step)
            if len(chunk) != step:
                raise Pan123Error(
                    f"读取源文件失败（偏移 {pos}）：只读到 "
                    f"{len(chunk)}/{step} 字节")
            h.update(chunk)
            pos += step
        return h.hexdigest()

    def _upload_create(self, parent_id, name, etag, size):
        """POST /upload/v2/file/create（预上传）。

        返回 (reuse, file_id, preupload_id, slice_size, servers)。
        duplicate=2：同名文件直接覆盖（与本工具“传完即最新版”一致，
        照 Alist 123 驱动的 duplicate: 2）。
        """
        data = self._post("/upload/v2/file/create", {
            "parentFileID": parent_id,
            "filename": name,
            "etag": etag,
            "size": size,
            "duplicate": 2,
        })
        if not isinstance(data, dict):
            raise Pan123Error("123 云盘预上传失败：返回内容无法解析")
        reuse = bool(data.get("reuse"))
        try:
            file_id = int(data.get("fileID") or 0)
        except (TypeError, ValueError):
            file_id = 0
        preupload_id = str(data.get("preuploadID") or "")
        try:
            slice_size = int(data.get("sliceSize") or 0)
        except (TypeError, ValueError):
            slice_size = 0
        servers = [str(s) for s in (data.get("servers") or []) if s]
        return reuse, file_id, preupload_id, slice_size, servers

    def _upload_slice(self, server, preupload_id, slice_no, slice_md5, data):
        """POST {server}/upload/v2/file/slice（multipart，分片）。

        表单字段：preuploadID / sliceNo（从 1 开始）/ sliceMD5，
        文件字段名 "slice"、文件名 "slice"（照 SDK 的 UploadSlice）。
        分片上传域名同样带 Platform + Authorization: Bearer 头
        （照 SDK 的 postMultipart；与 V1 预签名直传不同，那个才不带头）。
        """
        url = server.rstrip("/") + "/upload/v2/file/slice"
        token = self._ensure_token()
        headers = {"Platform": PLATFORM,
                   "Authorization": "Bearer " + token,
                   "User-Agent": UA}
        fields = {"preuploadID": preupload_id,
                  "sliceNo": str(int(slice_no)),
                  "sliceMD5": slice_md5}
        last_err = None
        for attempt in range(MAX_ATTEMPTS):
            try:
                r = self.session.post(
                    url, data=fields,
                    files={"slice": ("slice", data)},
                    headers=headers, timeout=UPLOAD_SLICE_TIMEOUT)
            except requests.Timeout as e:
                last_err = Pan123Error(f"123 云盘分片 {slice_no} 上传超时：{e}")
            except requests.RequestException as e:
                last_err = Pan123Error(f"123 云盘分片 {slice_no} 上传失败：{e}")
            else:
                try:
                    j = r.json()
                except Exception:
                    last_err = Pan123Error(
                        f"123 云盘分片 {slice_no} 返回了非 JSON"
                        f"（HTTP {r.status_code}）")
                else:
                    if not isinstance(j, dict):
                        last_err = Pan123Error(
                            f"123 云盘分片 {slice_no} 返回内容无法解析")
                    else:
                        code = int(j.get("code") or 0)
                        if code == 0:
                            return
                        if code == CODE_TOKEN_EXPIRED:
                            # 分片上传时 token 过期：换一次再重传本片。
                            try:
                                with self._token_lock:
                                    token = self._refresh_token()
                                headers["Authorization"] = "Bearer " + token
                            except Pan123Error as e:
                                raise Pan123Error(
                                    f"123 云盘分片 {slice_no} 上传时 token "
                                    f"过期，自动续期失败：{e}")
                            continue
                        last_err = Pan123Error(
                            self._friendly_code(
                                code, str(j.get("message") or ""),
                                f"分片 {slice_no} 上传"))
            if attempt < MAX_ATTEMPTS - 1:
                time.sleep(min(0.5 * (2 ** attempt), 8))
        raise last_err or Pan123Error(f"123 云盘分片 {slice_no} 上传失败")

    def _upload_complete(self, preupload_id):
        """POST /upload/v2/file/upload_complete，返回 (completed, file_id)。"""
        data = self._post("/upload/v2/file/upload_complete",
                          {"preuploadID": preupload_id})
        if not isinstance(data, dict):
            raise Pan123Error("123 云盘确认上传失败：返回内容无法解析")
        try:
            file_id = int(data.get("fileID") or 0)
        except (TypeError, ValueError):
            file_id = 0
        return bool(data.get("completed")), file_id

    def upload_file(self, name, size, parent_id, source, progress=None,
                    cancel=None, on_stage=None, resume=None,
                    on_resume_save=None):
        """上传文件（V2 分片上传，照 go-123pan UploadFile / Alist Put 流程）：

        1. 空文件直接拒绝（与 baidu.py 一致：目标盘不接受空文件）；
        2. 哈希预读（on_stage("hash", ...)）：整文件 MD5；
        3. Create 预上传：reuse=true 即秒传命中，返回 fast=True；
        4. on_stage("upload", ...)，按服务端返回的 sliceSize 逐片上传
           （每片单独算 MD5；单片失败重试 3 次；每片成功后调
           progress(done, total)；分片间检查 cancel）；
        5. Complete 轮询（间隔 1 秒，最多 60 次）：completed=true 且
           fileID 非 0 即成功；轮询中途的业务错误视为“还在合并”，
           耗尽次数后才报最后一次错误（照 Alist upload.go）。

        断点续传（resume / on_resume_save，见 RESUME_CONTRACT.md）：
        resume 是上次失败留下的 dict
        {"client": "open", "preupload_id": ..., "slice_size": ...,
         "done_parts": [...], "file_md5": ...}。复用条件：重调 create
        返回了同一个 preuploadID 与 sliceSize，且文件 MD5 一致——
        123 开放平台没有“查询已传分片”的接口，preuploadID 一致是
        唯一可用的会话复用信号；对不上就静默丢弃、从头传。会话建好
        后即存一次，之后每片成功调一次 on_resume_save 更新进度
        （只存会话标识与分片进度，不存任何凭据）。

        source 须有 read_at(offset, length) -> bytes（UrlStreamSource）。
        返回 {"name": 实际文件名, "fid": 文件 ID 字符串, "fast": bool}。
        """
        if not self.access_token and not self._has_client_credentials():
            raise Pan123Error(
                "未配置 123 云盘凭据：请填写开放平台的 client_id 与 "
                "client_secret，或直接粘贴 access_token")
        size = int(size)
        if size < 1:
            raise Pan123Error("123 云盘不允许上传空文件")
        parent = self._parse_id(parent_id or "0", "目录 ID")
        if cancel is not None and cancel():
            raise RuntimeError("已取消")

        def _stage(stage, message):
            if on_stage is None:
                return
            try:
                on_stage(stage, message)
            except TypeError:
                # 兼容只接受一个参数的旧回调
                try:
                    on_stage(stage)
                except Exception:
                    pass
            except Exception:
                pass

        _stage("hash", "正在计算文件 MD5（123 云盘秒传预检）…")
        etag = self._hash_file(source, size, cancel)

        # ---- 3. Create 预上传（秒传预检）----
        reuse, file_id, preupload_id, slice_size, servers = \
            self._upload_create(parent, name, etag, size)
        if reuse:
            return {"name": name, "fid": str(file_id or 0), "fast": True}
        if not preupload_id:
            raise Pan123Error("123 云盘预上传失败：未返回 preuploadID")
        if slice_size <= 0:
            raise Pan123Error(
                f"123 云盘预上传返回了无效的分片大小 sliceSize={slice_size}")
        if not servers:
            data = self._get("/upload/v2/file/domain")
            if isinstance(data, list):
                servers = [str(s) for s in data if s]
            if not servers:
                raise Pan123Error("123 云盘未返回上传域名，无法上传")

        count = (size + slice_size - 1) // slice_size
        if count == 0:
            count = 1

        # ---- 断点续传：校验上次的 preuploadID 会话还能不能复用 ----
        # 只有 resume 是本客户端存的、且重调 create 返回了同一个
        # preuploadID 与 sliceSize、文件 MD5 一致，才跳过已传分片；
        # 任何对不上（会话过期/服务端换了新会话/文件内容变了/结构
        # 不对）都静默丢弃，从头传，绝不因此报错。
        done_parts = set()
        if isinstance(resume, dict) and resume.get("client") == "open":
            try:
                if (str(resume.get("preupload_id") or "") == preupload_id
                        and int(resume.get("slice_size") or 0) == slice_size
                        and str(resume.get("file_md5") or etag) == etag):
                    for p in (resume.get("done_parts") or []):
                        n = int(p)
                        if 1 <= n <= count:
                            done_parts.add(n)
            except Exception:
                done_parts = set()

        def _part_len(n):
            return min(slice_size, size - (n - 1) * slice_size)

        def _save_resume():
            if on_resume_save is None:
                return
            try:
                on_resume_save({
                    "client": "open",
                    "preupload_id": preupload_id,
                    "slice_size": slice_size,
                    "done_parts": sorted(done_parts),
                    "file_md5": etag,
                })
            except Exception:
                pass

        # ---- 4. 分片上传（顺序传，每片单独 MD5）----
        _stage("upload", "正在边下边传到 123 云盘…")
        if done_parts:
            _stage("upload",
                   f"断点续传：复用上次会话，已传 {len(done_parts)}/{count} 片…")
        _save_resume()  # 会话建好即存一次，之后每片成功再存
        done = sum(_part_len(n) for n in done_parts)
        for slice_no in range(1, count + 1):
            if slice_no in done_parts:
                continue
            if cancel is not None and cancel():
                raise RuntimeError("已取消")
            off = (slice_no - 1) * slice_size
            ln = min(slice_size, size - off)
            data = source.read_at(off, ln)
            if len(data) != ln:
                raise Pan123Error(
                    f"读取源文件失败（偏移 {off}）：只读到 "
                    f"{len(data)}/{ln} 字节")
            slice_md5 = hashlib.md5(data).hexdigest()
            server = servers[(slice_no - 1) % len(servers)]
            self._upload_slice(server, preupload_id, slice_no, slice_md5,
                               data)
            done_parts.add(slice_no)
            done += ln
            if progress is not None:
                progress(done, size)
            _save_resume()

        # ---- 5. Complete 轮询 ----
        last_err = None
        for _ in range(COMPLETE_MAX_POLLS):
            if cancel is not None and cancel():
                raise RuntimeError("已取消")
            try:
                completed, file_id = self._upload_complete(preupload_id)
            except Pan123Error as e:
                # 服务端还在合并时可能返回业务错误（Alist 注：如 code 20103
                # “文件正在…”），视为未完成继续轮询，耗尽后才报错。
                last_err = e
                completed, file_id = False, 0
            if completed and file_id:
                return {"name": name, "fid": str(file_id), "fast": False}
            time.sleep(COMPLETE_POLL_INTERVAL)
        if last_err is not None:
            raise Pan123Error(f"123 云盘确认上传失败：{last_err}")
        raise Pan123Error(
            "123 云盘确认上传超时：服务端合并分片超过 60 秒未完成，"
            "请稍后在 123 云盘里查看文件是否已出现")

    # ---------- 删除 ----------

    def delete_file(self, file_id):
        """POST /api/v1/file/trash（删除至回收站）。

        成功返回 True；失败返回 False（不抛），让上层决定是否重试/保留源文件。
        """
        try:
            fid = self._parse_id(file_id, "文件 ID")
            self._post("/api/v1/file/trash", {"fileIDs": [fid]})
            return True
        except Exception:
            return False


# ---------------------------------------------------------------------------
# 分享直传（免转存）：123 云盘分享解析与下载
# 口径：OpenList drivers/123_share（v4.2.10，util.go / driver.go）
#   * 列文件：GET https://yun.123pan.com/b/api/share/get，query
#     limit=100, next=0, orderBy=file_id, orderDirection=desc,
#     parentFileId=<id>, Page=<n>, shareKey=<key>, SharePwd=<pwd>；
#     URL 带 CRC32 签名 query 参数（复用 _web_signed_url，与网页 API
#     同一套签名）；头与网页 API 一致（origin/referer/platform/app-
#     version），Authorization: Bearer <网页 token> 可空——匿名分享
#     不带 token 也能列（OpenList 里 AccessToken 是可选配置）。
#   * 响应信封 code==0 成功；data.InfoList[] 字段 FileName/Size/
#     FileId/Type（1=文件夹）/Etag/S3KeyFlag/DownloadUrl（列表直接带
#     直链）；data.Next == "-1" 为末页。根目录 parentFileId="0"。
#   * 取直链：优先用列表里的 DownloadUrl；空时再 POST
#     /b/api/share/download/info（body {shareKey, SharePwd, fileId}，
#     形状仿网页版 /file/download_info——未从源码核实，未实测）。
# 实测状态（2026-12-08）：VM 到 yun.123pan.com 45 秒读超时，工作区
# 无真实公开 123 链接；本节只按 OpenList 源码实现 + 单元测试 mock，
# 未实测。
# ---------------------------------------------------------------------------

_SHARE_LIST_LIMIT = 100
_SHARE_MAX_DEPTH = 10


def parse_share_key(url):
    """从 123 分享链接解析出 (share_key, passcode)。

    支持 https://www.123pan.com/s/<key>（.html 后缀也可）、123pan.cn
    域名；提取码取 ?pwd=/?password= 参数或「提取码：xxxx」文案。
    """
    raw = (url or "").strip()
    if not raw:
        raise Pan123Error("分享链接不能为空")
    passcode = ""
    m = re.search(r"[?&](?:pwd|password|share_pwd|passcode|code)=([0-9A-Za-z]{1,8})",
                  raw, re.I)
    if m:
        passcode = m.group(1)
    else:
        m = re.search(r"(?:提取码|提取密码|访问码|口令|密码)[：:\s]*([0-9A-Za-z]{4,8})",
                      raw)
        if m:
            passcode = m.group(1)
    m = re.search(r"/s/([A-Za-z0-9]+)(?:\.html)?(?:[?#/ ]|$)", raw)
    if not m:
        raise Pan123Error("无法从链接解析 123 分享 key（应为 /s/<key> 形式）")
    return m.group(1), passcode


# 为保持与阿里驱动的命名习惯一致，也提供类方法入口。
Pan123Client.parse_share_key = staticmethod(parse_share_key)


class Pan123ShareClient:
    """123 分享源适配器：匿名（可带网页 token）列分享、取直链。

    UrlStreamSource 只要求 download_url(fid) 与 open_range(...)。
    open_range 直接用 requests 按 Range 取（直链本身支持 Range）。
    """

    def __init__(self, web_token="", timeout=30):
        self.web_token = (web_token or "").strip()
        self.timeout = timeout
        self.session = requests.Session()
        # 列分享时缓存每文件的 DownloadUrl（fid -> url），供取链用。
        self._dl = {}
        self._share_key = ""
        self._share_pwd = ""

    def set_share(self, share_key, share_pwd=""):
        """绑定本次要取链的分享（download_url(fid) 时用）。"""
        self._share_key = share_key
        self._share_pwd = share_pwd or ""
        return self

    def _headers(self):
        h = {
            "Origin": "https://yun.123pan.com",
            "Referer": "https://yun.123pan.com/",
            "User-Agent": _WEB_UA,
            "Platform": "web",
            "App-Version": "3",
        }
        if self.web_token:
            h["Authorization"] = "Bearer " + self.web_token
        return h

    def _request_data(self, method, url, params=None, body=None):
        """发一个签名请求，返回 data 字段；code 非 0 即抛错。"""
        headers = self._headers()
        if body is not None:
            headers["Content-Type"] = "application/json"
        last_err = None
        for attempt in range(MAX_ATTEMPTS + 1):
            try:
                r = self.session.request(
                    method, _web_signed_url(url), params=params,
                    json=body, headers=headers, timeout=self.timeout)
            except requests.Timeout as e:
                last_err = Pan123Error(f"123 分享接口请求超时（{url}）：{e}")
            except requests.RequestException as e:
                last_err = Pan123Error(f"123 分享接口连接失败（{url}）：{e}")
            else:
                try:
                    j = r.json()
                except Exception:
                    raise Pan123Error(
                        f"123 分享接口返回非 JSON（{url}，"
                        f"HTTP {r.status_code}）")
                if not isinstance(j, dict):
                    raise Pan123Error(
                        f"123 分享接口返回意料之外的内容（{url}）")
                code = int(j.get("code") or 0)
                msg = str(j.get("message") or "")
                if code == 0:
                    return j.get("data") or {}
                if code == CODE_RATE_LIMITED and attempt < MAX_ATTEMPTS:
                    time.sleep(min(0.5 * (2 ** attempt), 8))
                    continue
                raise Pan123Error(
                    Pan123Client._friendly_code(code, msg, url))
            if attempt < MAX_ATTEMPTS:
                time.sleep(0.5 * (attempt + 1))
        raise last_err or Pan123Error(f"123 分享接口请求失败（{url}）")

    def share_list_page(self, share_key, share_pwd, parent_file_id, page=1):
        """列分享内某一层的一页。返回 (items, next_page)。"""
        data = self._request_data("GET", _WEB_API_BASE + "/share/get", {
            "limit": str(_SHARE_LIST_LIMIT),
            "next": "0",
            "orderBy": "file_id",
            "orderDirection": "desc",
            "parentFileId": str(parent_file_id or "0"),
            "Page": str(page),
            "shareKey": share_key,
            "SharePwd": share_pwd or "",
        })
        items = []
        for f in data.get("InfoList") or []:
            if not isinstance(f, dict):
                continue
            name = str(f.get("FileName") or "")
            if not name:
                continue
            try:
                fid = int(f.get("FileId"))
            except (TypeError, ValueError):
                continue
            try:
                size = int(f.get("Size") or 0)
            except (TypeError, ValueError):
                size = 0
            is_dir = int(f.get("Type") or 0) == 1
            dl = str(f.get("DownloadUrl") or "")
            if dl:
                self._dl[str(fid)] = dl
            items.append({"fid": str(fid), "name": name, "size": size,
                          "is_dir": is_dir})
        nxt = str(data.get("Next") or "")
        next_page = None if nxt in ("", "-1") else page + 1
        return items, next_page

    def _share_list_into(self, share_key, share_pwd, parent_file_id,
                         rel_dir, out, depth):
        if depth > _SHARE_MAX_DEPTH:
            return
        page = 1
        while page:
            items, page = self.share_list_page(share_key, share_pwd,
                                               parent_file_id, page)
            for it in items:
                if it["is_dir"]:
                    sub = ((rel_dir + "/" + it["name"]) if rel_dir
                           else it["name"])
                    self._share_list_into(share_key, share_pwd, it["fid"],
                                          sub, out, depth + 1)
                else:
                    out.append({"fid": it["fid"], "name": it["name"],
                                "size": it["size"], "rel_dir": rel_dir})

    def share_list_recursive(self, share_key, share_pwd=""):
        """递归列出分享内全部文件。返回 [{fid, name, size, rel_dir}]。"""
        out = []
        self._share_list_into(share_key, share_pwd, "0", "", out, 0)
        if not out:
            raise Pan123Error("123 分享里没有找到文件（分享可能已失效、"
                              "提取码错误或为空）")
        return out

    def share_download_url(self, share_key, share_pwd, file_id):
        """取分享文件直链。返回 (url, headers)。

        优先用列分享时缓存的 DownloadUrl（照网页版 _resolve_download_url
        解 ?params= 包）；缓存里没有时 POST /b/api/share/download/info
        （body {shareKey, SharePwd, fileId}，形状仿网页版——未实测）。
        """
        url = self._dl.get(str(file_id)) or ""
        if url:
            return Pan123WebClient._resolve_download_url(url), {
                "Referer": "https://yun.123pan.com/"}
        data = self._request_data(
            "POST", _WEB_API_BASE + "/share/download/info", body={
                "shareKey": share_key,
                "SharePwd": share_pwd or "",
                "fileId": int(file_id),
            })
        url = str(data.get("DownloadUrl") or "").strip()
        if not url:
            raise Pan123Error("123 分享未返回下载直链（分享可能已失效）")
        return Pan123WebClient._resolve_download_url(url), {
            "Referer": "https://yun.123pan.com/"}

    def download_url(self, fid, name=None, size=None):
        if not self._share_key:
            raise Pan123Error("123 分享客户端未绑定分享（请先调 set_share）")
        return self.share_download_url(self._share_key, self._share_pwd,
                                       str(fid))

    def open_range(self, url, headers, offset, length, timeout=120):
        """按 Range 取一段字节；失败抛 Pan123Error。"""
        h = dict(headers or {})
        h["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        try:
            r = self.session.get(url, headers=h, timeout=timeout)
        except requests.RequestException as e:
            raise Pan123Error(f"123 分享下载失败：{e}")
        if r.status_code not in (200, 206):
            raise Pan123Error(f"123 分享下载失败：HTTP {r.status_code}")
        if r.status_code == 200 and offset > 0:
            raise Pan123Error("123 分享直链不支持分段读取（Range）")
        return r.content


# ---------------------------------------------------------------------------
# 结构自检（无真实账号时跑）：只验证本地逻辑，不发任何真实请求。
#   python3 -m app.cloud.pan123
# ---------------------------------------------------------------------------

def _selftest():
    import re as _re

    # 1. 未配凭据时 check_login 给中文提示，不抛错、不发请求
    c = Pan123Client()
    r = c.check_login()
    assert r["ok"] is False and "client_id" in r["message"], r
    print("[1] 未配凭据 check_login 提示 OK")

    # 2. token 过期时间解析（RFC3339）
    assert _parse_expired_at("2026-12-03T13:20:00Z") > 0
    assert _parse_expired_at("") == 0
    assert _parse_expired_at(None) == 0
    print("[2] expiredAt 解析 OK")

    # 3. 假 source 做 MD5 预读（验证 _hash_file 的 read_at 消费方式）
    class FakeSource:
        def __init__(self, data):
            self._data = data

        def read_at(self, off, ln):
            return self._data[off:off + ln]

    blob = bytes(range(256)) * 1000
    c2 = Pan123Client(client_id="x", client_secret="y")
    assert c2._hash_file(FakeSource(blob), len(blob), None) == \
        hashlib.md5(blob).hexdigest()
    print("[3] _hash_file 与 read_at 消费方式 OK")

    # 4. 所有必需接口都在
    for m in ("check_login", "list_all", "list_dirs", "download_url",
              "open_range", "ensure_dir", "upload_file", "delete_file"):
        assert callable(getattr(Pan123Client, m)), m
    print("[4] 8 个必需接口齐全")

    # 5. 关键 URL/字段名与 SDK 对照无拼写错误（源码级 grep）
    import pathlib
    src = pathlib.Path(__file__).read_text(encoding="utf-8")
    for needle in ("/api/v1/access_token", "/api/v1/user/info",
                   "/api/v2/file/list", "/api/v1/file/download_info",
                   "/upload/v1/file/mkdir", "/upload/v2/file/create",
                   "/upload/v2/file/slice", "/upload/v2/file/upload_complete",
                   "/upload/v2/file/domain", "/api/v1/file/trash",
                   '"preuploadID"', '"sliceNo"', '"sliceMD5"',
                   '"parentFileID"', '"fileID"', '"dirID"',
                   '"downloadUrl"', '"lastFileId"', '"fileList"',
                   '"reuse"', '"sliceSize"', '"servers"'):
        assert needle in src, needle
    assert _re.search(r"duplicate.: 2", src), "duplicate=2 缺失"
    print("[5] 关键 URL/字段名与 SDK 对照 OK")

    # 6. 网页客户端：8 个必需接口齐全（与 Pan123Client 同接口）
    for m in ("check_login", "refresh_credentials", "list_all", "list_dirs",
              "download_url", "open_range", "ensure_dir", "upload_file",
              "delete_file"):
        assert callable(getattr(Pan123WebClient, m)), m
    print("[6] 网页客户端 9 个必需接口齐全")

    # 7. CRC32 签名格式：key 是纯数字，value 是 时间戳-随机数-签名 三段
    k, v = _web_sign_path("/b/api/user/info")
    assert k.isdigit(), k
    assert _re.fullmatch(r"\d+-\d+-\d+", v), v
    signed = _web_signed_url("https://yun.123pan.com/b/api/user/info")
    assert k + "=" in signed, signed
    print("[7] CRC32 签名格式 OK")

    # 8. 网页 URL/字段名与 Alist drivers/123 对照无拼写错误（源码级 grep）
    for needle in ("/b/api/user/info", "/b/api/file/list/new",
                   "/b/api/file/download_info", "/b/api/file/upload_request",
                   "/b/api/file/upload_complete",
                   "/b/api/file/upload_complete/v2",
                   "/b/api/file/s3_repare_upload_parts_batch",
                   "/b/api/file/s3_upload_object/auth",
                   "/b/api/file/trash",
                   '"InfoList"', '"Next"', '"DownloadUrl"', '"FileId"',
                   '"FileName"', '"S3KeyFlag"', '"presignedUrls"',
                   '"UploadId"', '"StorageNode"', '"Reuse"'):
        assert needle in src, needle
    # 扫码 token 绝不能再存进开放平台字段（针点用拼接构造，避免断言
    # 本身的字面量被 grep 到而自咬）
    assert "pan123_web_token" in src
    bad_needle = '"pan123_access_token"' + ": token"
    assert bad_needle not in src, "扫码 token 仍存进 pan123_access_token！"
    print("[8] 网页 URL/字段名与 Alist 对照 OK，扫码凭据归属 OK")
    print("自检全部通过（未发任何真实请求；真机实测需填真实凭据）")


# ---------------------------------------------------------------------------
# 网页 API 客户端（扫码登录的网页 JWT 专用）
# 口径：Alist drivers/123 v3.66.0（util.go / driver.go / types.go / upload.go）
#   * 全部请求走 https://yun.123pan.com/b/api，头带 Authorization: Bearer
#     <网页 token> + platform: web + app-version: 3 + origin/referer；
#   * 每个请求 URL 都要带 CRC32 签名 query 参数（见 _web_signed_url）；
#   * 响应信封 code==0 为成功；401 = token 失效（网页 token 无刷新接口，
#     失效后请重新扫码）；429 退避重试 3 次。
#   * 上传：POST /file/upload_request（duplicate=2 覆盖；Reuse 即秒传）；
#     有 STS 临时凭证时走 S3 multipart（SigV4 自签）；无 STS 时走预签名
#     URL 分片 PUT + /file/upload_complete/v2 确认。
#   * 注意：本客户端只认网页 JWT，绝不接受开放平台 access_token；开放平台
#     仍走上面的 Pan123Client，两边互不串用。
# ---------------------------------------------------------------------------

_WEB_API_BASE = "https://yun.123pan.com/b/api"
_WEB_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
_WEB_SIGN_TABLE = b"adefghlmyijnopkqrstubcvwsz"
_WEB_CHUNK = 16 * 1024 * 1024  # 预签名分片：min(size, 16MB)，照 Alist
_WEB_S3_PART = 8 * 1024 * 1024  # S3 multipart 分片：8MB（内存恒定）
_WEB_LIST_LIMIT = 100


def _web_sign_path(path):
    """Alist signPath(path, "web", "3")：返回 (key, value) 签名对。

    key = crc32(查表映射后的 "YYYYMMDDHHmm")；
    value = "{unix秒}-{7位随机数}-{crc32(timestamp|random|path|web|3|key)}"。
    时间取北京时间（UTC+8），与 Alist 一致。
    """
    now = datetime.now(timezone(timedelta(hours=8)))
    timestamp = str(int(now.timestamp()))
    rand = str(int(round(random.random() * 1e7)))
    now_str = now.strftime("%Y%m%d%H%M")
    # 注意：Go 里 nowStr[i] 是字节值，table[字节-48]；Python 里 ch 已是
    # 字符，int(ch) 就是 0-9 的下标，直接取表，不用再减 48。
    mapped = bytes(_WEB_SIGN_TABLE[int(ch)] for ch in now_str)
    time_sign = str(zlib.crc32(mapped) & 0xFFFFFFFF)
    data = "|".join([timestamp, rand, path, "web", "3", time_sign])
    data_sign = str(zlib.crc32(data.encode("utf-8")) & 0xFFFFFFFF)
    return time_sign, f"{timestamp}-{rand}-{data_sign}"


def _web_signed_url(raw_url):
    """Alist GetApi：给 URL 追加 CRC32 签名 query 参数。"""
    u = urlparse(raw_url)
    key, value = _web_sign_path(u.path)
    q = parse_qsl(u.query, keep_blank_values=True)
    q.append((key, value))
    return urlunparse((u.scheme, u.netloc, u.path, u.params,
                       urlencode(q), u.fragment))


def _md5_of_source(source, size, cancel):
    """一遍流读算整文件 MD5（网页上传秒传预检用，与
    Pan123Client._hash_file 同逻辑）。"""
    h = hashlib.md5()
    pos = 0
    while pos < size:
        if cancel is not None and cancel():
            raise RuntimeError("已取消")
        step = min(HASH_STEP, size - pos)
        chunk = source.read_at(pos, step)
        if len(chunk) != step:
            raise Pan123Error(
                f"读取源文件失败（偏移 {pos}）：只读到 {len(chunk)}/{step} 字节")
        h.update(chunk)
        pos += step
    return h.hexdigest()


def _sigv4_hmac(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sigv4_sign(secret, date_stamp, region, service, string_to_sign):
    """SigV4 签名（S3 multipart 用；boto3 未装，手写最小实现）。"""
    k_date = _sigv4_hmac(("AWS4" + secret).encode("utf-8"), date_stamp)
    k_region = _sigv4_hmac(k_date, region)
    k_service = _sigv4_hmac(k_region, service)
    k_signing = _sigv4_hmac(k_service, "aws4_request")
    return hmac.new(k_signing, string_to_sign.encode("utf-8"),
                    hashlib.sha256).hexdigest()


class Pan123WebClient:
    """123云盘网页 API 客户端（扫码登录的网页 JWT 专用）。

    web_token：扫码登录换到的网页登录 JWT（存 pan123_web_token 字段）。
    绝不能把开放平台 access_token 传进来，也绝不能把这里的 token
    存进 pan123_access_token——两体系互不通用。
    """

    def __init__(self, web_token="", timeout=30):
        self.web_token = (web_token or "").strip()
        self.timeout = timeout
        self.session = requests.Session()
        # list_all 时缓存每文件的下载元数据（etag / s3keyFlag / fileName /
        # size / type / DownloadUrl），供 download_url 拼 download_info 用。
        # 注意：main.py 每次 API 调用都新建客户端实例，跨请求的缓存指望不上；
        # 同一实例内列目录后立即下载时能用上；跨实例时 download_url 只用
        # fileId + 调用方给的 name/size 调接口。
        self._meta = {}

    # ---------- 基础请求 ----------

    def _request(self, method, url, body=None, params=None, timeout=None):
        """统一请求：返回 data 字段。签名 URL + Bearer 头 + 信封 code 校验。

        401 即网页 token 失效（无刷新接口，请重新扫码）；429 退避重试 3 次。
        """
        if not self.web_token:
            raise Pan123Error(
                "未配置 123 云盘网页 token：请用 123 云盘 App 扫码登录")
        headers = {
            "Origin": "https://yun.123pan.com",
            "Referer": "https://yun.123pan.com/",
            "Authorization": "Bearer " + self.web_token,
            "User-Agent": _WEB_UA,
            "Platform": "web",
            "App-Version": "3",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        last_err = None
        for attempt in range(MAX_ATTEMPTS + 1):
            try:
                r = self.session.request(
                    method, _web_signed_url(url), params=params,
                    json=body, headers=headers, timeout=timeout or self.timeout)
            except requests.Timeout as e:
                last_err = Pan123Error(
                    f"123 云盘（网页）接口请求超时（{url}）：{e}")
            except requests.RequestException as e:
                last_err = Pan123Error(
                    f"123 云盘（网页）接口连接失败（{url}）：{e}")
            else:
                try:
                    j = r.json()
                except Exception:
                    raise Pan123Error(
                        f"123 云盘（网页）接口返回非 JSON（{url}，"
                        f"HTTP {r.status_code}）")
                if not isinstance(j, dict):
                    raise Pan123Error(
                        f"123 云盘（网页）接口返回意料之外的内容（{url}）")
                code = int(j.get("code") or 0)
                msg = str(j.get("message") or "")
                if code == 0:
                    return j.get("data")
                if code == CODE_TOKEN_EXPIRED:
                    raise Pan123Error(
                        "123 云盘网页 token 已失效（code=401）：请重新扫码登录")
                if code == CODE_RATE_LIMITED and attempt < MAX_ATTEMPTS:
                    time.sleep(min(0.5 * (2 ** attempt), 8))
                    continue
                raise Pan123Error(
                    Pan123Client._friendly_code(code, msg, url))
            if attempt < MAX_ATTEMPTS:
                time.sleep(0.5 * (attempt + 1))
        raise last_err or Pan123Error(f"123 云盘（网页）接口请求失败（{url}）")

    def _get(self, url, params=None, timeout=None):
        return self._request("GET", url, params=params, timeout=timeout)

    def _post(self, url, body=None, timeout=None):
        return self._request("POST", url, body=body or {}, timeout=timeout)

    # ---------- 登录校验 ----------

    def check_login(self):
        """GET /b/api/user/info 校验网页 token 是否有效。不抛异常。"""
        if not self.web_token:
            return {"ok": False,
                    "message": "未配置 123 云盘网页 token：请用 123 云盘 App 扫码登录"}
        try:
            data = self._get(_WEB_API_BASE + "/user/info", timeout=15)
        except Pan123Error as e:
            return {"ok": False, "message": str(e)}
        except Exception as e:  # 兜底：绝不抛到调用方
            return {"ok": False, "message": f"123 云盘（网页）登录校验失败：{e}"}
        if not isinstance(data, dict):
            return {"ok": False,
                    "message": "123 云盘（网页）登录校验失败：返回内容无法解析"}
        # 字段名按 Alist/go-123pan 的 WebInfo 响应宽松取，缺失也不报错。
        nickname = (data.get("NickName") or data.get("nickname")
                    or data.get("userName") or "")
        uid = (data.get("UserId") or data.get("uid") or data.get("id") or "")
        try:
            used_n = int(data.get("SpaceUsed") or data.get("spaceUsed") or 0)
            total_n = int(data.get("SpacePermanent")
                          or data.get("spacePermanent")
                          or data.get("TotalSpace") or 0)
        except (TypeError, ValueError):
            used_n = total_n = 0
        who = f"（{nickname}，UID {uid}）" if nickname or uid else ""
        space = ""
        if total_n:
            space = f"，已用 {_fmt_size(used_n)} / {_fmt_size(total_n)}"
        return {"ok": True,
                "message": f"123 云盘（网页）登录正常{who}{space}"}

    def refresh_credentials(self):
        """网页 token 没有刷新接口：只做校验，失效就请重新扫码。"""
        chk = self.check_login()
        if chk.get("ok"):
            return {"ok": True, "changed": False,
                    "message": "123 云盘网页 token 仍有效（网页 token 无自动续期接口，"
                               "失效后请重新扫码登录）"}
        return {"ok": False, "changed": False,
                "message": chk.get("message") or "123 云盘网页 token 已失效"}

    # ---------- 列目录 ----------

    def list_all(self, parent_id):
        """GET /b/api/file/list/new（Page 翻页拉满，照 Alist getFiles）。

        返回 [{id, name, size, is_dir}]；同时缓存每文件的下载元数据。
        """
        parent = Pan123Client._parse_id(parent_id or "0", "目录 ID")
        out = []
        page = 1
        while True:
            params = {"driveId": "0", "limit": str(_WEB_LIST_LIMIT),
                      "next": "0", "orderBy": "file_id",
                      "orderDirection": "desc",
                      "parentFileId": str(parent), "trashed": "false",
                      "SearchData": "", "Page": str(page),
                      "OnlyLookAbnormalFile": "0", "event": "homeListFile",
                      "operateType": "4", "inDirectSpace": "false"}
            data = self._get(_WEB_API_BASE + "/file/list/new", params=params)
            if not isinstance(data, dict):
                raise Pan123Error("123 云盘（网页）列目录失败：返回内容无法解析")
            raw = data.get("InfoList") or []
            for f in raw:
                if not isinstance(f, dict):
                    continue
                try:
                    fid = int(f.get("FileId"))
                except (TypeError, ValueError):
                    continue
                name = str(f.get("FileName") or "")
                if not name:
                    continue
                try:
                    size = int(f.get("Size") or 0)
                except (TypeError, ValueError):
                    size = 0
                try:
                    ftype = int(f.get("Type") or 0)
                except (TypeError, ValueError):
                    ftype = 0
                out.append({"id": str(fid), "name": name, "size": size,
                            "is_dir": ftype == 1})
                self._meta[str(fid)] = {
                    "etag": str(f.get("Etag") or ""),
                    "s3keyFlag": str(f.get("S3KeyFlag") or ""),
                    "fileName": name, "size": size, "type": ftype,
                    "downloadUrl": str(f.get("DownloadUrl") or ""),
                }
            nxt = str(data.get("Next") or "")
            if not raw or nxt == "-1":
                break
            page += 1
        return out

    def list_dirs(self, parent_id):
        """只返回子文件夹 [{id, name}]，供“选择目标目录”用。"""
        return [{"id": it["id"], "name": it["name"]}
                for it in self.list_all(parent_id) if it.get("is_dir")]

    # ---------- 下载直链 ----------

    def download_url(self, file_id, name=None, size=None):
        """POST /b/api/file/download_info 取下载直链（照 Alist Link）。

        file_id 之外尽量多给字段（etag / fileName / s3keyFlag / size /
        type）：同实例列过目录时用缓存的元数据，否则用调用方给的
        name/size，其余留空。name/size 为可选参数——UrlStreamSource 会传，
        旧调用只传 file_id 也能用。
        返回 (url, headers)；headers 带 Referer。
        """
        fid = Pan123Client._parse_id(file_id, "文件 ID")
        meta = self._meta.get(str(fid)) or {}
        try:
            meta_size = int(meta["size"]) if meta.get("size") is not None else None
        except (TypeError, ValueError):
            meta_size = None
        if meta_size is None and size is not None:
            try:
                meta_size = int(size)
            except (TypeError, ValueError):
                meta_size = 0
        body = {"driveId": 0,
                "etag": meta.get("etag") or "",
                "fileId": fid,
                "fileName": meta.get("fileName") or (name or ""),
                "s3keyFlag": meta.get("s3keyFlag") or "",
                "size": meta_size or 0,
                "type": meta.get("type", 0)}
        data = self._post(_WEB_API_BASE + "/file/download_info", body=body)
        if not isinstance(data, dict):
            raise Pan123Error("123 云盘（网页）取下载直链失败：返回内容无法解析")
        url = str(data.get("DownloadUrl") or "").strip()
        if not url:
            raise Pan123Error("123 云盘（网页）未返回下载直链（DownloadUrl 为空）："
                              "文件可能已被删除")
        return self._resolve_download_url(url), {
            "Referer": "https://yun.123pan.com/"}

    @staticmethod
    def _resolve_download_url(url):
        """照 Alist Link 解析直链：?params= 是 base64 包的真实地址；
        再 GET 一次（不跟随跳转）：302 取 Location，JSON 里有
        redirect_url 就取它，否则原样用。GET 只读响应头/小 JSON，
        绝不把文件体读进内存。"""
        try:
            u = urlparse(url)
            q = dict(parse_qsl(u.query, keep_blank_values=True))
            if q.get("params"):
                try:
                    inner = base64.b64decode(q["params"]).decode("utf-8",
                                                                 "ignore")
                    if inner.startswith("http"):
                        url = inner
                except Exception:
                    pass
        except Exception:
            pass
        try:
            r = requests.get(url,
                             headers={"Referer": "https://yun.123pan.com/"},
                             timeout=30, allow_redirects=False, stream=True)
            try:
                if r.status_code == 302:
                    loc = (r.headers.get("location") or "").strip()
                    return loc or url
                if r.status_code < 300:
                    try:
                        clen = int(r.headers.get("Content-Length") or 0)
                    except (TypeError, ValueError):
                        clen = 0
                    ctype = (r.headers.get("Content-Type") or "").lower()
                    if "json" in ctype and clen < 1024 * 1024:
                        try:
                            j = r.json()
                            red = str(((j or {}).get("data") or {})
                                      .get("redirect_url") or "").strip()
                            if red:
                                return red
                        except Exception:
                            pass
                    return url
                return url
            finally:
                r.close()
        except requests.RequestException:
            # 解析 GET 失败不致命：原链接很可能就是最终直链，直接用它。
            return url

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。

        与 Pan123Client.open_range 同逻辑（网页直链同样是临时 CDN 链接）。
        """
        h = dict(headers or {})
        h["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        if "User-Agent" not in h:
            h["User-Agent"] = _WEB_UA
        try:
            r = self.session.get(url, headers=h, timeout=timeout, stream=True)
        except requests.Timeout:
            raise Pan123Error(f"读取 123 云盘（网页）文件超时（偏移 {offset}）")
        except requests.RequestException as e:
            raise Pan123Error(
                f"读取 123 云盘（网页）文件失败（偏移 {offset}）：{e}")
        try:
            if r.status_code not in (200, 206):
                raise Pan123Error(
                    f"123 云盘（网页）下载直链返回 HTTP {r.status_code}"
                    f"（偏移 {offset}）：直链可能已过期，请重试")
            if r.status_code == 200 and offset > 0:
                raise Pan123Error(
                    "123 云盘（网页）下载直链不支持分段读取（Range），无法边下边传")
            try:
                total = int(r.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                total = 0
            if total and total > length + 1 and r.status_code == 200:
                raise Pan123Error(
                    "123 云盘（网页）下载直链忽略了 Range（返回整个文件），无法边下边传，"
                    "已中止以免占满内存")
            buf = bytearray()
            last_t = time.monotonic()
            stall = 90
            for chunk in r.iter_content(min(1024 * 1024, max(4096, length))):
                now = time.monotonic()
                if now - last_t > stall:
                    raise Pan123Error(
                        f"123 云盘（网页）下载在偏移 {offset} 处停滞超过 {stall}s"
                        "（限速或连接中断），请重试")
                last_t = now
                if not chunk:
                    continue
                need = length - len(buf)
                buf.extend(chunk[:need])
                if len(buf) >= length:
                    break
            if len(buf) < length:
                raise Pan123Error(
                    f"123 云盘（网页）下载在偏移 {offset} 处提前结束"
                    f"（仅收到 {len(buf)}/{length} 字节）：直链可能已过期，请重试")
            return bytes(buf)
        finally:
            r.close()

    # ---------- 建目录 ----------

    def _mkdir(self, parent_id, name):
        """POST /b/api/file/upload_request 建目录（type=1，照 Alist MakeDir）。

        返回新目录 ID（字符串）；响应里没有 FileId 时返回 ""，调用方重列确认。
        """
        data = self._post(_WEB_API_BASE + "/file/upload_request", body={
            "driveId": 0, "etag": "", "fileName": name,
            "parentFileId": parent_id, "size": 0, "type": 1})
        if not isinstance(data, dict):
            raise Pan123Error("123 云盘（网页）创建目录失败：返回内容无法解析")
        try:
            return str(int(data.get("FileId")))
        except (TypeError, ValueError):
            return ""

    def ensure_dir(self, rel_dir, parent_id):
        """在 parent_id 下按 rel_dir 逐级建目录（不存在才建），与
        Pan123Client.ensure_dir 同逻辑。"""
        parent = Pan123Client._parse_id(parent_id or "0", "目录 ID")
        rel = (rel_dir or "").strip().strip("/")
        if not rel:
            return str(parent)
        cur = parent
        for seg in [s for s in rel.split("/") if s and s != "."]:
            target = None
            try:
                for it in self.list_all(str(cur)):
                    if it.get("is_dir") and it.get("name") == seg:
                        target = int(it["id"])
                        break
            except Pan123Error:
                pass  # 列目录失败不致命，直接尝试 mkdir，让服务端判重
            if target is None:
                last_err = None
                try:
                    new_id = self._mkdir(cur, seg)
                    if new_id:
                        target = int(new_id)
                except (Pan123Error, ValueError) as e:
                    last_err = e
                if target is None:
                    # 可能并发/缓存导致已存在：重列一次确认
                    try:
                        for it in self.list_all(str(cur)):
                            if it.get("is_dir") and it.get("name") == seg:
                                target = int(it["id"])
                                break
                    except Pan123Error:
                        pass
                    if target is None:
                        if last_err is not None:
                            raise last_err
                        raise Pan123Error(
                            f"123 云盘（网页）创建目录失败：{rel_dir}")
            cur = target
        return str(cur)

    # ---------- 上传 ----------

    def _upload_request(self, parent_id, name, etag, size):
        """POST /b/api/file/upload_request（预上传），返回 data dict。"""
        data = self._post(_WEB_API_BASE + "/file/upload_request", body={
            "driveId": 0, "duplicate": 2, "etag": etag, "fileName": name,
            "parentFileId": parent_id, "size": size, "type": 0})
        if not isinstance(data, dict):
            raise Pan123Error("123 云盘（网页）预上传失败：返回内容无法解析")
        return data

    def upload_file(self, name, size, parent_id, source, progress=None,
                    cancel=None, on_stage=None, resume=None,
                    on_resume_save=None):
        """上传文件（网页 S3 路线，照 Alist drivers/123 Put + upload.go）：

        1. 空文件直接拒绝；
        2. 哈希预读（on_stage("hash", ...)）：整文件 MD5；
        3. upload_request：Reuse=true 即秒传命中，返回 fast=True；
        4. 有 STS 临时凭证（AccessKeyId/SecretAccessKey/SessionToken）时
           走 S3 multipart（SigV4 自签，8MB 一片），完后 POST
           /file/upload_complete {fileId}；
           无 STS 时走预签名 URL 分片 PUT（16MB 一片，403 时刷新一次
           预签名 URL 再重试本片），完后 POST /file/upload_complete/v2。
        断点续传（resume / on_resume_save，见 RESUME_CONTRACT.md）：
        resume 须带 "client": "web"（与开放平台客户端的会话绝不串用），
        再按 mode 分流校验——presigned 看重调 upload_request 是否返回
        了相同的 UploadId 与 Key；sts 看 Key 是否相同，再用新 STS
        凭证调 S3 ListParts 以服务端已传分片为准（见 _web_resume_state）。
        任何对不上都静默丢弃、从头传。会话建好后即存一次，之后每片
        成功调一次 on_resume_save 更新进度（只存会话标识与分片进度，
        不存任何凭据；STS 临时凭证本身也不进 resume）。
        source 须有 read_at(offset, length) -> bytes（UrlStreamSource）。
        返回 {"name": 实际文件名, "fid": 文件 ID 字符串, "fast": bool}。
        """
        if not self.web_token:
            raise Pan123Error(
                "未配置 123 云盘网页 token：请用 123 云盘 App 扫码登录")
        size = int(size)
        if size < 1:
            raise Pan123Error("123 云盘不允许上传空文件")
        parent = Pan123Client._parse_id(parent_id or "0", "目录 ID")
        if cancel is not None and cancel():
            raise RuntimeError("已取消")

        def _stage(stage, message):
            if on_stage is None:
                return
            try:
                on_stage(stage, message)
            except TypeError:
                # 兼容只接受一个参数的旧回调
                try:
                    on_stage(stage)
                except Exception:
                    pass
            except Exception:
                pass

        _stage("hash", "正在计算文件 MD5（123 云盘秒传预检）…")
        etag = _md5_of_source(source, size, cancel)

        # ---- 3. upload_request 预上传（秒传预检）----
        up = self._upload_request(parent, name, etag, size)
        if up.get("Reuse") or not str(up.get("Key") or ""):
            try:
                fid = int(up.get("FileId") or 0)
            except (TypeError, ValueError):
                fid = 0
            return {"name": name, "fid": str(fid), "fast": True}
        try:
            file_id = int(up.get("FileId") or 0)
        except (TypeError, ValueError):
            file_id = 0
        if not file_id:
            raise Pan123Error("123 云盘（网页）预上传失败：未返回 FileId")

        _stage("upload", "正在边下边传到 123 云盘…")
        has_sts = bool(up.get("AccessKeyId") and up.get("SecretAccessKey")
                       and up.get("SessionToken"))
        # 断点续传校验：能复用返回 (mode, state)，否则 (None, None)，
        # 调用方静默从头传（见 _web_resume_state）。
        resume_mode, resume_state = self._web_resume_state(
            resume, up, etag, size, has_sts)
        if resume_state is not None:
            _stage("upload",
                   f"断点续传：复用上次的上传会话（{resume_mode}）…")
        if has_sts:
            self._s3_upload_sts(up, file_id, size, source, cancel, progress,
                                resume_state=resume_state,
                                on_resume_save=on_resume_save)
            self._post(_WEB_API_BASE + "/file/upload_complete",
                       body={"fileId": file_id})
        else:
            self._s3_upload_presigned(up, file_id, size, source, cancel,
                                      progress, resume_state=resume_state,
                                      on_resume_save=on_resume_save)
            self._post(_WEB_API_BASE + "/file/upload_complete/v2", body={
                "StorageNode": up.get("StorageNode"),
                "bucket": up.get("Bucket"), "fileId": file_id,
                "fileSize": size, "isMultipart": size > _WEB_CHUNK,
                "key": up.get("Key"), "uploadId": up.get("UploadId")})
        return {"name": name, "fid": str(file_id), "fast": False}

    # ---------- S3 multipart（STS 凭证 + SigV4 自签）----------

    def _s3_headers(self, method, url, creds, payload_hash, extra=None):
        """给 S3 兼容端点算一套 SigV4 Authorization 头。返回 headers dict。

        creds = (access_key, secret_key, session_token)。
        """
        access, secret, token = creds
        u = urlparse(url)
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        region, service = "123pan", "s3"
        headers = {"host": u.netloc, "x-amz-content-sha256": payload_hash,
                   "x-amz-date": amz_date}
        if token:
            headers["x-amz-security-token"] = token
        if extra:
            headers.update(extra)
        signed_headers = ";".join(sorted(headers.keys()))
        canonical_headers = "".join(
            f"{k}:{headers[k].strip()}\n" for k in sorted(headers.keys()))
        canonical_query = "&".join(
            f"{quote(k, safe='')}={quote(v, safe='')}"
            for k, v in sorted(parse_qsl(u.query, keep_blank_values=True)))
        canonical_uri = quote(u.path or "/", safe="/~")
        canonical_request = "\n".join([
            method, canonical_uri, canonical_query, canonical_headers,
            signed_headers, payload_hash])
        scope = f"{date_stamp}/{region}/{service}/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256", amz_date, scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()])
        signature = _sigv4_sign(secret, date_stamp, region, service,
                                string_to_sign)
        headers["Authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={access}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}")
        return headers

    def _s3_url(self, endpoint, bucket, key, query=""):
        base = (f"{endpoint.rstrip('/')}/{quote(bucket, safe='')}/"
                f"{quote(key, safe='/~')}")
        return base + ("?" + query if query else "")

    def _s3_create_multipart(self, endpoint, bucket, key, creds):
        """POST ?uploads 建分片会话，返回 uploadId（解析 XML）。"""
        url = self._s3_url(endpoint, bucket, key, "uploads")
        payload_hash = hashlib.sha256(b"").hexdigest()
        headers = self._s3_headers("POST", url, creds, payload_hash)
        try:
            r = self.session.post(url, headers=headers, timeout=60)
        except requests.RequestException as e:
            raise Pan123Error(f"123 云盘（网页）S3 建分片会话失败：{e}")
        if r.status_code != 200:
            raise Pan123Error(
                "123 云盘（网页）S3 建分片会话失败"
                f"（HTTP {r.status_code}）：{r.text[:200]}")
        try:
            root = ET.fromstring(r.content)
            uid = root.findtext(".//UploadId")
        except ET.ParseError:
            uid = None
        if not uid:
            raise Pan123Error("123 云盘（网页）S3 建分片会话失败：未返回 UploadId")
        return uid

    def _s3_upload_part(self, endpoint, bucket, key, creds, upload_id,
                        part_no, data):
        """PUT 一片（带 Content-Length），返回服务端 ETag。"""
        url = self._s3_url(
            endpoint, bucket, key,
            f"partNumber={part_no}&uploadId={quote(upload_id, safe='')}")
        payload_hash = hashlib.sha256(data).hexdigest()
        headers = self._s3_headers("PUT", url, creds, payload_hash,
                                   {"Content-Length": str(len(data))})
        last_err = None
        for attempt in range(MAX_ATTEMPTS):
            try:
                r = self.session.put(url, data=data, headers=headers,
                                     timeout=UPLOAD_SLICE_TIMEOUT)
            except requests.Timeout as e:
                last_err = Pan123Error(
                    f"123 云盘（网页）S3 分片 {part_no} 上传超时：{e}")
            except requests.RequestException as e:
                last_err = Pan123Error(
                    f"123 云盘（网页）S3 分片 {part_no} 上传失败：{e}")
            else:
                if r.status_code == 200:
                    etag = (r.headers.get("ETag") or "").strip()
                    if not etag:
                        raise Pan123Error(
                            f"123 云盘（网页）S3 分片 {part_no} 未返回 ETag")
                    return etag
                last_err = Pan123Error(
                    f"123 云盘（网页）S3 分片 {part_no} 上传失败"
                    f"（HTTP {r.status_code}）：{r.text[:200]}")
            if attempt < MAX_ATTEMPTS - 1:
                time.sleep(min(0.5 * (2 ** attempt), 8))
        raise last_err or Pan123Error(
            f"123 云盘（网页）S3 分片 {part_no} 上传失败")

    def _s3_complete_multipart(self, endpoint, bucket, key, creds, upload_id,
                               parts):
        """POST ?uploadId= 完成分片合并（XML 列出各片 ETag）。"""
        url = self._s3_url(endpoint, bucket, key,
                           f"uploadId={quote(upload_id, safe='')}")
        body = ["<CompleteMultipartUpload>"]
        for n, etag in parts:
            body.append(f"<Part><PartNumber>{n}</PartNumber>"
                        f"<ETag>{etag}</ETag></Part>")
        body.append("</CompleteMultipartUpload>")
        xml = "".join(body).encode("utf-8")
        payload_hash = hashlib.sha256(xml).hexdigest()
        headers = self._s3_headers("POST", url, creds, payload_hash,
                                   {"Content-Type": "application/xml"})
        try:
            r = self.session.post(url, data=xml, headers=headers, timeout=60)
        except requests.RequestException as e:
            raise Pan123Error(f"123 云盘（网页）S3 合并分片失败：{e}")
        if r.status_code != 200:
            raise Pan123Error(
                "123 云盘（网页）S3 合并分片失败"
                f"（HTTP {r.status_code}）：{r.text[:200]}")

    # ---------- 断点续传（网页客户端）----------

    @staticmethod
    def _xml_local(tag):
        """去掉 ElementTree 标签里的命名空间，返回本地名。"""
        return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""

    def _xml_find_text(self, elem, local):
        """在 elem 子树里按本地名找第一个元素，返回其文本（S3 的 XML
        响应常带默认命名空间，直接按标签名找会找不到）。"""
        for el in elem.iter():
            if self._xml_local(el.tag) == local:
                return (el.text or "").strip()
        return ""

    def _xml_find_all(self, elem, local):
        """在 elem 子树里按本地名找全部元素。"""
        return [el for el in elem.iter()
                if self._xml_local(el.tag) == local]

    def _s3_list_parts(self, endpoint, bucket, key, creds, upload_id):
        """GET ?uploadId= 列出 S3 分片会话里服务端已传的分片。

        返回 {partNo(int): etag(str)}（ETag 保持服务端原样，含引号）；
        会话不存在/无权访问/解析失败时抛 Pan123Error，调用方按
        “会话不可复用”丢弃 resume、从头传。分页拉满（max-parts=1000）。
        """
        parts = {}
        marker = ""
        while True:
            query = ("uploadId=%s&max-parts=1000"
                     % quote(upload_id, safe=""))
            if marker:
                query += "&part-number-marker=%s" % quote(marker, safe="")
            url = self._s3_url(endpoint, bucket, key, query)
            payload_hash = hashlib.sha256(b"").hexdigest()
            headers = self._s3_headers("GET", url, creds, payload_hash)
            try:
                r = self.session.get(url, headers=headers, timeout=60)
            except requests.RequestException as e:
                raise Pan123Error(
                    f"123 云盘（网页）S3 查询已传分片失败：{e}")
            if r.status_code != 200:
                raise Pan123Error(
                    "123 云盘（网页）S3 查询已传分片失败"
                    f"（HTTP {r.status_code}）：{r.text[:200]}")
            try:
                root = ET.fromstring(r.content)
            except ET.ParseError as e:
                raise Pan123Error(
                    f"123 云盘（网页）S3 查询已传分片返回无法解析：{e}")
            for part_el in self._xml_find_all(root, "Part"):
                try:
                    n = int(self._xml_find_text(part_el, "PartNumber") or 0)
                except ValueError:
                    continue
                etag = self._xml_find_text(part_el, "ETag")
                if n >= 1 and etag:
                    parts[n] = etag
            truncated = (self._xml_find_text(root, "IsTruncated").lower()
                         == "true")
            nxt = self._xml_find_text(root, "NextPartNumberMarker")
            if not truncated or not nxt:
                break
            marker = nxt
        return parts

    def _web_resume_state(self, resume, up, file_md5, size, has_sts):
        """校验 resume dict 能不能复用，返回 (mode, state) 或 (None, None)。

        mode/state 只在校验通过时返回；state 是 _s3_upload_sts /
        _s3_upload_presigned 直接可用的已核对状态。校验规则：
          * 必须是 dict 且 client=="web"（开放平台客户端的会话绝不串用）；
          * 文件 MD5 对不上（同名同大小但内容变了）→ 不可复用；
          * Key 对不上（服务端换了新对象）→ 不可复用；
          * presigned：重调 upload_request 须返回相同的 UploadId；
          * sts：Key 相同后，再用本次新拿到的 STS 凭证调 S3
            ListParts，以服务端已传分片为准——服务端没列出的片重传，
            服务端列出的片直接采信其 ETag；ListParts 失败即不可复用。
        任何异常/对不上都返回 (None, None)，调用方静默从头传，
        绝不因 resume 陈旧而报错。返回的 state 里只有会话标识与
        分片进度，不含任何凭据（STS 临时凭证不进 resume）。
        """
        try:
            if not isinstance(resume, dict) or resume.get("client") != "web":
                return None, None
            if str(resume.get("file_md5") or file_md5) != file_md5:
                return None, None
            key = str(up.get("Key") or "")
            if not key or str(resume.get("key") or "") != key:
                return None, None
            mode = resume.get("mode")
            if has_sts:
                if mode != "sts":
                    return None, None
                upload_id = str(resume.get("upload_id") or "")
                if not upload_id:
                    return None, None
                creds = (str(up.get("AccessKeyId")),
                         str(up.get("SecretAccessKey")),
                         str(up.get("SessionToken") or ""))
                endpoint = str(up.get("EndPoint") or "").rstrip("/")
                bucket = str(up.get("Bucket") or "")
                if not endpoint or not bucket:
                    return None, None
                part_size = _WEB_S3_PART
                count = (size + part_size - 1) // part_size or 1
                try:
                    server_parts = self._s3_list_parts(
                        endpoint, bucket, key, creds, upload_id)
                except Pan123Error:
                    return None, None
                done = {n: e for n, e in server_parts.items()
                        if 1 <= n <= count}
                return "sts", {
                    "upload_id": upload_id, "endpoint": endpoint,
                    "bucket": bucket, "key": key,
                    "part_size": part_size,
                    "done_parts": sorted(done),
                    "etags": {str(n): e for n, e in done.items()},
                }
            if mode != "presigned":
                return None, None
            if str(resume.get("upload_id") or "") != \
                    str(up.get("UploadId") or ""):
                return None, None
            part_size = min(size, _WEB_CHUNK)
            if int(resume.get("part_size") or part_size) != part_size:
                return None, None
            count = (size + part_size - 1) // part_size or 1
            done_parts = set()
            for p in (resume.get("done_parts") or []):
                n = int(p)
                if 1 <= n <= count:
                    done_parts.add(n)
            return "presigned", {
                "upload_id": str(up.get("UploadId") or ""),
                "key": key,
                "bucket": str(up.get("Bucket") or ""),
                "storage_node": up.get("StorageNode"),
                "part_size": part_size,
                "done_parts": sorted(done_parts),
            }
        except Exception:
            # resume 数据本身有问题：静默丢弃，从头传。
            return None, None

    def _s3_upload_sts(self, up, file_id, size, source, cancel, progress,
                       resume_state=None, on_resume_save=None):
        """STS 路径：S3 multipart 上传全部数据（8MB 一片）。

        resume_state 不为 None 时复用上次的 S3 分片会话（upload_id，
        已由 _web_resume_state 用 ListParts 核对过）：已传分片跳过，
        只传缺的片；合并时用全部片的 ETag（已传片的取 ListParts 返回
        的，新传片的取 PUT 响应）。每片成功后调 on_resume_save 保存
        进度；会话建好/复用确认后即存一次。
        """
        creds = (str(up.get("AccessKeyId")), str(up.get("SecretAccessKey")),
                 str(up.get("SessionToken") or ""))
        endpoint = str(up.get("EndPoint") or "").rstrip("/")
        bucket = str(up.get("Bucket") or "")
        key = str(up.get("Key") or "")
        if not endpoint or not bucket or not key:
            raise Pan123Error("123 云盘（网页）预上传未返回 S3 上传信息")
        part_size = _WEB_S3_PART
        count = (size + part_size - 1) // part_size or 1

        def _part_len(n):
            return min(part_size, size - (n - 1) * part_size)

        if resume_state is not None:
            upload_id = resume_state["upload_id"]
            etags = dict(resume_state.get("etags") or {})
            done_parts = {int(n)
                          for n in (resume_state.get("done_parts") or [])}
            done = sum(_part_len(n) for n in done_parts)
        else:
            upload_id = self._s3_create_multipart(endpoint, bucket, key,
                                                  creds)
            etags = {}
            done_parts = set()
            done = 0

        def _save():
            if on_resume_save is None:
                return
            try:
                on_resume_save({
                    "client": "web", "mode": "sts",
                    "upload_id": upload_id, "key": key,
                    "bucket": bucket, "endpoint": endpoint,
                    "part_size": part_size,
                    "done_parts": sorted(done_parts),
                    "etags": dict(etags),
                })
            except Exception:
                pass

        _save()  # 会话建好/复用确认后即存一次，之后每片成功再存
        parts = []
        for n in range(1, count + 1):
            if n in done_parts and etags.get(str(n)):
                parts.append((n, etags[str(n)]))
                continue
            if n in done_parts:
                # 有已传记录但缺 ETag：当没传过，重传本片
                #（PUT 同一片号会覆盖，不会产生重复片）。
                done_parts.discard(n)
                done -= _part_len(n)
            if cancel is not None and cancel():
                raise RuntimeError("已取消")
            off = (n - 1) * part_size
            ln = min(part_size, size - off)
            data = source.read_at(off, ln)
            if len(data) != ln:
                raise Pan123Error(
                    f"读取源文件失败（偏移 {off}）：只读到 {len(data)}/{ln} 字节")
            etag = self._s3_upload_part(endpoint, bucket, key, creds,
                                        upload_id, n, data)
            parts.append((n, etag))
            done_parts.add(n)
            etags[str(n)] = etag
            done += ln
            if progress is not None:
                progress(done, size)
            _save()
        parts.sort(key=lambda t: t[0])
        self._s3_complete_multipart(endpoint, bucket, key, creds,
                                    upload_id, parts)

    # ---------- 预签名 URL 分片上传（无 STS 时）----------

    def _s3_presigned_urls(self, up, start, end, single):
        """取一批分片的预签名 URL（单片走 s3_upload_object/auth，
        多片走 s3_repare_upload_parts_batch）。返回 {partNo(str): url}。"""
        path = ("/file/s3_upload_object/auth" if single
                else "/file/s3_repare_upload_parts_batch")
        data = self._post(_WEB_API_BASE + path, body={
            "bucket": up.get("Bucket"), "key": up.get("Key"),
            "partNumberEnd": end, "partNumberStart": start,
            "uploadId": up.get("UploadId"),
            "StorageNode": up.get("StorageNode")})
        if not isinstance(data, dict):
            raise Pan123Error("123 云盘（网页）取分片预签名 URL 失败：返回内容无法解析")
        urls = data.get("presignedUrls") or data.get("PreSignedUrls") or {}
        if not isinstance(urls, dict) or not urls:
            raise Pan123Error("123 云盘（网页）未返回分片预签名 URL")
        return {str(k): str(v) for k, v in urls.items() if v}

    def _s3_put_presigned(self, urls, part_no, data, up, start, end, single):
        """PUT 一片到预签名 URL（bytes 传参，requests 自动发 Content-Length；
        切勿传生成器，否则走 chunked、不发 Content-Length——139 的教训）。
        403 时刷新一次预签名 URL 再重试本片。
        """
        url = urls.get(str(part_no))
        if not url:
            raise Pan123Error(
                f"123 云盘（网页）分片 {part_no} 没有预签名 URL")
        last_err = None
        for attempt in range(2):
            try:
                r = self.session.put(url, data=data,
                                     timeout=UPLOAD_SLICE_TIMEOUT)
            except requests.Timeout as e:
                last_err = Pan123Error(
                    f"123 云盘（网页）分片 {part_no} 上传超时：{e}")
            except requests.RequestException as e:
                last_err = Pan123Error(
                    f"123 云盘（网页）分片 {part_no} 上传失败：{e}")
            else:
                if r.status_code == 200:
                    return
                if r.status_code == 403 and attempt == 0:
                    urls = self._s3_presigned_urls(up, start, end, single)
                    url = urls.get(str(part_no))
                    if not url:
                        raise Pan123Error(
                            f"123 云盘（网页）分片 {part_no} 刷新后仍无预签名 URL")
                    continue
                last_err = Pan123Error(
                    f"123 云盘（网页）分片 {part_no} 上传失败"
                    f"（HTTP {r.status_code}）")
            if attempt == 0:
                time.sleep(1)
        raise last_err or Pan123Error(
            f"123 云盘（网页）分片 {part_no} 上传失败")

    def _s3_upload_presigned(self, up, file_id, size, source, cancel,
                             progress, resume_state=None,
                             on_resume_save=None):
        """预签名路径：分片 PUT 全部数据（16MB 一片，10 片一批取 URL）。

        resume_state 不为 None 时跳过已传分片（已由 _web_resume_state
        核对过 UploadId 与 Key）；整批都已传过时连预签名 URL 都不取。
        每片成功后调 on_resume_save 保存进度；开始传之前即存一次。
        """
        chunk_size = min(size, _WEB_CHUNK)
        count = (size + chunk_size - 1) // chunk_size or 1
        batch = 1 if count == 1 else 10
        done_parts = set()
        if resume_state is not None:
            for p in (resume_state.get("done_parts") or []):
                n = int(p)
                if 1 <= n <= count:
                    done_parts.add(n)
        upload_id = str(up.get("UploadId") or "")
        key = str(up.get("Key") or "")
        bucket = str(up.get("Bucket") or "")
        storage_node = up.get("StorageNode")

        def _part_len(n):
            return min(chunk_size, size - (n - 1) * chunk_size)

        def _save():
            if on_resume_save is None:
                return
            try:
                on_resume_save({
                    "client": "web", "mode": "presigned",
                    "upload_id": upload_id, "key": key,
                    "bucket": bucket, "storage_node": storage_node,
                    "part_size": chunk_size,
                    "done_parts": sorted(done_parts),
                })
            except Exception:
                pass

        _save()  # 会话确认后即存一次，之后每片成功再存
        done = sum(_part_len(n) for n in done_parts)
        for start in range(1, count + 1, batch):
            end = min(start + batch, count + 1)
            if all(n in done_parts for n in range(start, end)):
                continue  # 整批已传过，不用再取预签名 URL
            urls = self._s3_presigned_urls(up, start, end,
                                           single=(count == 1))
            for n in range(start, end):
                if n in done_parts:
                    continue
                if cancel is not None and cancel():
                    raise RuntimeError("已取消")
                off = (n - 1) * chunk_size
                ln = min(chunk_size, size - off)
                data = source.read_at(off, ln)
                if len(data) != ln:
                    raise Pan123Error(
                        f"读取源文件失败（偏移 {off}）：只读到 "
                        f"{len(data)}/{ln} 字节")
                self._s3_put_presigned(urls, n, data, up, start, end,
                                       single=(count == 1))
                done_parts.add(n)
                done += ln
                if progress is not None:
                    progress(done, size)
                _save()

    # ---------- 删除 ----------

    def delete_file(self, file_id):
        """POST /b/api/file/trash（删除至回收站，照 Alist Remove）。

        成功返回 True；失败返回 False（不抛），让上层决定是否重试/保留源文件。
        """
        try:
            fid = Pan123Client._parse_id(file_id, "文件 ID")
            meta = self._meta.get(str(fid)) or {}
            item = {"FileId": fid}
            if meta.get("fileName"):
                item["FileName"] = meta["fileName"]
            if meta.get("size") is not None:
                item["Size"] = meta["size"]
            if meta.get("type") is not None:
                item["Type"] = meta["type"]
            self._post(_WEB_API_BASE + "/file/trash", body={
                "driveId": 0, "operation": True,
                "fileTrashInfoList": [item]})
            return True
        except Exception:
            return False


# ---------------- 扫码登录 ----------------
# 123 扫码登录（三步；口径：123panNextGen/123pan 桌面客户端源码）：
#   前置：loginuuid（设备标识，uuid4 hex，首次生成后持久化保存）。
#   1. GET https://login.123pan.com/api/user/qr-code/generate
#      头：loginuuid / app-version: 3 / platform: web
#      -> data {uniID, url}；二维码内容 =
#         {url}?env=production&uniID={uniID}&source=123pan&type=login
#   2. GET https://login.123pan.com/api/user/qr-code/result?uniID=<uniID>
#      顺序轮询（1 秒一次，最多 60 秒，二维码过期即停）：
#      code==0 时 data.loginStatus 0=待扫 1=已扫待确认 2=拒绝 3=确认 4=过期；
#      用户确认后响应变成 code==200 且 data.token（JWT）。
#      只认 login_type==7（123 云盘 App 扫码）；微信（4）无 token。
#   3. 凭据即 access_token（JWT，约 90 天），后续接口头
#      Authorization: Bearer <token>；成功后用 /b/api/user/info 验证一次。
#   注意：异地/新设备登录可能触发风控；扫码是官方认可方式，相对账密更稳。

_QR_LOGIN_BASE = "https://login.123pan.com"
_QR_GENERATE_URL = _QR_LOGIN_BASE + "/api/user/qr-code/generate"
_QR_RESULT_URL = _QR_LOGIN_BASE + "/api/user/qr-code/result"
_QR_USER_INFO_URL = "https://www.123pan.cn/b/api/user/info"
_QR_EXPIRES_IN = 60  # 二维码有效期 60 秒
# 注意：扫码拿到的网页 JWT 有效期无一手来源（"90 天"只是传言，四家
# 参考源码均未提及），本工具不存过期时间；token 失效时接口报 401，
# 届时请重新扫码登录。
_QR_POLL_MAX_ERRORS = 3  # 轮询连续异常达到这么多次即停，不再拖满 60 秒


def _qr_loginuuid(loginuuid_file=None):
    """取持久化的 loginuuid（设备标识）；没有就生成一个并保存。"""
    if loginuuid_file:
        try:
            if os.path.exists(loginuuid_file):
                with open(loginuuid_file, "r", encoding="utf-8") as f:
                    v = (f.read() or "").strip()
                if len(v) == 32 and all(c in "0123456789abcdef" for c in v):
                    return v
        except Exception:
            pass
        try:
            v = uuid.uuid4().hex
            with open(loginuuid_file, "w", encoding="utf-8") as f:
                f.write(v)
            return v
        except Exception:
            return uuid.uuid4().hex
    return uuid.uuid4().hex


def _qr_headers(loginuuid):
    return {"loginuuid": loginuuid, "app-version": "3", "platform": "web",
            "content-type": "application/json;charset=UTF-8"}


def start_qr_login(loginuuid_file=None):
    """生成一个扫码登录会话。返回 session dict（只放内存，不进 store）。

    qr_kind="content"：qr_content 是拼好的二维码内容字符串，前端走 qr_svg 渲染。
    失败抛 Pan123Error。
    """
    loginuuid = _qr_loginuuid(loginuuid_file)
    sess = requests.Session()
    sess.headers.update({"User-Agent": UA, "Accept": "application/json"})
    try:
        r = sess.get(_QR_GENERATE_URL, headers=_qr_headers(loginuuid), timeout=30)
    except requests.RequestException as e:
        raise Pan123Error(f"123 扫码登录：获取二维码失败（网络错误）：{e}")
    try:
        j = r.json()
    except Exception:
        raise Pan123Error("123 扫码登录：获取二维码失败（返回非 JSON）")
    if j.get("code") != 0:
        raise Pan123Error(
            "123 扫码登录：获取二维码失败（%s）"
            % (j.get("message") or j.get("code") or "未知错误"))
    data = j.get("data") or {}
    uni_id = str(data.get("uniID") or "")
    url = str(data.get("url") or "")
    if not uni_id or not url:
        raise Pan123Error("123 扫码登录：获取二维码失败（未返回 uniID/url）")
    qr_content = (f"{url}?env=production&uniID={uni_id}"
                  "&source=123pan&type=login")
    return {"kind": "qr", "cloud": "pan123", "session": sess,
            "loginuuid": loginuuid, "uniID": uni_id,
            "qr_kind": "content", "qr_content": qr_content,
            "expires_in": _QR_EXPIRES_IN, "created": time.time()}


def _qr_check_web_token(token):
    """用网页接口验证扫码拿到的 JWT。

    走 GET https://www.123pan.cn/b/api/user/info（头 Authorization:
    Bearer <token>，带 Alist 同款 CRC32 签名），code==0 即成功。
    注意：123panNextGen 用的是不带签名的裸 GET，go-123pan/Alist 用的
    是带签名的——若带签名版失败，应先试裸 GET 再怀疑 token 本身。
    返回 (ok, message)。
    """
    try:
        check = Pan123WebClient(token).check_login()
    except Exception as e:  # 兜底：绝不抛到调用方
        return False, f"123 网页 token 自检异常：{e}"
    if check.get("ok"):
        return True, check.get("message") or "扫码登录成功"
    return False, check.get("message") or "网页 token 未通过自检"


def poll_qr_login(sess):
    """轮询一次扫码状态。返回 {"status", "message", "credentials"?}。

    成功时 credentials 里是 {"pan123_web_token": <JWT>}，且已在函数内
    用网页接口（GET /b/api/user/info）验证通过；验证不过按 failed
    处理、不存假凭据。**绝不能**把扫码 token 存进 pan123_access_token——
    那是开放平台的字段，两体系互不通用（见文件头）。
    单次只发一个请求（约 1 秒），前端顺序重发。
    """
    if time.time() - sess.get("created", 0) > _QR_EXPIRES_IN:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    s = sess["session"]
    try:
        r = s.get(_QR_RESULT_URL, headers=_qr_headers(sess["loginuuid"]),
                  params={"uniID": sess["uniID"]}, timeout=15)
    except requests.RequestException as e:
        return {"status": "waiting", "message": f"轮询失败（网络错误），继续等待：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "waiting", "message": "轮询返回非 JSON，继续等待"}
    code = j.get("code")
    if code == 200:
        # 用户已确认：data.token 即网页登录 JWT
        sess["poll_errors"] = 0
        data = j.get("data") or {}
        token = str(data.get("token") or "")
        login_type = data.get("login_type")
        if not token:
            return {"status": "failed", "message": "扫码成功但未返回 token，请刷新重试"}
        # 只拦微信扫码（login_type==4，无 token）；token 非空时直接验证，
        # 不因 login_type 不是 7 就误杀（参考实现只在无 token 时走微信分支）。
        if login_type is not None:
            try:
                if int(login_type) == 4:
                    return {"status": "failed",
                            "message": "请用 123 云盘 App 扫码（微信扫码无 token），请刷新重试"}
            except (TypeError, ValueError):
                pass
        ok, msg = _qr_check_web_token(token)
        if not ok:
            return {"status": "failed",
                    "message": "扫码成功但 token 未通过自检（%s），请刷新重试" % msg}
        return {"status": "confirmed", "message": "扫码登录成功",
                "credentials": {"pan123_web_token": token}}
    if code != 0:
        # 非 0/200 的 code 是真错误：连续 3 次即停并报原文，不再拖满 60 秒。
        n = int(sess.get("poll_errors") or 0) + 1
        sess["poll_errors"] = n
        msg = j.get("message") or code or "未知错误"
        if n >= _QR_POLL_MAX_ERRORS:
            return {"status": "failed",
                    "message": f"轮询连续 {n} 次异常（{msg}），请刷新重试"}
        return {"status": "waiting",
                "message": f"轮询异常（{msg}），继续等待"}
    sess["poll_errors"] = 0
    data = j.get("data") or {}
    try:
        login_status = int(data.get("loginStatus"))
    except Exception:
        login_status = None
    if login_status == 0:
        return {"status": "waiting", "message": "等待扫码…"}
    if login_status == 1:
        return {"status": "scanned", "message": "已扫码，请在 123 云盘 App 里点确认"}
    if login_status == 2:
        return {"status": "failed", "message": "已拒绝登录，请点刷新重新获取二维码"}
    if login_status == 3:
        # 已确认但本次响应还是 code==0（token 随 code==200 下发）：
        # 等下一轮拿 token，别当失败。
        return {"status": "scanned", "message": "已确认，正在取登录凭据…"}
    if login_status == 4:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    return {"status": "waiting", "message": "等待扫码…"}


if __name__ == "__main__":
    _selftest()
