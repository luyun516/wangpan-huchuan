"""光鸭云盘（GuangYaPan / guangyapan.com）客户端。

协议照 Alist 的 guangyapan 驱动（drivers/guangyapan）移植，只用
stdlib + requests。

⚠️ 认证结论（读驱动源码后，最高风险点，先说清楚）：
  驱动里没有任何 Cookie 逻辑（全文 grep 不到 "cookie" 一词）。
  驱动只认三种登录方式，按优先级：
    1. access_token —— Bearer，校验 GET account.guangyapan.com/v1/user/me
      （返回体 sub 非空才算有效）；
    2. refresh_token —— POST account /v1/auth/token
      （grant_type=refresh_token）换新的 access_token；
    3. 手机号 + 短信验证码（+ captcha_token）两段式登录。
  网页版粘贴来的 guangyapan.com Cookie 字符串**不能**换成 access_token，
  驱动里不存在“Cookie 换 token”的接口，本模块也不会假装它能换。
  因此本模块的做法是：
    * 构造函数仍接受 cookie 字符串（与注册表接口一致）；
    * 若该字符串里恰好带有 access_token / refresh_token 键（例如用户
      把 Alist 存储配置里的令牌贴进了这个字段），则取出来用——这是
      唯一的“Cookie 字段能登录”的情形；
    * 若只有普通 Cookie、没有令牌，check_login() 返回 ok=False 并用中文
      说明原因，其余方法抛 GuangyaError，绝不伪造一个“登录成功”。
  想真正用起来：把 Alist「存储 → 光鸭云盘 → 编辑」里的 access_token /
  refresh_token 分别贴到界面上的 access_token / refresh_token 两个字段。

域名（以驱动源码为准）：
  * 账号接口：https://account.guangyapan.com
  * 业务接口：https://api.guangyapan.com
  * 上传走阿里云 OSS（get_res_center_token 下发的 bucket/endpoint/STS
    临时凭证 + objectPath），见 upload_file。

依赖：只用到 requests + 标准库。绝不记录、不打印传入的 Cookie/令牌。
"""

import base64
import hashlib
import hmac
import json
import random
import re
import string
import time
import urllib.parse
import xml.etree.ElementTree as ET
from email.utils import formatdate

import requests


class GuangyaError(Exception):
    """光鸭云盘接口错误（已转中文）。"""


class _ResumeStaleError(Exception):
    """内部信号：保存的续传会话已不可用（uploadId 过期/服务端不认），
    调用方应静默丢弃 resume 数据并从头传，绝不因此报错。"""


# 驱动 Init 的报错原话（guangya_driver.go Init 末尾）：
# "login failed: provide a valid access_token, or refresh_token, or
#  phone_number + verify_code + captcha_token"
NO_AUTH_MSG = (
    "光鸭云盘不支持仅用 Cookie 登录：按 Alist 驱动源码，光鸭只认 "
    "access_token / refresh_token 或手机号+短信验证码登录，Cookie 换不成令牌。"
    "请把 Alist「存储 → 光鸭云盘」里的 access_token / refresh_token "
    "分别贴到界面上的 access_token / refresh_token 字段，不要只贴网页 Cookie。"
)

ACCOUNT_BASE_URL = "https://account.guangyapan.com"
API_BASE_URL = "https://api.guangyapan.com"
DEFAULT_CLIENT_ID = "aMe-8VSlkrbQXpUR"  # 驱动 defaultClient

# 驱动 apiRateInterval = 500ms：同一接口两次请求之间最少间隔。
API_RATE_INTERVAL = 0.5

# 驱动 List 默认值（meta.go / Init）：PageSize=100，OrderBy=3，SortType=1。
PAGE_SIZE = 100
ORDER_BY = 3
SORT_TYPE = 1

# 驱动 calcUploadPartSize：<=100MB→1MB，<=16GB→2MB，<=160GB→4MB，否则 8MB。
_MB = 1024 * 1024
_GB = 1024 * 1024 * 1024


def _calc_part_size(size):
    if size <= 100 * _MB:
        return 1 * _MB
    if size <= 16 * _GB:
        return 2 * _MB
    if size <= 160 * _GB:
        return 4 * _MB
    return 8 * _MB


def _random_device_id():
    """驱动 randomDeviceID：16 字节随机 → 32 位小写 hex。"""
    return "".join(random.choice("0123456789abcdef") for _ in range(32))


class GuangyaClient:
    def __init__(self, cookie="", timeout=60, access_token="",
                 refresh_token="", on_token=None):
        # 绝不保存原始 Cookie 全文：只从中提取可能含有的令牌键，
        # 其余部分立即丢弃（也不打印、不记日志）。
        # 显式令牌参数优先于 cookie 里的 salvage；on_token(new_access,
        # new_refresh) 在令牌刷新后回调，供调用方持久化。
        self.timeout = timeout
        self._client_id = DEFAULT_CLIENT_ID
        self._device_id = _random_device_id()
        self._access_token = (access_token or "").strip()
        self._refresh_token = (refresh_token or "").strip()
        self.on_token = on_token
        self._last_call = {}  # path -> 上次请求时间（驱动 500ms 限速）
        self._session = requests.Session()
        self._parse_cookie(cookie or "")

    # ---------- Cookie / 令牌解析 ----------

    def _parse_cookie(self, cookie):
        """从传入字符串里找 access_token / refresh_token。

        接受两种形态：
          * "k=v; k2=v2" 形式的 Cookie 串里含 access_token=... /
            refresh_token=... 键；
          * 整段就是一个裸令牌（无 '='、无 ';'、长度 >= 20），当作
            access_token 候选——最终是否有效由 /v1/user/me 校验决定，
            校验不过就当无效，不会误认登录成功。
        普通网页 Cookie（含 session 之类键）里没有这两个键，解析结果
        为空，后续即按“无法登录”处理。
        """
        s = (cookie or "").strip()
        if not s:
            return
        if "=" not in s and ";" not in s:
            if len(s) >= 20 and not self._access_token:
                self._access_token = s
            return
        for part in s.split(";"):
            part = part.strip()
            if "=" not in part:
                continue
            k, _, v = part.partition("=")
            k = k.strip().lower()
            v = v.strip().strip('"')
            if not v:
                continue
            if k == "access_token" and not self._access_token:
                self._access_token = v
            elif k == "refresh_token" and not self._refresh_token:
                self._refresh_token = v

    def has_login(self):
        return bool(self._access_token or self._refresh_token)

    # ---------- 底层请求 ----------

    def _account_headers(self, extra=None):
        # 驱动 accountClient 的固定头（Init）。
        h = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "X-Device-Model": "chrome%2F147.0.0.0",
            "X-Device-Name": "PC-Chrome",
            "X-Device-Sign": "wdi10." + self._device_id + "x" * 32,
            "X-Net-Work-Type": "NONE",
            "X-OS-Version": "MacIntel",
            "X-Platform-Version": "1",
            "X-Protocol-Version": "301",
            "X-Provider-Name": "NONE",
            "X-SDK-Version": "9.0.2",
            "X-Client-Id": self._client_id,
            "X-Client-Version": "0.0.1",
            "X-Device-Id": self._device_id,
        }
        if extra:
            h.update(extra)
        return h

    def _api_headers(self):
        # 驱动 apiClient 的固定头（Init）+ Bearer（postAPI 每次带）。
        h = {
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Did": self._device_id,
            "Dt": "4",
        }
        if self._access_token:
            h["Authorization"] = "Bearer " + self._access_token
        return h

    def _throttle(self, path):
        last = self._last_call.get(path)
        now = time.monotonic()
        if last is not None:
            wait = API_RATE_INTERVAL - (now - last)
            if wait > 0:
                time.sleep(wait)
        self._last_call[path] = time.monotonic()

    def _validate_token(self):
        """驱动 validateToken：GET /v1/user/me，sub 非空才算有效。"""
        try:
            r = self._session.get(
                ACCOUNT_BASE_URL + "/v1/user/me",
                headers=self._account_headers(
                    {"Authorization": "Bearer " + self._access_token}),
                timeout=self.timeout)
        except requests.RequestException as e:
            raise GuangyaError(f"光鸭校验令牌失败（网络错误）：{e}")
        if r.status_code >= 400:
            raise GuangyaError(
                f"光鸭令牌校验失败：HTTP {r.status_code}（令牌无效或已过期）")
        try:
            j = r.json()
        except Exception:
            raise GuangyaError("光鸭令牌校验失败：返回数据无法解析")
        if not str((j or {}).get("sub") or "").strip():
            raise GuangyaError("光鸭令牌校验失败：未返回用户标识 sub")
        return True

    def _do_refresh_token(self):
        """驱动 refreshToken：POST /v1/auth/token 换新令牌。"""
        if not self._refresh_token:
            raise GuangyaError("光鸭 refresh_token 为空，无法刷新令牌")
        try:
            r = self._session.post(
                ACCOUNT_BASE_URL + "/v1/auth/token",
                headers=self._account_headers(),
                json={"client_id": self._client_id,
                      "grant_type": "refresh_token",
                      "refresh_token": self._refresh_token},
                timeout=self.timeout)
        except requests.RequestException as e:
            raise GuangyaError(f"光鸭刷新令牌失败（网络错误）：{e}")
        try:
            j = r.json()
        except Exception:
            raise GuangyaError(
                f"光鸭刷新令牌失败：HTTP {r.status_code}，返回数据无法解析")
        err = str((j or {}).get("error") or "")
        new_access = str((j or {}).get("access_token") or "").strip()
        if r.status_code >= 400 or err or not new_access:
            msg = str((j or {}).get("error_description") or err
                      or r.text[:200] or f"HTTP {r.status_code}")
            raise GuangyaError(f"光鸭刷新令牌失败：{msg}")
        self._access_token = new_access
        new_refresh = str((j or {}).get("refresh_token") or "").strip()
        if new_refresh:
            self._refresh_token = new_refresh
        if self.on_token is not None:
            try:
                self.on_token(self._access_token, self._refresh_token)
            except Exception:
                pass
        return True

    def _ensure_token(self):
        """驱动 ensureAccessToken：有 access_token 直接用，否则刷 refresh_token。

        驱动里 access_token 非空时不校验直接用；本模块在 check_login 里
        做过校验，这里沿用驱动逻辑，不重复校验。
        """
        if self._access_token:
            return
        if not self._refresh_token:
            raise GuangyaError(NO_AUTH_MSG)
        self._do_refresh_token()

    def _post_api(self, path, body, _retried=False):
        """驱动 postAPI：POST api.guangyapan.com + Bearer，401/403 时刷一次令牌重试。

        返回解析后的 JSON dict。只检查 HTTP 状态（驱动 postAPI 本身不检查
        业务 code/msg，那是各调用方检查的）；HTTP 报错直接抛 GuangyaError。
        """
        self._ensure_token()
        self._throttle(path)
        try:
            r = self._session.post(API_BASE_URL + path,
                                   headers=self._api_headers(),
                                   json=body, timeout=self.timeout)
        except requests.RequestException as e:
            raise GuangyaError(f"光鸭接口请求失败（{path}，网络错误）：{e}")
        if r.status_code in (401, 403) and not _retried:
            if not self._refresh_token:
                raise GuangyaError(
                    f"光鸭接口返回 HTTP {r.status_code}（令牌失效，且无 "
                    f"refresh_token 可刷新）：{r.text[:200]}")
            try:
                self._do_refresh_token()
            except GuangyaError:
                raise GuangyaError(
                    f"光鸭接口返回 HTTP {r.status_code}，刷新令牌失败")
            return self._post_api(path, body, _retried=True)
        if r.status_code >= 400:
            raise GuangyaError(
                f"光鸭接口返回 HTTP {r.status_code}（{path}）：{r.text[:200]}")
        try:
            return r.json()
        except Exception:
            raise GuangyaError(f"光鸭接口返回数据无法解析（{path}）")

    @staticmethod
    def _check_msg(j, what):
        """驱动各调用方通用的 msg=="success" 检查（大小写不敏感）。"""
        msg = str((j or {}).get("msg") or "").strip()
        if msg and msg.lower() != "success":
            raise GuangyaError(f"光鸭{what}失败：{msg}")
        return j

    # ---------- 登录校验 ----------

    def refresh_credentials(self):
        """强制刷新一次令牌（自动刷新入口）。

        走已有 _do_refresh_token() 路径（refresh_token 换 access/refresh
        令牌），换新后靠 on_token 回写保存。changed 表示令牌真的换新了。
        刷新失败时再用 check_login() 校验现有令牌是否仍可用，如实上报。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self._refresh_token:
            return {"ok": False, "changed": False,
                    "message": "未配置光鸭 refresh_token，无法刷新"}
        old_access, old_refresh = self._access_token, self._refresh_token
        try:
            self._do_refresh_token()
        except GuangyaError as e:
            chk = self.check_login()
            if chk.get("ok"):
                return {"ok": True, "changed": False,
                        "message": "光鸭令牌仍有效，本次刷新失败（下次自动重试）"}
            return {"ok": False, "changed": False, "message": str(e)}
        except Exception as e:
            return {"ok": False, "changed": False,
                    "message": f"光鸭令牌刷新异常：{e}"}
        changed = (self._access_token != old_access
                   or self._refresh_token != old_refresh)
        return {"ok": True, "changed": changed,
                "message": "光鸭令牌已自动刷新并保存" if changed
                           else "光鸭令牌刷新成功，令牌未变"}

    def check_login(self):
        """校验登录态，绝不抛异常。

        有令牌：按驱动 Init 顺序——access_token 先校验（/v1/user/me），
        不过则用 refresh_token 刷一次再校验；都没过返回失败原因。
        无令牌（只有普通 Cookie 或空）：返回 ok=False，说明 Cookie 换不成
        令牌、需要 access_token / refresh_token 或短信登录。
        """
        if not self.has_login():
            return {"ok": False, "message": NO_AUTH_MSG}
        try:
            self._validate_token()
            return {"ok": True, "message": "光鸭云盘令牌有效，登录正常"}
        except GuangyaError:
            pass
        if self._refresh_token:
            try:
                self._do_refresh_token()
                self._validate_token()
                return {"ok": True,
                        "message": "光鸭云盘令牌已刷新，登录正常"}
            except GuangyaError as e:
                return {"ok": False, "message": str(e)}
        return {"ok": False,
                "message": "光鸭云盘 access_token 无效或已过期，且无 "
                           "refresh_token 可刷新，请重新获取令牌"}

    # ---------- 列目录 ----------

    @staticmethod
    def _normalize_parent_id(parent_id):
        """驱动的根目录 id 是空字符串 ""（root_path 为空时
        resolveConfiguredRootFolderID 返回 ""）。注册表传的根 "0" 在驱动里
        从未出现过，这里按“根”理解映射为 ""。
        TODO/未验证：服务端是否把 parentId "0" 也当根、是否接受 ""，
        未实测；若列根目录为空或报错，先试把此处改成直传 parent_id。
        """
        pid = str(parent_id or "")
        if pid in ("0", "/"):
            return ""
        return pid

    def list_all(self, parent_id="0", max_pages=200):
        """分页拉完一层目录。返回 [{id, name, size, is_dir}]。

        驱动 List：POST /userres/v1/file/get_file_list
        {parentId, page(从0), pageSize, orderBy:3, sortType:1, fileTypes:[]}，
        resType==2 为目录；翻到一页不满 pageSize 或累计够 total 即停。
        """
        parent_id = self._normalize_parent_id(parent_id)
        out = []
        for page in range(max_pages):
            j = self._post_api("/userres/v1/file/get_file_list", {
                "parentId": parent_id,
                "page": page,
                "pageSize": PAGE_SIZE,
                "orderBy": ORDER_BY,
                "sortType": SORT_TYPE,
                "fileTypes": [],
            })
            data = (j or {}).get("data") or {}
            raw = data.get("list") or []
            total = int(data.get("total") or 0)
            for it in raw:
                if not isinstance(it, dict):
                    continue
                try:
                    size = int(it.get("fileSize") or 0)
                except (TypeError, ValueError):
                    size = 0
                out.append({
                    "id": str(it.get("fileId") or ""),
                    "name": str(it.get("fileName") or ""),
                    "size": size,
                    # 驱动 List：IsFolder = (ResType == 2)
                    "is_dir": int(it.get("resType") or 0) == 2,
                })
            if len(raw) < PAGE_SIZE or (total and len(out) >= total):
                break
        return out

    def list_dirs(self, parent_id="0"):
        """只返回子目录 [{id, name}]。"""
        return [{"id": it["id"], "name": it["name"]}
                for it in self.list_all(parent_id) if it.get("is_dir")]

    # ---------- 下载直链 ----------

    def download_url(self, file_id):
        """取文件下载直链，返回 (url, headers)。

        驱动 Link：POST /nd.bizuserres.s/v1/get_res_download_url
        {fileId}，优先 data.signedURL，没有则用 data.downloadUrl；
        驱动不附加任何请求头，直链本身应已签名。
        """
        j = self._post_api("/nd.bizuserres.s/v1/get_res_download_url",
                           {"fileId": str(file_id)})
        data = (j or {}).get("data") or {}
        url = str(data.get("signedURL") or "").strip()
        if not url:
            url = str(data.get("downloadUrl") or "").strip()
        if not url:
            raise GuangyaError("光鸭未返回下载直链（文件可能已被删除）")
        return url, {}

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。返回 bytes。

        与 quark.py 同款保护：stream=True 且最多只读 length 字节；若服务端
        忽略 Range 返回 200 且 offset>0，直接报错以免内容错位。
        """
        h = dict(headers or {})
        h["Range"] = f"bytes={offset}-{offset + length - 1}"
        try:
            r = self._session.get(url, headers=h, timeout=timeout, stream=True)
        except requests.Timeout:
            raise GuangyaError(f"读取光鸭文件超时（偏移 {offset}）")
        except requests.RequestException as e:
            raise GuangyaError(f"读取光鸭文件失败（偏移 {offset}）：{e}")
        try:
            if r.status_code not in (200, 206):
                raise GuangyaError(
                    f"光鸭下载直链返回 HTTP {r.status_code}（偏移 {offset}）："
                    "直链可能已过期，请重试或重新获取令牌")
            if r.status_code == 200 and offset > 0:
                raise GuangyaError(
                    "光鸭下载直链不支持分段读取（Range），无法边下边传")
            buf = bytearray()
            for chunk in r.iter_content(min(1024 * 1024, max(4096, length))):
                if not chunk:
                    continue
                take = length - len(buf)
                if take <= 0:
                    break
                buf.extend(chunk[:take])
                if len(buf) >= length:
                    break
            if len(buf) < length:
                raise GuangyaError(
                    f"读取光鸭文件不完整（偏移 {offset}）：只要 {length} 字节，"
                    f"只读到 {len(buf)} 字节")
            return bytes(buf)
        finally:
            try:
                r.close()
            except Exception:
                pass

    # ---------- 建目录 ----------

    def make_dir(self, parent_id, name):
        """驱动 MakeDir：POST /nd.bizuserres.s/v1/file/create_dir
        {parentId, dirName}，msg 须为 success；返回新建目录 id。"""
        name = (name or "").strip()
        if not name:
            raise GuangyaError("光鸭创建目录失败：目录名为空")
        j = self._post_api("/nd.bizuserres.s/v1/file/create_dir", {
            "parentId": self._normalize_parent_id(parent_id),
            "dirName": name,
        })
        self._check_msg(j, "创建目录")
        data = (j or {}).get("data") or {}
        fid = str(data.get("fileId") or "")
        if not fid:
            raise GuangyaError(f"光鸭创建目录失败：{name}（未返回目录 id）")
        return fid

    def _find_child_folder_id(self, parent_id, name):
        """驱动 findChildFolderID：分页列目录，找 resType==2 且同名的子目录。"""
        for it in self.list_all(parent_id):
            if it.get("is_dir") and it["name"] == name:
                return it["id"]
        return ""

    def ensure_dir(self, rel_dir, parent_id="0"):
        """按相对路径逐级建目录，返回最末级 id。rel_dir 为空直接返回 parent_id。

        驱动 resolveFolderPath / findChildFolderID + MakeDir 的组合。
        """
        cur = str(parent_id or "0")
        if not rel_dir:
            return cur
        for seg in [s for s in str(rel_dir).split("/") if s]:
            existing = self._find_child_folder_id(cur, seg)
            if existing:
                cur = existing
            else:
                cur = self.make_dir(cur, seg) or cur
        return cur

    # ---------- 删除 ----------

    def delete_file(self, file_id):
        """删除单个文件/目录。返回 True/False，失败不抛异常。

        驱动 Remove：POST /nd.bizuserres.s/v1/file/delete_file
        {fileIds:[id]}，msg 须为 success；若返回 data.taskId 非空，还要
        轮询 /nd.bizuserres.s/v1/get_task_status 到 status==2（-1/3 为失败）。
        """
        try:
            j = self._post_api("/nd.bizuserres.s/v1/file/delete_file",
                               {"fileIds": [str(file_id)]})
            self._check_msg(j, "删除文件")
            task_id = str(((j or {}).get("data") or {}).get("taskId") or "")
            if task_id:
                self._wait_task_done(task_id)
            return True
        except Exception:
            return False

    def _wait_task_done(self, task_id):
        """驱动 waitTaskDone：每 300ms 查一次 get_task_status，最多 30 次。

        status==2 完成；-1/3 失败；msg 非 success 即报错。
        """
        for i in range(30):
            j = self._post_api("/nd.bizuserres.s/v1/get_task_status",
                               {"taskId": task_id})
            self._check_msg(j, "查询任务状态")
            status = int(((j or {}).get("data") or {}).get("status") or 0)
            if status == 2:
                return
            if status in (-1, 3):
                raise GuangyaError(f"光鸭任务 {task_id} 失败（status={status}）")
            if i < 29:
                time.sleep(0.3)
        raise GuangyaError(f"光鸭任务 {task_id} 超时")

    # ---------- 上传 ----------

    def _get_upload_token(self, parent_id, name, size):
        """驱动 getUploadToken：POST /nd.bizuserres.s/v1/get_res_center_token
        {capacity:2, name, parentId, res:{fileSize}}。

        返回 (data dict, code int)。code==156 为秒传（驱动 Put 的分支）。
        data 里缺失的 STS 字段用 creds.* 补、endPoint 用 fullEndPoint 补、
        无 scheme 的 endPoint 按驱动规则补 https:// 前缀（见 _fix_endpoint）。
        """
        j = self._post_api("/nd.bizuserres.s/v1/get_res_center_token", {
            "capacity": 2,
            "name": name,
            "parentId": self._normalize_parent_id(parent_id),
            "res": {"fileSize": int(size)},
        })
        code = int((j or {}).get("code") or 0)
        # 驱动：msg 非空且非 success 即报错（156 秒传同样先过这一关）。
        self._check_msg(j, "获取上传凭证")
        data = (j or {}).get("data") or {}
        task_id = str(data.get("taskId") or "")
        if not task_id:
            raise GuangyaError("光鸭获取上传凭证失败：未返回 taskId")
        for k in ("accessKeyID", "secretAccessKey", "sessionToken"):
            if not str(data.get(k) or ""):
                creds = data.get("creds") or {}
                if isinstance(creds, dict) and str(creds.get(k) or ""):
                    data[k] = creds[k]
        if not str(data.get("endPoint") or "").strip():
            data["endPoint"] = str(data.get("fullEndPoint") or "")
        data["endPoint"] = self._fix_endpoint(
            str(data.get("endPoint") or ""),
            str(data.get("fullEndPoint") or ""),
            str(data.get("bucketName") or ""))
        return data, code

    @staticmethod
    def _fix_endpoint(endpoint, full_endpoint, bucket):
        """驱动 getUploadToken 末尾的 endPoint 补全规则。"""
        ep = (endpoint or "").strip()
        if not ep:
            return ""
        if ep.startswith("http://") or ep.startswith("https://"):
            return ep
        if (full_endpoint or "").strip():
            return (full_endpoint or "").strip()
        host = ep
        prefix = (bucket or "").strip() + "."
        if bucket and host.startswith(prefix):
            return "https://" + host
        if bucket:
            return "https://" + (bucket or "").strip() + "." + host
        return "https://" + host

    def _wait_upload_task_info(self, task_id):
        """驱动 waitUploadTaskInfo：每 1s 查一次
        /nd.bizuserres.s/v1/file/get_info_by_task_id，最多 300 次。

        data.fileId 非空即完成，返回该 fileId；code 在
        145/146/147/155/163/0 时为上传中/处理中，继续等；其余 code 带 msg
        即报错。
        """
        for i in range(300):
            j = self._post_api(
                "/nd.bizuserres.s/v1/file/get_info_by_task_id",
                {"taskId": task_id})
            data = (j or {}).get("data") or {}
            fid = str(data.get("fileId") or "")
            if fid:
                return fid
            code = int((j or {}).get("code") or 0)
            if code in (145, 146, 147, 155, 163, 0):
                pass
            else:
                msg = str((j or {}).get("msg") or "").strip()
                if msg:
                    raise GuangyaError(
                        f"光鸭上传任务失败：code={code} msg={msg}")
            if i < 299:
                time.sleep(1)
        raise GuangyaError(f"光鸭上传任务 {task_id} 超时")

    # ----- 阿里云 OSS 分片上传（驱动用 aliyun-oss-go-sdk，本模块用
    # ----- stdlib + requests 手写等价 HTTP 调用）-----
    # TODO/未验证：Go 源码只写了 SDK 调用的名字
    #   （InitiateMultipartUpload / UploadPart / CompleteMultipartUpload /
    #    PutObject），没写线上的 HTTP 细节；以下 OSS Signature V1 签名、
    #   ?uploads / ?partNumber&uploadId 子资源、CompleteMultipartUpload 的
    #   XML 体，都是按阿里云 OSS 公开的分片上传协议实现的，未对光鸭下发
    #   的真实 endpoint/bucket 实测过。首次真传前务必先拿小文件试传，
    #   若 OSS 报 SignatureDoesNotMatch，先核对 CanonicalizedResource
    #   里 objectPath 是否应为 URL 编码形态、Date 头是否应用 x-oss-date。

    @staticmethod
    def _oss_endpoint_url(endpoint, bucket, object_path):
        """驱动 normalizeOSSEndpoint：去掉 endpoint host 前的 "<bucket>."
        前缀（OSS SDK 用虚拟主机式寻址时自己会拼 bucket 前缀）。"""
        ep = (endpoint or "").strip()
        if not ep.startswith("http://") and not ep.startswith("https://"):
            ep = "https://" + ep
        u = urllib.parse.urlparse(ep)
        host = u.hostname or ""
        if bucket and host.startswith(bucket + "."):
            host = host[len(bucket) + 1:]
        base = f"{u.scheme}://{host}"
        if u.port:
            base += f":{u.port}"
        # objectPath 按段编码，保留 '/'。
        path = "/".join(urllib.parse.quote(p, safe="")
                        for p in str(object_path).lstrip("/").split("/"))
        return f"{base}/{path}"

    def _oss_request(self, method, url, token_data, params=None,
                     data=None, content_type=""):
        """一次带 OSS Signature V1 签名的请求。

        stringToSign = VERB + "\\n" + Content-MD5 + "\\n" + Content-Type
          + "\\n" + Date + "\\n" + CanonicalizedOSSHeaders
          + CanonicalizedResource
        其中 CanonicalizedOSSHeaders 只含 x-oss-security-token（STS 凭证时），
        CanonicalizedResource = "/<bucket>/<objectPath>" + 子资源（?uploads /
        ?partNumber=N&uploadId=...，按字母序）。
        返回 requests.Response（调用方检查状态码并解析 XML/取 ETag）。
        """
        bucket = str(token_data.get("bucketName") or "")
        access_key = str(token_data.get("accessKeyID") or "")
        secret_key = str(token_data.get("secretAccessKey") or "")
        session_token = str(token_data.get("sessionToken") or "")
        if not access_key or not secret_key:
            raise GuangyaError("光鸭上传凭证不完整：缺少 OSS 临时密钥")

        parsed = urllib.parse.urlparse(url)
        # CanonicalizedResource 用未编码的 objectPath（服务端下发的原样）。
        obj_path = urllib.parse.unquote(parsed.path.lstrip("/"))
        # 去掉虚拟主机式 URL 里的 bucket 前缀：host 为 <bucket>.<endpoint> 时，
        # path 里没有 bucket；resource 仍需 "/<bucket>/<objectPath>"。
        resource = f"/{bucket}/{obj_path}"
        subresources = {}
        if params:
            for k in sorted(params):
                subresources[k] = params[k]
        if subresources:
            qs = "&".join(
                f"{k}" if v in ("", None) else f"{k}={v}"
                for k, v in subresources.items())
            resource += "?" + qs

        date = formatdate(time.time(), usegmt=True)
        oss_headers = {}
        if session_token:
            oss_headers["x-oss-security-token"] = session_token
        canon_headers = "".join(
            f"{k}:{v}\n" for k, v in sorted(oss_headers.items()))

        body = data if isinstance(data, (bytes, bytearray)) else b""
        md5 = base64.b64encode(hashlib.md5(body).digest()).decode("ascii") \
            if body else ""
        string_to_sign = (f"{method}\n{md5}\n{content_type}\n{date}\n"
                          f"{canon_headers}{resource}")
        sig = base64.b64encode(hmac.new(
            secret_key.encode("utf-8"),
            string_to_sign.encode("utf-8"),
            hashlib.sha1).digest()).decode("ascii")

        headers = {"Date": date,
                   "Authorization": f"OSS {access_key}:{sig}"}
        if content_type:
            headers["Content-Type"] = content_type
        if md5:
            headers["Content-MD5"] = md5
        headers.update(oss_headers)
        try:
            return self._session.request(method, url, headers=headers,
                                         params=params, data=data,
                                         timeout=self.timeout)
        except requests.RequestException as e:
            raise GuangyaError(f"光鸭 OSS 上传请求失败：{e}")

    def _oss_list_parts(self, token_data, upload_id):
        """OSS ListParts：查该 uploadId 下服务端已收到的分片。

        返回 {partNumber: etag}（etag 含双引号，与上传时返回的形态一致），
        是续传时“哪些片已传完”的唯一可信来源——resume 里存的
        done_parts/etags 只作记录，不采信。
        uploadId 不存在/已过期时 OSS 返回 404（NoSuchUpload），其它
        HTTP/解析失败也一样：都抛 _ResumeStaleError，由调用方静默丢弃
        resume 数据从头传。超过 1000 片时按 NextPartNumberMarker 翻页。
        """
        object_path = str(token_data.get("objectPath") or "")
        bucket = str(token_data.get("bucketName") or "")
        endpoint = str(token_data.get("endPoint") or "")
        base_url = self._oss_endpoint_url(endpoint, bucket, object_path)
        parts = {}
        marker = ""
        while True:
            params = {"uploadId": upload_id, "max-parts": "1000"}
            if marker:
                params["part-number-marker"] = marker
            r = self._oss_request("GET", base_url, token_data, params=params)
            if r.status_code != 200:
                raise _ResumeStaleError(
                    "光鸭 OSS 查询已传分片失败："
                    f"HTTP {r.status_code}：{r.text[:200]}")
            try:
                root = ET.fromstring(r.text)
            except Exception:
                raise _ResumeStaleError(
                    "光鸭 OSS 查询已传分片失败：返回数据无法解析")
            for part in root.findall("Part"):
                try:
                    n = int(part.findtext("PartNumber") or "0")
                except (TypeError, ValueError):
                    continue
                etag = (part.findtext("ETag") or "").strip()
                if n >= 1 and etag:
                    if not (etag.startswith('"') and etag.endswith('"')):
                        etag = f'"{etag}"'
                    parts[n] = etag
            truncated = (root.findtext("IsTruncated") or "").strip().lower()
            if truncated != "true":
                break
            nxt = (root.findtext("NextPartNumberMarker") or "").strip()
            if not nxt or nxt == marker:
                break
            marker = nxt
        return parts

    def _oss_multipart_upload(self, token_data, source, size, progress,
                              cancel, resume=None, on_resume_save=None):
        """驱动 multipartUploadToOSS 的等价实现：Initiate → 逐片 UploadPart
        → Complete。分片大小照驱动 calcUploadPartSize。

        断点续传（resume / on_resume_save，见 RESUME_CONTRACT.md）：
        resume 结构 {"upload_id", "object_path", "part_size",
        "done_parts": [1, 2, ...], "etags": {"1": "...", ...}}，只含会话
        标识与分片进度，绝不含 STS 凭证/令牌（凭证每次都向服务端重取，
        只存在 token_data 里，不进 resume）。
        复用条件（三者缺一不可）：新取的上传凭证 objectPath 与 resume 里
        存的相同（同一服务端对象）、分片大小一致、且 ListParts 能查到
        该 uploadId。任一条件不满足就静默丢弃 resume，从头 Initiate 重传。
        已传分片以服务端 ListParts 返回为准（resume 里存的只作记录）。
        每成功传完一片就调 on_resume_save(更新后的 resume 字典)。
        注意：服务端是否对同一（目录，文件名，大小）重复下发同一
        objectPath 未实测——若每次下发不同 objectPath，续传每次都会因
        objectPath 对不上而安全回退到从头传（不会假续传、不会报错）。
        """
        object_path = str(token_data.get("objectPath") or "")
        bucket = str(token_data.get("bucketName") or "")
        endpoint = str(token_data.get("endPoint") or "")
        if not object_path or not bucket or not endpoint:
            raise GuangyaError("光鸭上传凭证不完整：缺少 objectPath/bucket/endPoint")
        base_url = self._oss_endpoint_url(endpoint, bucket, object_path)

        part_size = _calc_part_size(int(size))
        total_parts = max(1, (int(size) + part_size - 1) // part_size)

        def _part_len(n):
            return min(part_size, int(size) - (n - 1) * part_size)

        def _emit_resume(upload_id, done_map):
            if on_resume_save is None:
                return
            done_parts = sorted(done_map)
            try:
                on_resume_save({
                    "upload_id": upload_id,
                    "object_path": object_path,
                    "part_size": part_size,
                    "done_parts": done_parts,
                    "etags": {str(n): done_map[n] for n in done_parts},
                })
            except Exception:
                pass

        # ---- 尝试复用上次会话 ----
        upload_id = ""
        done_map = {}  # {partNumber: etag}，以服务端 ListParts 为准
        if isinstance(resume, dict):
            try:
                saved_id = str(resume.get("upload_id") or "")
                saved_path = str(resume.get("object_path") or "")
                saved_ps = resume.get("part_size")
                if (saved_id and saved_path and saved_path == object_path
                        and saved_ps is not None
                        and int(saved_ps) == part_size):
                    server_parts = self._oss_list_parts(token_data, saved_id)
                    done_map = {n: e for n, e in server_parts.items()
                                if 1 <= n <= total_parts}
                    upload_id = saved_id
            except Exception:
                # 会话过期/服务端不认/结构对不上：静默丢弃，从头传。
                upload_id = ""
                done_map = {}

        if not upload_id:
            # 1) InitiateMultipartUpload：POST ?uploads
            r = self._oss_request("POST", base_url, token_data,
                                  params={"uploads": ""})
            if r.status_code != 200:
                raise GuangyaError(
                    f"光鸭 OSS 初始化分片上传失败：HTTP {r.status_code}："
                    f"{r.text[:300]}")
            try:
                upload_id = ET.fromstring(r.text).findtext("UploadId") or ""
            except Exception:
                upload_id = ""
            if not upload_id:
                raise GuangyaError("光鸭 OSS 初始化分片上传失败：未返回 UploadId")
            # 会话刚建好就先存一次，之后每传完一片再更新。
            _emit_resume(upload_id, done_map)

        done = sum(_part_len(n) for n in done_map)
        if done_map and progress:
            progress(done, int(size))

        for n in range(1, total_parts + 1):
            if n in done_map:
                continue
            if cancel and cancel():
                raise RuntimeError("已取消")
            cur = _part_len(n)
            if cur <= 0:
                break
            chunk = source.read_at((n - 1) * part_size, cur)
            if not chunk:
                raise GuangyaError(
                    f"读取分片 {n}/{total_parts} 得到空数据"
                    "（源文件可能已失效）")
            # 2) UploadPart：PUT ?partNumber=N&uploadId=...
            r = self._oss_request(
                "PUT", base_url, token_data,
                params={"partNumber": str(n), "uploadId": upload_id},
                data=bytes(chunk),
                content_type="application/octet-stream")
            if r.status_code != 200:
                raise GuangyaError(
                    f"光鸭 OSS 分片 {n}/{total_parts} 上传失败："
                    f"HTTP {r.status_code}：{r.text[:300]}")
            etag = (r.headers.get("ETag") or "").strip()
            if not etag:
                raise GuangyaError(
                    f"光鸭 OSS 分片 {n}/{total_parts} 未返回 ETag")
            if not (etag.startswith('"') and etag.endswith('"')):
                etag = f'"{etag}"'
            done_map[n] = etag
            done += len(chunk)
            if progress:
                progress(done, int(size))
            _emit_resume(upload_id, done_map)

        # 3) CompleteMultipartUpload：POST ?uploadId=... + XML 体
        parts = [(n, done_map[n]) for n in sorted(done_map)
                 if 1 <= n <= total_parts]
        if len(parts) != total_parts:
            raise GuangyaError(
                "光鸭 OSS 合并分片失败：分片不完整"
                f"（{len(parts)}/{total_parts}）")
        xml_body = ("<CompleteMultipartUpload>" + "".join(
            f"<Part><PartNumber>{n}</PartNumber><ETag>{e}</ETag></Part>"
            for n, e in parts) + "</CompleteMultipartUpload>")
        r = self._oss_request("POST", base_url, token_data,
                              params={"uploadId": upload_id},
                              data=xml_body.encode("utf-8"),
                              content_type="application/xml")
        if r.status_code != 200:
            raise GuangyaError(
                "光鸭 OSS 合并分片失败："
                f"HTTP {r.status_code}：{r.text[:300]}")

    def upload_file(self, name, size, parent_id, source,
                    progress=None, cancel=None, on_stage=None,
                    resume=None, on_resume_save=None):
        """把 source 的内容上传到光鸭云盘。驱动 Put 流程：

        source 需提供 read_at(offset, length) -> bytes；用传入的 size 参数。
        1) getUploadToken（见 _get_upload_token）；
        2) code==156 → 秒传：直接等任务出 fileId，返回 {"fid", "fast": True}；
        3) size==0 → OSS 单次 PutObject（空体）；
           否则 OSS 分片上传（见 _oss_multipart_upload）；
        4) 轮询 get_info_by_task_id 等 fileId，返回 {"fid", "fast": False}。

        断点续传：resume / on_resume_save 只对分片上传生效（秒传与空文件
        不需要续传）。复用逻辑见 _oss_multipart_upload：新凭证的 objectPath
        与 resume 一致且 ListParts 查到 uploadId 时只传缺的分片，否则静默
        丢弃 resume 从头传。resume 数据只含会话标识与分片进度，不含凭证。
        驱动没有“算哈希预读”这一步（取上传凭证的请求只带文件名+大小，
        不带 hash），所以本模块不发 on_stage("hash")，只在真正上传前发
        on_stage("upload")。取消时抛 RuntimeError("已取消")。
        """
        name = (name or "").strip()
        if not name:
            raise GuangyaError("光鸭上传失败：文件名为空")
        size = int(size)
        if size < 0:
            raise GuangyaError("光鸭上传失败：文件大小无效")
        self._ensure_token()

        token_data, code = self._get_upload_token(parent_id, name, size)
        task_id = str(token_data.get("taskId") or "")
        if code == 156:
            # 驱动：秒传分支，只等任务出 fileId。
            fid = self._wait_upload_task_info(task_id)
            if progress:
                progress(size, size)
            return {"fid": fid, "fast": True}

        if on_stage:
            on_stage("upload", "正在边下边传到光鸭云盘")

        if size == 0:
            # 驱动：空文件走 bucket.PutObject（单次 PUT 空体）。
            object_path = str(token_data.get("objectPath") or "")
            bucket = str(token_data.get("bucketName") or "")
            endpoint = str(token_data.get("endPoint") or "")
            if not object_path or not bucket or not endpoint:
                raise GuangyaError("光鸭上传凭证不完整：缺少 objectPath/bucket/endPoint")
            url = self._oss_endpoint_url(endpoint, bucket, object_path)
            r = self._oss_request("PUT", url, token_data, data=b"",
                                  content_type="application/octet-stream")
            if r.status_code != 200:
                raise GuangyaError(
                    f"光鸭 OSS 上传空文件失败：HTTP {r.status_code}：{r.text[:300]}")
            if progress:
                progress(0, 0)
        else:
            self._oss_multipart_upload(token_data, source, size,
                                       progress, cancel,
                                       resume=resume,
                                       on_resume_save=on_resume_save)

        if not task_id:
            # 驱动：taskId 为空时 Put 直接返回（无 fileId 可等）。
            # TODO/未验证：驱动此分支返回 nil error 且不产生 fileId，
            # 注册表要求返回 fid；此处只能返回空 fid，上层会看到 fid 为空。
            return {"fid": "", "fast": False}
        fid = self._wait_upload_task_info(task_id)
        return {"fid": fid, "fast": False}


# ---------------------------------------------------------------------------
# 短信验证码登录（2026-12-03 新增）
# 光鸭没有扫码登录，只有手机号 + 短信验证码。流程照 Alist 光鸭驱动
# （~/workspace/multicloud-research/guangya_driver.go）三步走：
#   0. POST https://account.guangyapan.com/v1/shield/captcha/init
#      {client_id, action:"POST:/v1/auth/verification", device_id,
#       meta:{username, phone_number, VERIFICATION_PHONE}}（三个手机号字段
#      都是同一值，格式 "+86 13800000000"，注意 +86 后有空格）
#      -> captcha_token，随后请求都带 X-Captcha-Token 头。服务端有时会
#      要求人工过图形验证码——驱动里这一步是无人交互的，该情况未验证。
#   1. POST /v1/auth/verification
#      {phone_number:"+86 ...", target:"ANY", client_id} -> verification_id。
#      若报 captcha_invalid / captcha_token expired，刷新一次
#      captcha_token 再重试（驱动同款逻辑）。
#   2. POST /v1/auth/verification/verify
#      {verification_id, verification_code, client_id} -> verification_token。
#   3. POST /v1/auth/signin
#      {verification_code, verification_token, username:"+86 ...", client_id}
#      -> access_token / refresh_token；随后 GET /v1/user/me（sub 非空）
#      校验通过才返回。
# 手机号归一化照驱动 normalizePhoneE164：去空格；+86 开头 -> "+86 " + 号码；
# 11 位裸号 -> "+86 " + 号码。发码冷却 / 每日上限 / 验证码有效期未验证。
# ---------------------------------------------------------------------------

_GUANGYA_SMS_EXPIRES_IN = 600  # 秒；验证码有效期未证实，取保守值


def _sms_normalize_phone(phone):
    """归一化成驱动的 "+86 13800000000" 格式；格式不对抛 GuangyaError。"""
    p = (phone or "").strip().replace(" ", "").replace("-", "")
    if p.startswith("+86"):
        rest = p[3:]
        if len(rest) == 11 and rest.startswith("1") and rest.isdigit():
            return "+86 " + rest
    elif len(p) == 11 and p.startswith("1") and p.isdigit():
        return "+86 " + p
    raise GuangyaError("手机号格式不对（应为 11 位 1 开头的手机号，可带 +86）")


def _sms_account_err(j, default="未知错误"):
    """从 Authing 风格的错误响应里取可读信息。"""
    if not isinstance(j, dict):
        return default
    return str(j.get("error_description") or j.get("error")
               or j.get("message") or default)


def _sms_new_client():
    """借一个无令牌的 GuangyaClient：只用它的 session / headers / device_id。"""
    return GuangyaClient()


def _sms_captcha_init(client, phone_norm):
    """第 0 步：取 captcha_token，挂到 X-Captcha-Token 头上。"""
    try:
        r = client._session.post(
            ACCOUNT_BASE_URL + "/v1/shield/captcha/init",
            headers=client._account_headers(),
            json={"client_id": client._client_id,
                  "action": "POST:/v1/auth/verification",
                  "device_id": client._device_id,
                  "meta": {"username": phone_norm,
                           "phone_number": phone_norm,
                           "VERIFICATION_PHONE": phone_norm}},
            timeout=client.timeout)
    except requests.RequestException as e:
        raise GuangyaError(f"光鸭短信登录：风控初始化失败（网络错误）：{e}")
    try:
        j = r.json()
    except Exception:
        raise GuangyaError("光鸭短信登录：风控初始化失败（返回非 JSON）")
    token = str((j or {}).get("captcha_token") or "").strip()
    if r.status_code >= 400 or (j or {}).get("error") or not token:
        raise GuangyaError("光鸭短信登录：风控初始化失败：%s"
                           % _sms_account_err(j, f"HTTP {r.status_code}"))
    return token


def _sms_request_verification_id(client, phone_norm, captcha_token):
    """第 1 步：发码，取 verification_id。captcha 失效时刷新一次再重试。

    返回 (verification_id, captcha_token)：后者可能在重试里被刷新过，
    调用方须把刷新后的值存回会话（verify 步骤也要带 X-Captcha-Token）。
    """
    for attempt in (0, 1):
        headers = client._account_headers(
            {"X-Captcha-Token": captcha_token} if captcha_token else None)
        try:
            r = client._session.post(
                ACCOUNT_BASE_URL + "/v1/auth/verification",
                headers=headers,
                json={"phone_number": phone_norm, "target": "ANY",
                      "client_id": client._client_id},
                timeout=client.timeout)
        except requests.RequestException as e:
            raise GuangyaError(f"光鸭短信登录：发送验证码失败（网络错误）：{e}")
        try:
            j = r.json()
        except Exception:
            raise GuangyaError("光鸭短信登录：发送验证码失败（返回非 JSON）")
        vid = str((j or {}).get("verification_id") or "").strip()
        if r.status_code < 400 and not (j or {}).get("error") and vid:
            return vid, captcha_token
        err_text = _sms_account_err(j, "")
        if attempt == 0 and ("captcha_invalid" in err_text
                             or "captcha_token expired" in err_text):
            captcha_token = _sms_captcha_init(client, phone_norm)
            continue
        raise GuangyaError("光鸭短信登录：发送验证码失败：%s"
                           % _sms_account_err(j, f"HTTP {r.status_code}"))
    raise GuangyaError("光鸭短信登录：发送验证码失败（风控 token 刷新后仍失败）")


def start_sms_login(phone):
    """手机号发码：风控初始化 + 请求 verification_id。

    返回 session dict（只放内存，不进 store）。成功即表示短信已发出。
    失败抛 GuangyaError（main.py 转成干净的错误信息）。
    """
    phone_norm = _sms_normalize_phone(phone)
    client = _sms_new_client()
    captcha_token = _sms_captcha_init(client, phone_norm)
    vid, captcha_token = _sms_request_verification_id(
        client, phone_norm, captcha_token)
    return {"kind": "sms", "cloud": "guangya", "client": client,
            "phone": phone_norm, "verification_id": vid,
            "captcha_token": captcha_token,
            "expires_in": _GUANGYA_SMS_EXPIRES_IN,
            "created": time.time()}


def verify_sms_code(sess, code):
    """用短信码登录。返回 {"status", "message", "credentials"?}。

    成功时 credentials 里是 {"guangya_access_token": ..., 
    "guangya_refresh_token": ...}，且已在函数内用 /v1/user/me
    （_validate_token）校验通过；验证不过按 failed 处理。
    """
    code = (code or "").strip()
    if not code:
        return {"status": "failed", "message": "请先输入短信验证码"}
    if time.time() - sess.get("created", 0) > _GUANGYA_SMS_EXPIRES_IN:
        return {"status": "failed", "message": "验证码已过期，请重新点「发送验证码」"}
    client = sess["client"]
    headers = client._account_headers(
        {"X-Captcha-Token": sess.get("captcha_token") or ""})
    try:
        r = client._session.post(
            ACCOUNT_BASE_URL + "/v1/auth/verification/verify",
            headers=headers,
            json={"verification_id": sess["verification_id"],
                  "verification_code": code,
                  "client_id": client._client_id},
            timeout=client.timeout)
    except requests.RequestException as e:
        return {"status": "failed", "message": f"验证短信码失败（网络错误）：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "failed", "message": "验证短信码失败（返回非 JSON）"}
    vtoken = str((j or {}).get("verification_token") or "").strip()
    if r.status_code >= 400 or (j or {}).get("error") or not vtoken:
        return {"status": "failed",
                "message": "短信验证码不对或已过期：%s"
                           % _sms_account_err(j, f"HTTP {r.status_code}")}
    try:
        r = client._session.post(
            ACCOUNT_BASE_URL + "/v1/auth/signin",
            headers=headers,
            json={"verification_code": code,
                  "verification_token": vtoken,
                  "username": sess["phone"],
                  "client_id": client._client_id},
            timeout=client.timeout)
    except requests.RequestException as e:
        return {"status": "failed", "message": f"登录失败（网络错误）：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "failed", "message": "登录失败（返回非 JSON）"}
    access = str((j or {}).get("access_token") or "").strip()
    refresh = str((j or {}).get("refresh_token") or "").strip()
    if r.status_code >= 400 or (j or {}).get("error") or not access:
        return {"status": "failed",
                "message": "短信登录失败：%s"
                           % _sms_account_err(j, f"HTTP {r.status_code}")}
    # 用 /v1/user/me 校验令牌有效（驱动 _validate_token 同款）
    try:
        GuangyaClient(access_token=access,
                      refresh_token=refresh)._validate_token()
    except Exception as e:
        return {"status": "failed", "message": f"短信登录成功但令牌校验失败：{e}"}
    return {"status": "confirmed", "message": "短信登录成功",
            "credentials": {"guangya_access_token": access,
                            "guangya_refresh_token": refresh}}
