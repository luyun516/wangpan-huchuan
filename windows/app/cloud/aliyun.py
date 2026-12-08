"""阿里云盘客户端（个人版 refresh_token 驱动）。

移植自 Alist drivers/aliyundrive（aliyun_driver.go / aliyun_util.go，
见 ~/workspace/multicloud-research/），只用标准库 + requests。

约定：
  * 构造时只给 refresh_token；首次请求时换 access_token，拿到新的
    refresh_token 后立刻调 on_token(new_refresh_token) 回写持久化。
  * 不打印、不记录任何 token。
  * 根目录 id 为 "root"。
"""

import base64
import hashlib
import json
import re
import secrets
import time
import uuid

import requests

from ..core import resume as resume_core
from ..core.resume import ResumeExpired

AUTH_TOKEN_URL = "https://auth.alipan.com/v2/account/token"
USER_GET_URL = "https://api.alipan.com/v2/user/get"
FILE_LIST_URL = "https://api.alipan.com/v2/file/list"
DOWNLOAD_URL = "https://api.alipan.com/v2/file/get_download_url"
CREATE_WITH_FOLDERS_URL = "https://api.alipan.com/adrive/v2/file/createWithFolders"
# 续传用：按 file_id + upload_id 取新鲜的分片上传地址（create 时的
# upload_url 是带签名的 OSS 地址，会过期，续传必须重取）
GET_UPLOAD_URL = "https://api.alipan.com/v2/file/get_upload_url"
COMPLETE_URL = "https://api.alipan.com/v2/file/complete"
TRASH_URL = "https://api.alipan.com/v2/recyclebin/trash"
CREATE_SESSION_URL = "https://api.alipan.com/users/v1/users/device/create_session"

SECP_APP_ID = "5dde4e1bdf9e4966b387ba58f4b3fdc3"
X_CANARY = "client=Android,app=adrive,version=v4.1.0"

# driver.go Put: const DEFAULT int64 = 10485760（每片 10 MiB）
PART_SIZE = 10485760
# 秒传预哈希只读文件前 1024 字节（driver.go: CopyWithBufferN(buf, file, 1024)）
PRE_HASH_LEN = 1024
# 完整 SHA1 按 8 MiB 步进读 source.read_at
HASH_STEP = 8 * 1024 * 1024


class AliyunError(Exception):
    """阿里云盘接口错误。code 为服务端返回的错误码（可能为空）。
    data 为服务端返回的原始 JSON（出错时也可能带有 file_id 等字段，
    照 driver.go 的做法，PreHashMatched 时仍要继续用它）。"""

    def __init__(self, message, code="", data=None):
        super().__init__(message)
        self.code = code or ""
        self.message = message
        self.data = data if isinstance(data, dict) else {}


# ---------------------------------------------------------------------------
# secp256k1 纯 Python 实现（仅标准库）
# driver.go Init/sign：deviceID = SHA256(user_id) 的 hex；privateKey 由该
# hex 生成；签名数据为 "<appID>:<deviceID>:<userID>:0" 的 SHA256，
# 用私钥做 ECDSA 签名（dustinxie/ecc SignBytes，RecID|LowerS 选项）。
# ---------------------------------------------------------------------------
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % _P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (lam * lam - x1 - x2) % _P
    return (x3, (lam * (x1 - x3) - y1) % _P)


def _ec_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def _secp256k1_sign(priv_d, digest32):
    """ECDSA 签名，返回 65 字节 r||s||recid（LowerS）。

    # TODO/未验证：dustinxie/ecc 的 SignBytes 在 RecID 选项下返回的
    # 末字节约定（recid 0-3 还是 27+recid），以及服务端是否校验该字节；
    # 源文件里只有 SignBytes 调用，没有给出字节布局。
    """
    z = int.from_bytes(digest32, "big")
    while True:
        k = secrets.randbelow(_N - 1) + 1
        r_point = _ec_mul(k, _G)
        r = r_point[0] % _N
        if r == 0:
            continue
        s = (pow(k, -1, _N) * (z + r * priv_d)) % _N
        if s == 0:
            continue
        if s > _N // 2:
            s = _N - s
        recid = (2 if r_point[0] >= _N else 0) | (r_point[1] & 1)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recid])


class AliyunClient:
    """阿里云盘客户端。

    refresh_token: 个人版 refresh_token（Alist 驱动同款）。
    on_token: 可选回调 on_token(new_refresh_token)，每次拿到新的
        refresh_token 时调用，调用方负责持久化。
    drive_id: 可选；不给则从 user/get 的 default_drive_id 取。
    """

    def __init__(self, refresh_token="", on_token=None, drive_id=None,
                 timeout=30):
        self.refresh_token = (refresh_token or "").strip()
        self.on_token = on_token
        self.drive_id = drive_id
        self.timeout = timeout
        self.session = requests.Session()
        self.access_token = ""
        self.user_id = ""
        # 设备会话状态（driver.go Init / util.go sign / createSession）
        self._device_id = ""      # SHA256(user_id) 的 hex
        self._priv_d = None       # 由 deviceID hex 派生的私钥整数
        self._signature = ""      # 当前 X-Signature（hex）
        self._session_retry = 0
        self._logged_in = False

    # ---------- 登录 / token ----------

    def _refresh_token(self):
        """util.go refreshToken：refresh_token 换 access_token。"""
        if not self.refresh_token:
            raise AliyunError("未配置 refresh_token：请先填入阿里云盘 refresh_token")
        try:
            resp = self.session.post(
                AUTH_TOKEN_URL,
                json={"refresh_token": self.refresh_token,
                      "grant_type": "refresh_token"},
                timeout=self.timeout)
        except requests.RequestException as exc:
            raise AliyunError("换取 access_token 网络失败：%s" % exc)
        try:
            data = resp.json()
        except ValueError:
            raise AliyunError("换取 access_token 失败：服务端返回非 JSON（HTTP %s）"
                              % resp.status_code)
        code = data.get("code") or ""
        if code:
            raise AliyunError("换取 access_token 失败：%s"
                              % (data.get("message") or code), code)
        new_refresh = data.get("refresh_token") or ""
        new_access = data.get("access_token") or ""
        if not new_refresh:
            raise AliyunError("换取 access_token 失败：未返回 refresh_token")
        if not new_access:
            raise AliyunError("换取 access_token 失败：未返回 access_token")
        changed = new_refresh != self.refresh_token
        self.refresh_token = new_refresh
        self.access_token = new_access
        if changed and self.on_token is not None:
            try:
                self.on_token(new_refresh)
            except Exception:
                pass
        return True

    def _derive_device(self):
        """driver.go Init：deviceID = SHA256(user_id) hex；由它派生私钥并签名。"""
        self._device_id = hashlib.sha256(
            self.user_id.encode("utf-8")).hexdigest()
        d = int(self._device_id, 16) % (_N - 1) + 1
        self._priv_d = d
        self._sign()

    def _sign(self):
        """util.go sign：SHA256("<appID>:<deviceID>:<userID>:0") 再 ECDSA 签名。"""
        if self._priv_d is None:
            self._signature = ""
            return
        singdata = "%s:%s:%s:%d" % (SECP_APP_ID, self._device_id,
                                    self.user_id, 0)
        digest = hashlib.sha256(singdata.encode("utf-8")).digest()
        self._signature = _secp256k1_sign(self._priv_d, digest).hex()

    def _create_session(self):
        """util.go createSession：注册设备会话，失败超 3 次即报错。"""
        self._sign()
        self._session_retry += 1
        if self._session_retry > 3:
            self._session_retry = 0
            raise AliyunError("创建设备会话失败：重试 3 次仍未成功")
        pub = _ec_mul(self._priv_d, _G)
        # TODO/未验证：PublicKeyToHex 的具体格式不在所给源文件里；
        # 这里按未压缩公钥 04||x||y 的 hex 发送。
        pub_hex = ("04" + "%064x" % pub[0] + "%064x" % pub[1])
        data = self._api_raw(
            CREATE_SESSION_URL,
            {"deviceName": "samsung",
             "modelName": "SM-G9810",
             "nonce": 0,
             "pubKey": pub_hex,
             "refreshToken": self.refresh_token},
            _retry=False)
        if data is not None:
            self._session_retry = 0
        return data

    def _ensure_login(self):
        """driver.go Init 流程：换 token -> user/get 取 user_id/drive_id -> 签名。"""
        if self._logged_in and self.access_token:
            return
        if not self.refresh_token:
            raise AliyunError("未配置 refresh_token：请先填入阿里云盘 refresh_token")
        self._refresh_token()
        # user/get：Go 源码里此时 state 为空，X-Signature / X-Device-Id 为空串
        data = self._api_raw(USER_GET_URL, {}, _retry=False)
        self.user_id = str(data.get("user_id") or "")
        if not self.user_id:
            raise AliyunError("获取用户信息失败：未返回 user_id")
        if not self.drive_id:
            # TODO/未验证：所给 driver.go 写的是
            #   d.DriveId = d.Addition.DeviceID
            # （Addition 结构不在所给文件里）；此处按通用 user/get 字段取值。
            self.drive_id = (str(data.get("default_drive_id") or "")
                             or str(data.get("resource_drive_id") or "")
                             or str(data.get("drive_id") or ""))
        if not self.drive_id:
            raise AliyunError("获取用户信息失败：未返回 drive_id")
        self._derive_device()
        self._logged_in = True

    # ---------- 基础请求 ----------

    def _headers(self):
        # util.go request：注意 Authorization 是 "Bearer\t" + token（带 TAB，
        # 原样照抄 Go 源码）。
        return {
            "Authorization": "Bearer\t" + self.access_token,
            "content-type": "application/json",
            "origin": "https://www.alipan.com",
            "Referer": "https://alipan.com/",
            "X-Signature": self._signature,
            "x-request-id": str(uuid.uuid4()),
            "X-Canary": X_CANARY,
            "X-Device-Id": self._device_id,
        }

    def _api_raw(self, url, body, _retry=True):
        """发一次 POST JSON，返回解析后的 dict；服务端 code 非空即抛错。"""
        try:
            resp = self.session.post(url, json=body if body is not None else {},
                                     headers=self._headers(),
                                     timeout=self.timeout)
        except requests.RequestException as exc:
            raise AliyunError("请求失败：%s" % exc)
        try:
            data = resp.json()
        except ValueError:
            raise AliyunError("接口返回非 JSON（HTTP %s）" % resp.status_code)
        if not isinstance(data, dict):
            raise AliyunError("接口返回异常：%r" % (data,))
        code = str(data.get("code") or "")
        if code:
            err = AliyunError("阿里云盘接口错误：%s"
                              % (data.get("message") or code), code, data)
            if not _retry:
                raise err
            if code == "AccessTokenInvalid":
                self._logged_in = False
                self._ensure_login()
                return self._api_raw(url, body, _retry=False)
            if code == "DeviceSessionSignatureInvalid":
                self._create_session()
                return self._api_raw(url, body, _retry=False)
            raise err
        if resp.status_code >= 400:
            raise AliyunError("接口返回 HTTP %s" % resp.status_code)
        return data

    def _api(self, url, body):
        self._ensure_login()
        return self._api_raw(url, body)

    # ---------- 对外接口 ----------

    def refresh_credentials(self):
        """强制刷新一次令牌（自动刷新入口）。

        走已有 _refresh_token() 路径（refresh_token 换 access_token，
        新 refresh_token 靠 on_token 回写保存）。changed 表示令牌真的换新了。
        刷新失败时再用 check_login() 校验现有令牌是否仍可用，如实上报。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self.refresh_token:
            return {"ok": False, "changed": False,
                    "message": "未配置阿里 refresh_token，无法刷新"}
        old = self.refresh_token
        try:
            self._refresh_token()
        except AliyunError as e:
            chk = self.check_login()
            if chk.get("ok"):
                return {"ok": True, "changed": False,
                        "message": "阿里令牌仍有效，本次刷新失败（下次自动重试）"}
            return {"ok": False, "changed": False, "message": str(e)}
        except Exception as e:
            return {"ok": False, "changed": False,
                    "message": f"阿里令牌刷新异常：{e}"}
        changed = self.refresh_token != old
        return {"ok": True, "changed": changed,
                "message": "阿里令牌已自动刷新并保存" if changed
                           else "阿里令牌刷新成功，令牌未变"}

    def check_login(self):
        """-> {"ok": bool, "message": str}；绝不抛异常。"""
        if not self.refresh_token:
            return {"ok": False, "message": "未配置 refresh_token：请先填入阿里云盘 refresh_token"}
        try:
            self._ensure_login()
        except AliyunError as exc:
            return {"ok": False, "message": str(exc)}
        except Exception as exc:  # noqa: BLE001 - 对外只给一句话
            return {"ok": False, "message": "登录失败：%s" % exc}
        return {"ok": True, "message": "阿里云盘登录正常"}

    def list_all(self, parent_id):
        """列出目录下全部文件（自动翻页）。每项 {"id","name","size","is_dir"}。"""
        # TODO/未验证：File 结构（file_id/name/type/size 字段名）不在所给
        # 文件里，按 alipan v2/file/list 通用返回字段取值。
        self._ensure_login()
        items = []
        marker = ""
        while True:
            data = self._api_raw(FILE_LIST_URL, {
                "drive_id": self.drive_id,
                "fields": "*",
                "image_thumbnail_process": "image/resize,w_400/format,jpeg",
                "image_url_process": "image/resize,w_1920/format,jpeg",
                "limit": 200,
                "marker": marker,
                "order_by": "name",
                "order_direction": "ASC",
                "parent_file_id": parent_id,
                "video_thumbnail_process": "video/snapshot,t_0,f_jpg,ar_auto,w_300",
                "url_expire_sec": 14400,
            })
            for it in data.get("items") or []:
                try:
                    size = int(it.get("size") or 0)
                except (TypeError, ValueError):
                    size = 0
                items.append({
                    "id": str(it.get("file_id") or ""),
                    "name": str(it.get("name") or ""),
                    "size": size,
                    "is_dir": it.get("type") == "folder",
                })
            marker = data.get("next_marker") or ""
            if not marker:
                break
        return items

    def list_dirs(self, parent_id):
        """只列子目录 -> [{"id", "name"}]。"""
        return [{"id": it["id"], "name": it["name"]}
                for it in self.list_all(parent_id) if it.get("is_dir")]

    def download_url(self, file_id):
        """driver.go Link：取下载直链，返回 (url, headers)。"""
        data = self._api(DOWNLOAD_URL, {
            "drive_id": self.drive_id,
            "file_id": file_id,
            "expire_sec": 14400,
        })
        url = data.get("url") or ""
        if not url:
            raise AliyunError("获取下载链接失败：未返回 url")
        return url, {"Referer": "https://www.alipan.com/"}

    def open_range(self, url, headers, offset, length, timeout=120):
        """按 Range 取一段字节；失败抛 AliyunError。"""
        hdrs = dict(headers or {})
        hdrs["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        try:
            resp = self.session.get(url, headers=hdrs, timeout=timeout)
        except requests.RequestException as exc:
            raise AliyunError("下载失败：%s" % exc)
        if resp.status_code not in (200, 206):
            raise AliyunError("下载失败：HTTP %s" % resp.status_code)
        return resp.content

    def _mkdir(self, parent_id, name):
        """driver.go MakeDir：createWithFolders 建单个文件夹，返回新 file_id。"""
        data = self._api(CREATE_WITH_FOLDERS_URL, {
            "check_name_mode": "refuse",
            "drive_id": self.drive_id,
            "name": name,
            "parent_file_id": parent_id,
            "type": "folder",
        })
        # TODO/未验证：MakeDir 在 Go 里忽略返回值；此处按通用字段取 file_id，
        # 取不到则回头用 list 再找一遍。
        fid = str(data.get("file_id") or "")
        if fid:
            return fid
        for d in self.list_dirs(parent_id):
            if d["name"] == name:
                return d["id"]
        raise AliyunError("创建文件夹失败：未返回 file_id（%s）" % name)

    def ensure_dir(self, rel_dir, parent_id):
        """逐级建目录（不存在才建），返回最深一级的 parent_id。"""
        cur = parent_id
        for seg in (rel_dir or "").replace("\\", "/").split("/"):
            seg = seg.strip()
            if not seg or seg == ".":
                continue
            found = None
            for d in self.list_dirs(cur):
                if d["name"] == seg:
                    found = d["id"]
                    break
            if found:
                cur = found
            else:
                cur = self._mkdir(cur, seg)
        return cur

    # ---------- 上传（driver.go Put 全流程，含秒传） ----------

    def _sha1_of_source(self, source, size):
        """按 8 MiB 步进对 source.read_at 做完整 SHA1。"""
        h = hashlib.sha1()
        done = 0
        while done < size:
            chunk = source.read_at(done, min(HASH_STEP, size - done))
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
        return h.hexdigest()

    def _try_resume_session(self, st, size, count):
        """验证保存的上传会话还能不能续传。

        st 为 resume_core.load() 校验过的状态 dict。
        能用返回 (file_id, upload_id, url_by_part, done_parts, etags)，
        其中 url_by_part 为 {part_number: 新取的 upload_url}，
        done_parts 为确认已在服务端的分片号集合。
        结构不对返回 None（调用方静默丢弃，从头重传）；
        会话已死（get_upload_url 报错/服务端不认）抛 ResumeExpired，
        主服务清空断点后整体重传一次。

        机制（阿里官方 PDS JS SDK 的断点续传做法）：
          * 不重新 create，直接拿保存的 file_id + upload_id 调
            get_upload_url 取新鲜的分片地址——create 时的 upload_url
            是带签名的 OSS 地址，会过期，续传必须重取；
          * 响应里 part_info 若带 etag，说明服务端已收下该片，
            以服务端的 etag 集合为准（能自愈“片已传上、本地没来得及
            记”的情况）；若服务端不报 etag，则信任本地 done_parts。
        """
        file_id = str(st.get("file_id") or "")
        upload_id = str(st.get("upload_id") or "")
        if not file_id or not upload_id:
            return None
        try:
            if int(st.get("part_size") or 0) != PART_SIZE:
                return None
        except (TypeError, ValueError):
            return None
        done = set()
        for n in st.get("done_parts") or []:
            try:
                n = int(n)
            except (TypeError, ValueError):
                continue
            if 1 <= n <= count:
                done.add(n)
        etags = {}
        for k, v in (st.get("etags") or {}).items():
            try:
                n = int(k)
            except (TypeError, ValueError):
                continue
            if 1 <= n <= count and v:
                etags[str(n)] = str(v)
        try:
            data = self._api_raw(GET_UPLOAD_URL, {
                "drive_id": self.drive_id,
                "file_id": file_id,
                "upload_id": upload_id,
                "part_info_list": [{"part_number": i}
                                   for i in range(1, count + 1)],
            })
        except Exception as exc:
            raise ResumeExpired("阿里续传会话已失效：%s" % exc)
        # 服务端若回显 file_id/upload_id，必须与保存的一致
        if data.get("file_id") and str(data["file_id"]) != file_id:
            raise ResumeExpired("阿里续传会话已失效：服务端 file_id 不符")
        if data.get("upload_id") and str(data["upload_id"]) != upload_id:
            raise ResumeExpired("阿里续传会话已失效：服务端 upload_id 不符")
        url_by_part = {}
        server_etags = {}
        for part in data.get("part_info_list") or []:
            try:
                n = int(part.get("part_number"))
            except (TypeError, ValueError):
                continue
            if not 1 <= n <= count:
                continue
            url = part.get("upload_url") or ""
            if url:
                url_by_part[n] = url
            etag = part.get("etag") or ""
            if etag:
                server_etags[n] = str(etag)
        if server_etags:
            # 服务端报了已收分片：以服务端为准
            done = set(server_etags)
            etags = {str(n): e for n, e in server_etags.items()}
        # 缺失的分片必须有新鲜地址，否则会话不可用
        for n in range(1, count + 1):
            if n not in done and n not in url_by_part:
                raise ResumeExpired("阿里续传会话已失效：第 %d 片无上传地址" % n)
        return file_id, upload_id, url_by_part, done, etags

    def upload_file(self, name, size, parent_id, source, progress=None,
                    cancel=None, on_stage=None, resume=None, checkpoint=None):
        """上传文件，返回 {"fid": str, "fast": bool}（fast=True 为秒传命中）。

        source 须有 read_at(offset, length) -> bytes 与 total_size。
        progress(done, total) 按已上传字节回调；cancel() 返回 True 即中止。

        断点续传：支持。create 返回的每片 upload_url 是带签名的 OSS 地址，
        会过期；续传时不重新 create，直接拿保存的 file_id + upload_id 调
        get_upload_url 取新鲜的分片地址，只补没传完的片。服务端若在响应里
        回报已收分片的 etag，以服务端为准（自愈“片已传上、本地没记”的情况）。
        会话过期/服务端不认时抛 ResumeExpired，主服务清空断点从头重传。
        """
        def _stage(s):
            if on_stage is not None:
                try:
                    on_stage(s)
                except Exception:
                    pass

        def _progress(done, total):
            if progress is not None:
                try:
                    progress(done, total)
                except Exception:
                    pass

        def _cancelled():
            try:
                return bool(cancel and cancel())
            except Exception:
                return False

        def _part_len(n):
            # 第 n 片（1-based）的字节数（末片可能不足 10 MiB）
            return min(PART_SIZE, size - (n - 1) * PART_SIZE)

        def _save_state(file_id, upload_id, done_parts, etags, done_bytes):
            # 断点持久化是 best-effort：写盘失败不影响本次上传，
            # 最坏只是下次重试时多传几片。
            st = resume_core.build(
                "aliyun", size, name, done_bytes,
                file_id=file_id, upload_id=upload_id,
                part_size=PART_SIZE,
                done_parts=sorted(done_parts),
                etags={str(k): v for k, v in etags.items()})
            resume_core.ck(checkpoint, st, done_bytes)

        def _upload_parts(file_id, upload_id, url_by_part, done_parts,
                          etags):
            # 传完缺失的分片；done_parts/etags 就地更新，每片成功后落盘。
            _stage("upload")
            done = sum(_part_len(n) for n in done_parts)
            _progress(done, size)
            for n in range(1, count + 1):
                if n in done_parts:
                    continue
                if _cancelled():
                    raise RuntimeError("已取消")
                url = url_by_part.get(n) or ""
                if not url:
                    raise AliyunError("分片上传失败：第 %d 片未返回 upload_url" % n)
                off = (n - 1) * PART_SIZE
                chunk = source.read_at(off, min(PART_SIZE, size - off))
                try:
                    r = self.session.put(url, data=chunk, timeout=self.timeout)
                except requests.RequestException as exc:
                    raise AliyunError("分片上传失败（第 %d 片）：%s" % (n, exc))
                # driver.go 只关 body、不校验状态码；这里 HTTP >= 400 即判失败，
                # 避免静默丢片。
                try:
                    etag = r.headers.get("ETag") or ""
                except Exception:
                    etag = ""
                r.close()
                if r.status_code >= 400:
                    raise AliyunError("分片上传失败（第 %d 片）：HTTP %s"
                                      % (n, r.status_code))
                done_parts.add(n)
                if etag:
                    etags[str(n)] = etag
                done += len(chunk)
                _progress(done, size)
                _save_state(file_id, upload_id, done_parts, etags, done)

        def _complete(file_id, upload_id):
            try:
                resp2 = self._api_raw(COMPLETE_URL, {
                    "drive_id": self.drive_id,
                    "file_id": file_id,
                    "upload_id": upload_id,
                })
            except AliyunError as exc:
                if exc.code != "PreHashMatched":
                    raise
                resp2 = {"file_id": file_id}
            if str(resp2.get("file_id") or "") == file_id:
                return {"fid": file_id, "fast": False}
            raise AliyunError("完成上传失败：%r" % (resp2,))

        self._ensure_login()
        size = int(size)
        count = -(-size // PART_SIZE) if size > 0 else 0
        part_info_list = [{"part_number": i} for i in range(1, count + 1)]
        req_body = {
            "check_name_mode": "overwrite",
            "drive_id": self.drive_id,
            "name": name,
            "parent_file_id": parent_id,
            "part_info_list": part_info_list,
            "size": size,
            "type": "file",
        }

        # --- 断点续传：旧会话能复用就只补缺的分片 ---
        if resume and size > 0:
            st = resume_core.load(resume, "aliyun", size, name)
            if st:
                resumed = self._try_resume_session(st, size, count)
                if resumed is not None:
                    if on_stage:
                        on_stage("upload", "断点续传：跳过已传的 %d 片，接着传…"
                                 % len(resumed[3]))
                    file_id, upload_id, url_by_part, done_parts, etags = resumed
                    _upload_parts(file_id, upload_id, url_by_part,
                                  done_parts, etags)
                    return _complete(file_id, upload_id)
                # 结构不对：静默丢弃 resume 数据，走下面从头传
            # ResumeExpired 从 _try_resume_session 抛上来，主服务接住后
            # 清空断点整体重传一次——这里不吞，让它往上抛。
        # --- 秒传预检（driver.go RapidUpload 分支）：先算前 1024 字节 SHA1
        _stage("hash")
        pre = source.read_at(0, min(PRE_HASH_LEN, size)) if size > 0 else b""
        req_body["pre_hash"] = hashlib.sha1(pre).hexdigest()

        try:
            resp = self._api_raw(CREATE_WITH_FOLDERS_URL, req_body)
        except AliyunError as exc:
            if exc.code != "PreHashMatched":
                raise
            resp = None  # 预哈希命中，走完整秒传（exc.data 已丢弃，Go 里同理重建）
        if resp is not None and resp.get("rapid_upload"):
            _progress(size, size)
            return {"fid": str(resp.get("file_id") or ""), "fast": True}

        if resp is None:
            # PreHashMatched：去掉 pre_hash，算完整 SHA1 + proof_code 再建一次
            req_body.pop("pre_hash", None)
            req_body["content_hash"] = self._sha1_of_source(source, size)
            req_body["content_hash_name"] = "sha1"
            req_body["proof_version"] = "v1"
            # driver.go 注释里的 JS 逻辑：
            #   o = int(md5(access_token)[:16], 16) % size
            #   proof_code = base64(文件[o:o+8])
            if size > 0:
                off = int(hashlib.md5(
                    self.access_token.encode("utf-8")).hexdigest()[:16], 16) % size
                proof = source.read_at(off, min(8, size - off))
            else:
                proof = b""
            req_body["proof_code"] = base64.b64encode(proof).decode("ascii")
            try:
                resp = self._api_raw(CREATE_WITH_FOLDERS_URL, req_body)
            except AliyunError as exc:
                if exc.code != "PreHashMatched":
                    raise
                # Go 里第二次 create 仍把响应体解进同一个 resp；
                # 这里用报错时带回的 body 继续走分片上传。
                resp = exc.data
            if resp.get("rapid_upload"):
                _progress(size, size)
                return {"fid": str(resp.get("file_id") or ""), "fast": True}
            # 秒传失败：继续走分片上传
            if not resp.get("file_id"):
                raise AliyunError("秒传失败后未拿到 file_id，无法继续上传")

        file_id = str(resp.get("file_id") or "")
        upload_id = str(resp.get("upload_id") or "")
        if not file_id or not upload_id:
            raise AliyunError("创建上传会话失败：未返回 file_id/upload_id")

        # --- 分片上传（每片 10 MiB，PUT 到 upload_url）
        parts = resp.get("part_info_list") or []
        url_by_part = {}
        for i, part in enumerate(parts):
            url = part.get("upload_url") or ""
            if url:
                url_by_part[i + 1] = url
        # 建好会话先记一次断点：第 1 片失败也能复用该会话
        _save_state(file_id, upload_id, set(), {}, 0)
        _upload_parts(file_id, upload_id, url_by_part, set(), {})
        return _complete(file_id, upload_id)

    def delete_file(self, file_id):
        """driver.go Remove：移入回收站；失败返回 False，不抛异常。"""
        try:
            self._api(TRASH_URL, {
                "drive_id": self.drive_id,
                "file_id": file_id,
            })
        except Exception:
            return False
        return True


# ---------------------------------------------------------------------------
# 扫码登录（2026-12-03 新增）
# aligo 的扫码流，流程见 ~/workspace/qr-research/aliyun.md：
#   1. GET https://auth.aliyundrive.com/v2/oauth/authorize
#      ?login_type=custom&response_type=code
#      &redirect_uri=https://www.aliyundrive.com/sign/callback
#      &client_id=25dzX3vbYqktVxyX&state={"origin":"file://"}
#      （匿名，只为种 SESSIONID Cookie；全程共用同一个 Session）
#   2. GET https://passport.aliyundrive.com/newlogin/qrcode/generate.do
#      ?appName=aliyun_drive -> content.data：codeContent 是二维码内容
#      （纯文本，服务端用 segno 渲染成 SVG），整个 data 留着第 3 步原样回传。
#   3. 每 3 秒 POST 同名 query.do（表单 = 第 2 步的 data 原样，
#      query 同样 appName=aliyun_drive）-> content.data.qrCodeStatus：
#      NEW 等待、SCANED 已扫待确认、CONFIRMED 已确认、EXPIRED/其他 = 过期失败。
#   4. bizExt 经 Base64 解码 -> gb18030 解码成 JSON 文本 ->
#      ["pds_login_result"]["refreshToken"]。
#   5. 用现有 AliyunClient._refresh_token() 换 access_token（host 用
#      auth.alipan.com，与粘贴流完全相同），存交换后返回的新 refresh_token。
# 未验证：codeContent 的具体格式（链接还是自定义 scheme）未核实；
# 二维码无服务端 TTL，本工具按 300 秒计。
# ---------------------------------------------------------------------------

_QR_AUTHORIZE_URL = "https://auth.aliyundrive.com/v2/oauth/authorize"
_QR_GENERATE_URL = "https://passport.aliyundrive.com/newlogin/qrcode/generate.do"
_QR_QUERY_URL = "https://passport.aliyundrive.com/newlogin/qrcode/query.do"
_QR_CLIENT_ID = "25dzX3vbYqktVxyX"
_QR_APP_NAME = "aliyun_drive"
_QR_UNI_HEADERS = {
    "Referer": "https://aliyundrive.com",
    "User-Agent": ("AliApp(AYSD/5.8.0) com.alicloud.databox/37029260 "
                   "Channel/36176927979800@rimet_android_5.8.0 language/zh-CN "
                   "/Android Mobile/Xiaomi Redmi"),
    "x-canary": "client=Android,app=adrive,version=v5.8.0",
}
_QR_EXPIRES_IN = 300  # 秒；服务端无 TTL，本工具自设上限


def start_qr_login():
    """生成一个扫码登录会话。返回 session dict（只放内存，不进 store）。

    含 qr_kind="content" + qr_content（二维码原始内容，调用方渲染成图）。
    失败抛 AliyunError。
    """
    s = requests.Session()
    s.headers.update(_QR_UNI_HEADERS)
    try:
        s.get(_QR_AUTHORIZE_URL,
              params={"login_type": "custom", "response_type": "code",
                      "redirect_uri": "https://www.aliyundrive.com/sign/callback",
                      "client_id": _QR_CLIENT_ID,
                      "state": '{"origin":"file://"}'},
              timeout=30)
        r = s.get(_QR_GENERATE_URL, params={"appName": _QR_APP_NAME},
                  timeout=30)
    except requests.RequestException as e:
        raise AliyunError("阿里扫码登录：获取二维码失败（网络错误）：%s" % e)
    try:
        j = r.json()
    except Exception:
        raise AliyunError("阿里扫码登录：获取二维码失败（返回非 JSON）")
    data = (j.get("content") or {}).get("data") or {}
    code_content = str(data.get("codeContent") or "")
    if not code_content:
        raise AliyunError("阿里扫码登录：获取二维码失败：%s"
                          % (j.get("message") or "未返回 codeContent"))
    return {"kind": "qr", "cloud": "aliyun", "session": s,
            "qrcode_data": data,
            "qr_kind": "content", "qr_content": code_content,
            "expires_in": _QR_EXPIRES_IN, "created": time.time()}


def _qr_parse_bizext(biz_ext):
    """从扫码确认响应里的 bizExt 取 refreshToken；取不到返回 ""。

    容错（只修解析，不猜凭据）：
      * bizExt 可能是标准 Base64，也可能是 URL-safe Base64（-/_）或缺 padding；
      * 解码后可能是 gb18030，也可能是 utf-8；
      * 解出的 JSON 可能是对象，也可能又包了一层 JSON 字符串；
      * refreshToken 可能在 pds_login_result 里，也可能在顶层。
    """
    raw = (biz_ext or "").strip()
    if not raw:
        return ""
    data = None
    try:
        b64 = raw.translate(str.maketrans("-_", "+/"))
        b64 += "=" * (-len(b64) % 4)
        data = base64.b64decode(b64)
    except Exception:
        data = None
    text = None
    if data is not None:
        for enc in ("gb18030", "utf-8"):
            try:
                text = data.decode(enc)
                break
            except Exception:
                continue
    if text is None:
        text = raw  # 也许 bizExt 本身就是 JSON 文本
    try:
        obj = json.loads(text)
    except Exception:
        return ""
    for _ in range(2):  # 可能包了两层 JSON 字符串
        if isinstance(obj, str):
            try:
                obj = json.loads(obj)
            except Exception:
                return ""
        else:
            break
    if not isinstance(obj, dict):
        return ""
    for key in ("refreshToken", "refresh_token"):
        if obj.get(key):
            return str(obj[key])
    inner = obj.get("pds_login_result") or obj.get("pdsLoginResult") or {}
    if isinstance(inner, str):
        try:
            inner = json.loads(inner)
        except Exception:
            inner = {}
    if isinstance(inner, dict):
        for key in ("refreshToken", "refresh_token"):
            if inner.get(key):
                return str(inner[key])
    return ""


def poll_qr_login(sess):
    """轮询一次扫码状态。返回 {"status", "message", "credentials"?}。"""
    if time.time() - sess.get("created", 0) > _QR_EXPIRES_IN:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    s = sess["session"]
    try:
        r = s.post(_QR_QUERY_URL, params={"appName": _QR_APP_NAME},
                   data=sess["qrcode_data"], timeout=15)
    except requests.RequestException as e:
        return {"status": "waiting", "message": f"轮询失败（网络错误），继续等待：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "waiting", "message": "轮询返回非 JSON，继续等待"}
    login_data = (j.get("content") or {}).get("data") or {}
    status = str(login_data.get("qrCodeStatus") or "")
    if status == "NEW":
        return {"status": "waiting", "message": "等待扫码…"}
    if status == "SCANED":
        return {"status": "scanned", "message": "已扫码，请在手机上确认"}
    if status == "CONFIRMED":
        rt = _qr_parse_bizext(str(login_data.get("bizExt") or ""))
        if not rt:
            keys = ",".join(sorted(str(k) for k in (login_data or {}).keys()))
            return {"status": "failed",
                    "message": "扫码成功但未从 bizExt 取到 refresh_token"
                               f"（返回字段：{keys or '无'}），请刷新重试"}
        # 复用现有客户端的换 token 逻辑（auth.alipan.com，与粘贴流相同）
        try:
            client = AliyunClient(rt)
            client._refresh_token()
            new_rt = client.refresh_token
        except Exception as e:
            return {"status": "failed", "message": f"扫码成功但换取令牌失败：{e}"}
        if not new_rt:
            return {"status": "failed", "message": "扫码成功但换取令牌失败：未返回 refresh_token"}
        return {"status": "confirmed", "message": "扫码登录成功",
                "credentials": {"aliyun_refresh_token": new_rt}}
    if status == "EXPIRED":
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    return {"status": "failed",
            "message": f"扫码失败（qrCodeStatus={status or '未知'}），请刷新重新获取"}
