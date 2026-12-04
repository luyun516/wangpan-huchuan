"""天翼云盘 189 客户端（网页版 Cookie 登录）。

接口照 Aruelius/cloud189（GPL-3.0，Python CLI）移植：
cloud189/api/core.py（master HEAD 26c6618）——listFiles / getFileInfo /
createFolder / createBatchTask+checkBatchTask / 网页版上传（v2/getUserUploadUrl
+ main.action 取 sessionKey + multipart POST）。

约定（与 cloud189 README 一致）：
  * 只支持粘贴整段 Cookie 登录；账号密码登录不在本工具里做。
  * Cookie 登录走「网页版上传」：单次 multipart POST 整文件流式上传，
    **不支持秒传**（秒传要账号密码登录拿到的 sessionSecret 做 HMAC 签名，
    Cookie 里没有）。大文件上传时间较长、无分片断点续传——见 upload_file
    注释里的风险说明。
  * 不照抄 cloud189 的 verify=False：本模块保持默认证书校验。
  * 根目录 id 是 -11（cloud189 与 Alist 189 驱动一致）；"0" 也当根目录处理。
"""

import json
import re
import secrets
import time
from urllib.parse import parse_qs, quote, unquote, urlparse

import requests

from ..core.cookie_util import merge_cookie_string, response_cookie_pairs
from ..core.crypto_util import rsa_pkcs1v15_encrypt

try:
    from ..core.stream_source import http_range_get
except Exception:  # pragma: no cover
    http_range_get = None

HOST = "https://cloud.189.cn"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:74.0) "
      "Gecko/20100101 Firefox/76.0")
ROOT_ID = "-11"
_CHUNK = 8 * 1024 * 1024


class Tianyi189Error(Exception):
    """天翼云盘接口错误（已转成人话）。"""


class Tianyi189AuthExpired(Tianyi189Error):
    """Cookie 失效 / 未登录。"""


def _parse_cookie(cookie):
    """把粘贴的整段 Cookie（a=b; c=d）解析成 dict。"""
    out = {}
    for part in (cookie or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k:
            out[k] = v
    return out


class Tianyi189Client:
    """天翼云盘客户端。cookie 为 cloud.189.cn 登录后复制的整段 Cookie。"""

    def __init__(self, cookie="", timeout=30, on_cookie=None):
        self.cookie = (cookie or "").strip()
        self.timeout = timeout
        # on_cookie(new_cookie)：服务端下发新 Cookie 且合并后有变化时回调，
        # 调用方负责持久化（见 core/clouds.py 工厂）。
        self.on_cookie = on_cookie
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": UA,
            "Referer": "https://open.e.189.cn/",
            "Accept": "application/json;charset=UTF-8",
        })
        for k, v in _parse_cookie(self.cookie).items():
            self.session.cookies.set(k, v, domain=".cloud.189.cn")

    # ---------- 基础请求 ----------

    def _get(self, path, params=None, timeout=None):
        if not self.cookie:
            raise Tianyi189AuthExpired("尚未填写天翼云盘 Cookie：请先粘贴登录后的 Cookie")
        try:
            r = self.session.get(HOST + path, params=params,
                                 timeout=timeout or self.timeout)
        except requests.Timeout:
            raise Tianyi189Error("天翼云盘接口请求超时")
        except requests.RequestException as e:
            raise Tianyi189Error(f"无法连接天翼云盘接口：{e}")
        if r.status_code == 401:
            raise Tianyi189AuthExpired("天翼云盘登录已失效（Cookie 过期），请重新登录复制")
        # 自动刷新：服务端回传的新 Cookie 合并进已存 CK，有变化即回写保存
        self._sync_cookie(response_cookie_pairs(r))
        return r

    def _get_json(self, path, params=None, timeout=None):
        r = self._get(path, params=params, timeout=timeout)
        try:
            return r.json()
        except Exception:
            raise Tianyi189Error("天翼云盘返回了非 JSON（可能触发风控或登录失效）")

    def _post(self, path, data=None, timeout=None):
        if not self.cookie:
            raise Tianyi189AuthExpired("尚未填写天翼云盘 Cookie：请先粘贴登录后的 Cookie")
        try:
            r = self.session.post(HOST + path, data=data,
                                  timeout=timeout or self.timeout)
        except requests.Timeout:
            raise Tianyi189Error("天翼云盘接口请求超时")
        except requests.RequestException as e:
            raise Tianyi189Error(f"无法连接天翼云盘接口：{e}")
        if r.status_code == 401:
            raise Tianyi189AuthExpired("天翼云盘登录已失效（Cookie 过期），请重新登录复制")
        # 自动刷新：服务端回传的新 Cookie 合并进已存 CK，有变化即回写保存
        self._sync_cookie(response_cookie_pairs(r))
        return r

    def _sync_cookie(self, pairs):
        """把服务端回传的 Cookie 合并进已存 CK，有变化时经 on_cookie 回写。

        只按名覆盖，不丢原串里服务端没回传的字段，空值不覆盖。
        返回 True 表示 CK 变了（已回写）。回调异常不影响本次请求。
        """
        if not pairs:
            return False
        new_cookie, changed = merge_cookie_string(self.cookie, pairs)
        if not changed:
            return False
        self.cookie = new_cookie
        if callable(self.on_cookie):
            try:
                self.on_cookie(new_cookie)
            except Exception:
                pass
        return True

    # ---------- 登录校验 ----------

    def check_login(self):
        """照 cloud189 login_by_cookie：GET /v2/getUserLevelInfo.action，
        响应里不含 InvalidSessionKey 即登录有效。"""
        try:
            r = self._get("/v2/getUserLevelInfo.action", timeout=15)
            if "InvalidSessionKey" in (r.text or ""):
                return {"ok": False, "message": "天翼云盘登录已失效（Cookie 过期），请重新登录复制"}
            if r.status_code != 200:
                return {"ok": False, "message": f"天翼云盘自检返回 HTTP {r.status_code}"}
            return {"ok": True, "message": "Cookie 有效，天翼云盘登录正常"}
        except Tianyi189AuthExpired as e:
            return {"ok": False, "message": str(e)}
        except Tianyi189Error as e:
            return {"ok": False, "message": str(e)}

    def refresh_credentials(self):
        """刷新凭据：调一次轻量保活（/v2/getUserLevelInfo.action），触发服务端轮换 Cookie。

        保活请求本身会走 _get()，响应里的 Set-Cookie 由 _sync_cookie
        合并进已存 CK 并回写保存。changed 表示本次 CK 真的换新了。
        服务端不下发新值时 changed=False（仍有效，不算失败）；CK 已失效
        时 ok=False，需重新登录。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self.cookie:
            return {"ok": False, "changed": False,
                    "message": "未配置天翼云盘 Cookie，无法刷新"}
        before = self.cookie
        res = self.check_login()
        changed = self.cookie != before
        if not res.get("ok"):
            return {"ok": False, "changed": changed,
                    "message": res.get("message") or "天翼云盘 Cookie 校验失败"}
        if changed:
            return {"ok": True, "changed": True,
                    "message": "天翼云盘 Cookie 已自动更新并保存"}
        return {"ok": True, "changed": False,
                "message": "天翼云盘 Cookie 仍有效，本次服务端未下发新值"}

    # ---------- 列目录 ----------

    def _is_root(self, parent_id):
        return str(parent_id or "") in ("", "0", ROOT_ID)

    def list_all(self, parent_id="0", max_pages=200):
        """分页拉取整个文件夹（只列当前层，不递归）。

        根目录走 /api/portal/listFiles.action（fileId=-11），其它目录走
        /api/open/file/listFiles.action（folderId=xx），均照 cloud189
        get_root_file_list / get_file_list。
        返回 [{id, name, size, is_dir}]。
        """
        out = []
        seen = set()
        if self._is_root(parent_id):
            page = 1
            while page <= max_pages:
                resp = self._get_json("/api/portal/listFiles.action", params={
                    "fileId": ROOT_ID, "pageNum": page, "pageSize": 100,
                })
                if isinstance(resp, dict) and "errorCode" in resp:
                    raise Tianyi189Error(
                        f"天翼云盘列目录失败：{resp.get('errorMsg') or resp}")
                data = (resp or {}).get("data") or []
                total = int((resp or {}).get("recordCount") or 0)
                new = 0
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    fid = str(item.get("fileId") or "")
                    if not fid or fid in seen:
                        continue
                    seen.add(fid)
                    new += 1
                    try:
                        sz = int(item.get("fileSize") or 0)
                    except (TypeError, ValueError):
                        sz = 0
                    out.append({
                        "id": fid,
                        "name": str(item.get("fileName") or ""),
                        "size": sz,
                        "is_dir": bool(item.get("isFolder")),
                    })
                # 服务端可能忽略 pageNum：无新条目即停，避免重复累加
                if new == 0 or (total and len(out) >= total):
                    break
                page += 1
            return out
        page = 1
        while page <= max_pages:
            resp = self._get_json("/api/open/file/listFiles.action", params={
                "folderId": str(parent_id),
                "orderBy": "lastOpTime",
                "descending": "true",
                "pageNum": page,
                "pageSize": 60,
                "iconOption": 5,
                "mediaType": 0,
            })
            if isinstance(resp, dict) and "errorCode" in resp:
                raise Tianyi189Error(
                    f"天翼云盘列目录失败：{resp.get('errorMsg') or resp}")
            ao = (resp or {}).get("fileListAO") or {}
            total = int(ao.get("count") or 0)
            raw = (ao.get("folderList") or []) + (ao.get("fileList") or [])
            new = 0
            for item in raw:
                if not isinstance(item, dict):
                    continue
                fid = str(item.get("id") or "")
                if not fid or fid in seen:
                    continue
                seen.add(fid)
                new += 1
                try:
                    sz = int(item.get("size") or 0)
                except (TypeError, ValueError):
                    sz = 0
                # cloud189：folderList 里的条目带 fileCount 字段即文件夹
                out.append({
                    "id": fid,
                    "name": str(item.get("name") or ""),
                    "size": sz,
                    "is_dir": "fileCount" in item,
                })
            if new == 0 or (total and len(out) >= total):
                break
            page += 1
            time.sleep(0.2)
        return out

    def list_dirs(self, parent_id="0"):
        """只返回子文件夹，供目录选择器用。"""
        return [x for x in self.list_all(parent_id) if x.get("is_dir")]

    # ---------- 下载直链 ----------

    def _file_info(self, fid):
        """GET /v2/getFileInfo.action：拿文件名、父目录、是否文件夹、直链。"""
        resp = self._get_json("/v2/getFileInfo.action",
                              params={"fileId": str(fid)})
        if not isinstance(resp, dict) or "fileId" not in resp:
            raise Tianyi189Error(f"天翼云盘找不到文件（id={fid}，可能已被删除）")
        return resp

    def download_url(self, fid):
        """取文件下载直链。返回 (url, headers)。

        照 cloud189 down_file_by_id：getFileInfo 里的 downloadUrl 是
        协议相对地址，前面补 "https:"。直链支持 HTTP Range（下载器用
        Range 做断点续传）。
        """
        info = self._file_info(fid)
        durl = info.get("downloadUrl") or ""
        if not durl:
            raise Tianyi189Error("天翼云盘未返回下载直链（文件可能已被删除）")
        if durl.startswith("//"):
            durl = "https:" + durl
        elif durl.startswith("/"):
            durl = HOST + durl
        headers = {"User-Agent": UA, "Referer": HOST}
        return durl, headers

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。"""
        if http_range_get is None:  # pragma: no cover
            raise Tianyi189Error("流式读取模块未加载")
        return http_range_get(self.session, url, headers, offset, length,
                              timeout=timeout, err_cls=Tianyi189Error)

    # ---------- 建目录 ----------

    def make_dir(self, parent_id, name):
        """GET /v2/createFolder.action：建目录；已存在返回已有目录 id。"""
        resp = self._get_json("/v2/createFolder.action", params={
            "parentId": str(parent_id), "fileName": name})
        fid = (resp or {}).get("fileId")
        if fid is None:
            raise Tianyi189Error(f"天翼云盘新建目录「{name}」失败：{resp}")
        return str(fid)

    def ensure_dir(self, rel_dir, parent_id="0"):
        """按 rel_dir（如 "剧名/Season 1"）逐级建目录，返回最深一级 id。"""
        cur = str(parent_id or ROOT_ID)
        for seg in (rel_dir or "").replace("\\", "/").split("/"):
            seg = seg.strip()
            if not seg or seg in (".", ".."):
                continue
            found = ""
            for it in self.list_all(cur):
                if it.get("is_dir") and it.get("name") == seg:
                    found = it["id"]
                    break
            cur = found if found else self.make_dir(cur, seg)
        return cur

    # ---------- 删除 ----------

    def delete_file(self, file_id):
        """删除单个文件/文件夹（供搬运成功后删源）。

        照 cloud189 delete_by_id + _batch_task：先 getFileInfo 拿
        pid/name/isFolder，再 POST /createBatchTask.action 建 DELETE
        任务，轮询 POST /checkBatchTask.action 到 taskStatus==4。
        失败返回 False，不抛错。
        """
        try:
            info = self._file_info(file_id)
            task_info = {
                "fileId": str(info.get("fileId")),
                "srcParentId": str(info.get("parentId")),
                "fileName": info.get("fileName"),
                "isFolder": 1 if info.get("isFolder") else 0,
            }
            r = self._post("/createBatchTask.action", data={
                "type": "DELETE",
                "taskInfos": json.dumps([task_info]),
            })
            task_id = (r.text or "").strip().strip('"').strip("'")
            if not task_id:
                return False
            deadline = time.time() + 120
            while time.time() < deadline:
                time.sleep(0.5)
                try:
                    resp = self._post("/checkBatchTask.action", data={
                        "type": "DELETE", "taskId": task_id}).json()
                except Exception:
                    continue
                status = (resp or {}).get("taskStatus")
                if status == 4:
                    return True
                if status == 5:
                    return False
            return False
        except Exception:
            return False

    # ---------- 上传（网页版 multipart，Cookie 登录唯一可用通道） ----------

    def upload_file(self, name, size, parent_id, source,
                    progress=None, cancel=None, on_stage=None,
                    resume=None, on_resume_save=None):
        """把 source 的内容上传到天翼云盘 parent_id 目录下。

        流程照 cloud189 _upload_file_by_web：
          GET /v2/getUserUploadUrl.action 拿上传节点；
          GET /main.action 从 HTML 里取 sessionKey；
          multipart POST 整文件到上传节点（字段 parentId/fname/
          sessionKey/albumId="undefined"/opertype="1"/upload_file）。

        断点续传（resume / on_resume_save）：本盘**接受这两个参数但
        忽略它们**，每次都从头传，原因如下（已按 189 的两条上传通道
        核实，不是没做）：
          * 本客户端走的是 Cookie 登录的「网页版上传」通道：单次
            multipart POST 整文件，没有上传会话（upload_id）、没有
            分片、没有任何查询已传进度的接口；POST 中途断掉服务端
            不留任何可续传的状态，main.action 取到的 sessionKey 只
            是当次上传的令牌，重建即作废。已传的字节无法复用，
            只能整个重传。
          * 189 确实另有一套 PC 端分片上传 API（InitMultiUpload 拿
            uploadFileId → GetMultiUploadUrls 逐片传 → commit，
            另有 GetUploadFileStatus 可查已传量），理论上能续传；
            但它要求用账号密码登录拿到的 sessionSecret 做 HMAC
            签名（SignatureHeader），Cookie 登录没有 sessionSecret
            ——模块头已注明 Cookie 登录连秒传都做不了，同理也做
            不了 PC 分片上传。改走 PC 通道等于换登录体系 + 重写整
            条上传链，且无法在无真实账号的情况下验证，不在本任务
            范围内；硬造一个“已传分片”进度则是假续传，绝不做。
        因此 resume 无论新旧一律静默丢弃，绝不因陈旧的 resume
        数据报错；on_resume_save 也不调用（没有可持久化的进度）。

        风险（已在模块头注明，不回避）：
          * Cookie 登录无秒传；每次都是实传全部字节。
          * 单次 POST、无分片、无断点续传：几十 GB 文件上传耗时很长，
            中途断网/超时要整个重传；服务端对超大单文件可能有限制，
            本地未实测过大文件——先用小文件试，成功后再传大的。
          * 请求体是生成器流式拼接（preamble + 源分片 + 结尾），
            Content-Length 预先算好，内存占用恒定，不落盘。

        source: 需提供 read_at(offset, length) -> bytes（UrlStreamSource）。
        progress: progress(sent, total)，只在上传阶段调用。
        on_stage: on_stage(stage, message)，这里只报 "upload"。
        返回 {"fid": str, "fast": False}。
        """
        if not self.cookie:
            raise Tianyi189AuthExpired("尚未填写天翼云盘 Cookie：请先粘贴登录后的 Cookie")
        size = int(size)

        def _cancelled():
            return bool(cancel and cancel())

        if on_stage:
            on_stage("upload", "正在上传到天翼云盘（网页版通道，无秒传）…")

        # 1) 拿上传节点
        resp = self._get_json("/v2/getUserUploadUrl.action",
                              timeout=30)
        upload_url = (resp or {}).get("uploadUrl") or ""
        if not upload_url:
            raise Tianyi189Error(f"天翼云盘未返回上传节点：{resp}")
        if upload_url.startswith("//"):
            upload_url = "https:" + upload_url
        elif upload_url.startswith("/"):
            upload_url = HOST + upload_url

        # 2) 从 main.action 取 sessionKey
        r = self._get("/main.action", timeout=30)
        m = re.search(r"sessionKey = '(.+?)'", r.text or "")
        if not m:
            raise Tianyi189Error("天翼云盘上传取 sessionKey 失败（登录可能已失效）")
        session_key = m.group(1)

        # 3) 手工拼 multipart：字段 + 文件流 + 结尾，生成器逐段产出
        boundary = "----tianyi189-" + secrets.token_hex(8)
        bnd = boundary.encode("ascii")
        fname_b = (name or "file").encode("utf-8")
        fields = [
            ("parentId", str(parent_id)),
            ("fname", name or "file"),
            ("sessionKey", session_key),
            ("albumId", "undefined"),
            ("opertype", "1"),
        ]
        pre = bytearray()
        for k, v in fields:
            pre += b"--" + bnd + b"\r\n"
            pre += ('Content-Disposition: form-data; name="%s"\r\n\r\n'
                    % k).encode("utf-8")
            pre += str(v).encode("utf-8") + b"\r\n"
        pre += b"--" + bnd + b"\r\n"
        pre += (b'Content-Disposition: form-data; name="upload_file"; '
                b'filename="')
        pre += fname_b + b'"\r\n'
        pre += b"Content-Type: application/octet-stream\r\n\r\n"
        post = b"\r\n--" + bnd + b"--\r\n"
        total_len = len(pre) + size + len(post)

        sent = [0]

        def _body():
            yield bytes(pre)
            off = 0
            while off < size:
                if _cancelled():
                    raise RuntimeError("已取消")
                ln = min(_CHUNK, size - off)
                chunk = source.read_at(off, ln)
                if not chunk:
                    raise Tianyi189Error(
                        f"天翼云盘上传读取源数据失败（偏移 {off}）")
                yield chunk
                off += len(chunk)
                sent[0] += len(chunk)
                if progress:
                    progress(sent[0], size)
            yield post

        try:
            r = self.session.post(
                upload_url, data=_body(),
                headers={
                    "Content-Type": "multipart/form-data; boundary=%s" % boundary,
                    "Content-Length": str(total_len),
                    "Referer": HOST,
                },
                timeout=None)
        except requests.Timeout:
            raise Tianyi189Error("天翼云盘上传超时（大文件单次上传耗时较长，可重试）")
        except requests.RequestException as e:
            raise Tianyi189Error(f"天翼云盘上传失败：{e}")
        try:
            j = r.json()
        except Exception:
            raise Tianyi189Error(
                f"天翼云盘上传返回异常（HTTP {r.status_code}）："
                f"{(r.text or '')[:200]}")
        fid = (j or {}).get("id")
        if fid is None:
            raise Tianyi189Error(f"天翼云盘上传失败：{j}")
        if progress:
            progress(size, size)
        return {"fid": str(fid), "fast": False}


# ---------------------------------------------------------------------------
# 扫码登录 + 短信验证码登录（2026-12-03 新增）
#
# 扫码流程（2026-12-04 按 gowsp/cloud189 v0.7.0 逐字修正，见调研报告）：
#   0. GET cloud.189.cn/unifyLoginForPC.action（无 /api/portal 前缀）
#      ?appId=9317140619&clientType=10020&timeStamp=<ms>
#      &returnURL=https://m.cloud.189.cn/zhuanti/2020/loginErrorPc/index.html
#      跟随重定向，从最终 Location URL 的 query 取 lt / reqId / appId，
#      该 URL 之后作全部请求的 Referer。
#   0b. POST open.e.189.cn/api/logbox/oauth2/appConf.do
#      （表单 version=2.0&appKey=<页面 appId>；头 Origin/Referer/Reqid/lt）
#      -> data.appKey / clientType / isOauth2 / paramId / returnUrl / reqId。
#   1. GET open.e.189.cn/api/logbox/oauth2/getUUID.do?appId=<页面 appId>
#      （是 GET 不是 POST）-> {uuid, encodeuuid, encryuuid}。
#   2. GET open.e.189.cn/api/logbox/oauth2/image.do
#      ?REQID=<reqId>&uuid=<先 URL 解码的 encodeuuid>
#      -> 二维码图片字节。⚠️ 旧实现只拼 ?uuid=<未解码 encodeuuid> 且缺
#      REQID，服务端查不到会话，生成的码 App 一扫即报“二维码已失效”
#      ——2026-12-04 之前扫码全堵的根因。
#   3. 每 3 秒 POST .../qrcodeLoginState.do（参数放 query string；
#      头 Referer=<登录页 URL>；表单 appId=<appConf 的 appKey> /
#      clientType / returnUrl / paramId / uuid / encryuuid /
#      date=<YYYY-MM-DD HH:MM:SS.毫秒> / timeStamp / cb_SaveName=0 /
#      isOauth2 / state=""）：
#      0 成功（+redirectUrl）、-106 等待、-11002 已扫待确认、
#      -11001 过期、其他失败。
#   旧流程（appId=8025431004、/api/portal 入口、POST 取 uuid、无 appConf、
#   取图缺 REQID）作废，短信登录仍用原 _init_login_page（不受影响）。
#   5. POST api.cloud.189.cn/getSessionForPC.action
#      ?redirectURL=<url 编码>&clientType=TELEPC&version=6.2
#      &channelId=web_cloud.189.cn&rand=<ms> -> res_code==0 为会话成功。
#   5b. 同一个 Session 跟随 redirectUrl + GET cloud.189.cn/main.action，
#      收 jar 里全部 .cloud.189.cn 的 Cookie 拼成 tianyi189_cookie，
#      再用 Tianyi189Client(cookie).check_login() 验证通过才返回。
#      ⚠️ 第 5b 步是未验证环节（扫码流原生只给会话令牌，不给 Cookie；
#      “跟随落 Cookie”取自账号密码登录的既定模式）：验证不过就报失败、
#      不存假凭据。
#
# 短信流程见 ~/workspace/qr-research/tianyi189-sms.md（手机号 + 短信码，
# 不用密码；手机号格式 ^1[3-9]\d{9}$，电信/移动/联通号都支持）：
#   1. 同扫码第 1 步（初始化登录页）+ POST .../config/encryptConf.do
#      （表单 appId）-> data.pubKey（RSA 公钥；页面 j_rsaKey 为备选）。
#      手机号/短信码用该公钥 RSA PKCS#1 v1.5 加密，格式 "{RSA}"+hex
#      （core/crypto_util.rsa_pkcs1v15_encrypt，与 c189_utils 一致）。
#   2. POST .../oauth2/smsNeedcaptcha.do（表单 mobile=RSA(手机号),
#      appKey；头 REQID）-> 裸数字 0（要先填图形验证码）或 1（不用）。
#   2b. 仅当返回 0：GET .../oauth2/picCaptcha.do?token=<captchaToken>
#      &REQID=<reqId>&rnd=<ms> -> 图形验证码图片字节。
#   3. POST .../oauth2/web/sendSmsCode.do（表单 mobile=RSA(手机号),
#      appKey, captchaToken, validateCode=<图形验证码或 "">；头 REQID）
#      -> result 0 已发送；20104/51129 发太频繁、20107 手机号无效、
#      20101 图形验证码错。
#   4. POST .../oauth2/loginSubmit.do（头 lt/REQID；表单 apToken="",
#      appKey, pageKey=normal, accountType=02, userName=RSA(手机号),
#      epd=RSA(短信码), validateCode="", smsValidateCode=<图形验证码或 "">,
#      captchaToken, returnUrl, mailSuffix="", dynamicCheck=TRUE,
#      clientType=10020, cb_SaveName=0, isOauth2=false, state="", paramId）
#      -> result 0 + toUrl 成功；51177 码错、51175/51176 码过期、
#      -2 图形验证码错、68/-3 网络受限 24h、-66/51323 次数耗尽、
#      -133/-134 二次验证（不在本次范围）。
#      成功后同扫码第 5b 步：跟随 toUrl + main.action 收 Cookie 并验证。
# 未验证：扫码/短信登录是否会顶掉用户浏览器里已登录的网页会话（须实测）。
# ---------------------------------------------------------------------------

_QR_APP_ID = "8025431004"  # 仅短信登录用；扫码入口用 _QR_ENTRY_APP_ID
_QR_ENTRY_APP_ID = "9317140619"  # gowsp/cloud189：PC 云盘 unifyLogin 入口
_QR_ENTRY_URL = "https://cloud.189.cn/unifyLoginForPC.action"
_QR_APP_CONF_URL = "https://open.e.189.cn/api/logbox/oauth2/appConf.do"
_QR_CLIENT_TYPE = "10020"
_QR_VERSION = "6.2"
_QR_CHANNEL_ID = "web_cloud.189.cn"
_QR_RETURN_URL = "https://m.cloud.189.cn/zhuanti/2020/loginErrorPc/index.html"
_QR_UNIFY_LOGIN_URL = "https://cloud.189.cn/api/portal/unifyLoginForPC.action"
_QR_GET_UUID_URL = "https://open.e.189.cn/api/logbox/oauth2/getUUID.do"
_QR_IMAGE_URL = "https://open.e.189.cn/api/logbox/oauth2/image.do"
_QR_STATE_URL = "https://open.e.189.cn/api/logbox/oauth2/qrcodeLoginState.do"
_QR_SESSION_URL = "https://api.cloud.189.cn/getSessionForPC.action"
_QR_MAIN_URL = "https://cloud.189.cn/main.action"
_QR_EXPIRES_IN = 300  # 秒；服务端无 TTL，本工具自设上限

_SMS_ENCRYPT_CONF_URL = "https://open.e.189.cn/api/logbox/config/encryptConf.do"
_SMS_NEED_CAPTCHA_URL = "https://open.e.189.cn/api/logbox/oauth2/smsNeedcaptcha.do"
_SMS_PIC_CAPTCHA_URL = "https://open.e.189.cn/api/logbox/oauth2/picCaptcha.do"
_SMS_SEND_CODE_URL = "https://open.e.189.cn/api/logbox/oauth2/web/sendSmsCode.do"
_SMS_LOGIN_SUBMIT_URL = "https://open.e.189.cn/api/logbox/oauth2/loginSubmit.do"
_SMS_EXPIRES_IN = 600  # 秒；登录页令牌有效期未证实，取保守值
_SMS_PHONE_RE = re.compile(r"^1[3-9]\d{9}$")


def _now_ms():
    return str(int(time.time() * 1000))


def _now_date():
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())


def _now_date_ms():
    """gowsp 轮询 date 格式：YYYY-MM-DD HH:MM:SS.毫秒。"""
    now = time.time()
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)) + \
        ".%03d" % int((now % 1) * 1000)


def _init_qr_login_page(sess):
    """扫码入口（gowsp/cloud189 流程）：GET unifyLoginForPC.action，
    跟随重定向，从最终 Location URL 的 query 取 lt / reqId / appId。

    返回 dict（login_page_url / lt / reqId / app_id）。任一关键字段
    缺失时抛 Tianyi189Error。短信登录不受影响，仍走 _init_login_page。
    """
    try:
        r = sess.get(_QR_ENTRY_URL,
                     params={"appId": _QR_ENTRY_APP_ID,
                             "clientType": _QR_CLIENT_TYPE,
                             "timeStamp": _now_ms(),
                             "returnURL": _QR_RETURN_URL},
                     timeout=30, allow_redirects=True)
    except requests.RequestException as e:
        raise Tianyi189Error(f"天翼扫码登录：初始化登录页失败（网络错误）：{e}")
    final_url = r.url or ""
    q = parse_qs(urlparse(final_url).query)
    out = {"login_page_url": final_url}
    for k in ("lt", "reqId", "appId"):
        v = (q.get(k) or [None])[0]
        if v:
            out["lt" if k == "lt" else "reqId" if k == "reqId" else "app_id"] = v
    if not out.get("lt") or not out.get("reqId") or not out.get("app_id"):
        # 兜底：Location 里没带全就从页面 HTML 正则补取。
        html = r.text or ""
        m = re.search(r'lt\s*=\s*"([a-zA-Z0-9_\-]+)"', html)
        if m and not out.get("lt"):
            out["lt"] = m.group(1)
        m = re.search(r'reqId\s*=\s*"([a-f0-9]+)"', html)
        if m and not out.get("reqId"):
            out["reqId"] = m.group(1)
        m = re.search(r'appId\s*=\s*"(\d+)"', html)
        if m and not out.get("app_id"):
            out["app_id"] = m.group(1)
    for k in ("lt", "reqId", "app_id"):
        if not out.get(k):
            raise Tianyi189Error(
                "天翼扫码登录：初始化登录页失败（取不到 %s，可能是接口变了）" % k)
    return out


def _app_conf(sess, login_page_url, app_id, lt, req_id):
    """调 appConf.do 拿轮询要用的 appKey / clientType / paramId /
    returnUrl / isOauth2。失败时返回 None，调用方用页面值兜底。"""
    try:
        r = sess.post(_QR_APP_CONF_URL,
                      data={"version": "2.0", "appKey": app_id},
                      headers={"Content-Type":
                               "application/x-www-form-urlencoded",
                               "Origin": "https://open.e.189.cn",
                               "Referer": login_page_url,
                               "Reqid": req_id, "lt": lt},
                      timeout=15)
        j = r.json()
    except Exception:
        return None
    data = (j or {}).get("data") or {}
    if not data.get("paramId"):
        return None
    return {"app_key": str(data.get("appKey") or app_id),
            "client_type": str(data.get("clientType") or _QR_CLIENT_TYPE),
            "is_oauth2": bool(data.get("isOauth2")),
            "param_id": str(data.get("paramId")),
            "return_url": str(data.get("returnUrl") or _QR_RETURN_URL),
            "req_id": str(data.get("reqId") or req_id)}


def _init_login_page(sess):
    """第 1 步：拉登录页，取 captchaToken / lt / paramId / reqId / j_rsaKey。

    返回 dict；缺关键字段时抛 Tianyi189Error。失败时不自动试
    S3 的无 /api/portal 前缀变体（未验证，留待实测时再加）。
    """
    try:
        r = sess.get(_QR_UNIFY_LOGIN_URL,
                     params={"appId": _QR_APP_ID,
                             "clientType": _QR_CLIENT_TYPE,
                             "returnURL": _QR_RETURN_URL,
                             "timeStamp": _now_ms()},
                     timeout=30)
    except requests.RequestException as e:
        raise Tianyi189Error(f"天翼登录：初始化登录页失败（网络错误）：{e}")
    html = r.text or ""
    out = {}
    m = re.search(r"'captchaToken'\s*value='([^']+)'", html)
    if m:
        out["captchaToken"] = m.group(1)
    m = re.search(r'lt\s*=\s*"([a-zA-Z0-9_\-]+)"', html)
    if m:
        out["lt"] = m.group(1)
    m = re.search(r'paramId\s*=\s*"([A-F0-9]+)"', html)
    if m:
        out["paramId"] = m.group(1)
    m = re.search(r'reqId\s*=\s*"([a-f0-9]+)"', html)
    if m:
        out["reqId"] = m.group(1)
    m = re.search(r'j_rsaKey\s*[:=]\s*[\'"]([^\'"]+)[\'"]', html)
    if m:
        out["j_rsaKey"] = m.group(1)
    for k in ("captchaToken", "lt", "paramId", "reqId"):
        if not out.get(k):
            raise Tianyi189Error(
                "天翼登录：初始化登录页失败（页面里取不到 %s，可能是接口变了）" % k)
    return out


def _harvest_cookie(sess, follow_url, r2_keys=""):
    """跟随 follow_url + 主页，收 189 系 Cookie 并自检。

    返回 (cookie_str, error_message)：验证通过时 error_message 为空；
    否则 cookie_str 为空、error_message 说明原因。绝不写死 cookie 名。

    域放宽到 189.cn：登录会话 Cookie 常写在父域 .189.cn（或 e.189.cn），
    只收 cloud.189.cn 会漏掉它——浏览器本来也会把父域 Cookie 发给
    cloud.189.cn 子域；客户端收到后统一按 .cloud.189.cn 重设。
    r2_keys 是换会话响应的顶层字段名（诊断用，不记值）。
    """
    try:
        r_follow = sess.get(follow_url, timeout=15, allow_redirects=True) if follow_url else None
        r_main = sess.get(_QR_MAIN_URL, timeout=15, allow_redirects=True)
    except requests.RequestException as e:
        return "", f"跟随登录跳转失败（网络错误）：{e}"
    # 诊断：只记 Cookie 名（不记值）、跟随状态与换会话响应字段名，失败时带进报错里
    names = sorted({c.name for c in sess.cookies if c.value})
    follow_st = r_follow.status_code if r_follow is not None else "-"
    diag = "follow=%s main=%s final=%s cookie名=%s 换会话字段=%s" % (
        follow_st, r_main.status_code, (r_main.url or "")[:60], ",".join(names),
        r2_keys or "-")
    cookie = "; ".join(
        f"{c.name}={c.value}" for c in sess.cookies
        if c.value and (c.domain or "").endswith("189.cn"))
    if not cookie:
        domains = sorted({(c.domain or "?") for c in sess.cookies})
        return "", ("登录成功但未取到可用 Cookie（跟随跳转后 jar 里没有 189.cn 的 "
                    "Cookie，jar 域名：%s），请用粘贴方式登录" % ",".join(domains))
    check = Tianyi189Client(cookie).check_login()
    if not check.get("ok"):
        return "", ("登录成功但取到的 Cookie 未通过自检（%s；%s），"
                    "请用粘贴方式登录" % (check.get("message", ""), diag))
    return cookie, ""


# ---------------- 扫码登录 ----------------

def start_qr_login():
    """生成一个扫码登录会话。返回 session dict（只放内存，不进 store）。

    含 qr_kind="image"：二维码图片字节在 qr_image 里（前端走 /qr/image
    取图）。失败抛 Tianyi189Error。
    """
    sess = requests.Session()
    sess.headers.update({
        "User-Agent": UA,
        "Referer": "https://open.e.189.cn/",
        "Accept": "application/json;charset=UTF-8",
    })
    sess.cookies.clear()
    try:
        page = _init_qr_login_page(sess)
    except Tianyi189Error:
        # 新入口不通时退回旧入口（appId=8025431004 + /api/portal），
        # 至少保证二维码能生成；根因修在取图一步，不在入口。
        old = _init_login_page(sess)
        page = {"login_page_url": "https://open.e.189.cn/",
                "lt": old["lt"], "reqId": old["reqId"],
                "app_id": _QR_APP_ID,
                "captchaToken": old.get("captchaToken", "")}
    sess.headers["Referer"] = page["login_page_url"]
    conf = _app_conf(sess, page["login_page_url"], page["app_id"],
                     page["lt"], page["reqId"])
    if conf:
        page["reqId"] = conf["req_id"]
    # getUUID 是 GET（不是 POST），appId 用登录页带回的那个。
    try:
        r = sess.get(_QR_GET_UUID_URL,
                     params={"appId": page["app_id"]}, timeout=30)
    except requests.RequestException as e:
        raise Tianyi189Error(f"天翼扫码登录：获取二维码失败（网络错误）：{e}")
    try:
        j = r.json()
    except Exception:
        raise Tianyi189Error("天翼扫码登录：获取二维码失败（返回非 JSON）")
    uuid_ = str(j.get("uuid") or "")
    encodeuuid = str(j.get("encodeuuid") or "")
    encryuuid = str(j.get("encryuuid") or "")
    if not uuid_ or not encodeuuid or not encryuuid:
        raise Tianyi189Error("天翼扫码登录：获取二维码失败（未返回 uuid）")
    # 取图：必须带 REQID，且 uuid 是 encodeuuid 先 URL 解码后的值
    # （JSON 里的 encodeuuid 含 %2F/%2B/%3D，直接拼服务端查不到会话）。
    img_url = (_QR_IMAGE_URL + "?REQID=" + page["reqId"] +
               "&uuid=" + quote(unquote(encodeuuid), safe=""))
    img_bytes = None
    img_type = "image/png"
    try:
        r2 = sess.get(img_url, timeout=30)
        if r2.status_code == 200 and r2.content:
            img_bytes = r2.content
            img_type = (r2.headers.get("Content-Type") or "image/png"
                        ).split(";")[0] or "image/png"
    except requests.RequestException:
        img_bytes = None  # 拉不到图就让前端直接拼 image.do 地址（见 main.py）
    out = {"kind": "qr", "cloud": "tianyi189", "session": sess,
           "captchaToken": page.get("captchaToken", ""), "lt": page["lt"],
           "paramId": (conf["param_id"] if conf else page.get("paramId", "")),
           "reqId": page["reqId"],
           "login_page_url": page["login_page_url"],
           "app_id": page["app_id"],
           "app_key": (conf["app_key"] if conf else page["app_id"]),
           "client_type": (conf["client_type"] if conf else _QR_CLIENT_TYPE),
           "is_oauth2": (conf["is_oauth2"] if conf else False),
           "return_url": (conf["return_url"] if conf else _QR_RETURN_URL),
           "uuid": uuid_, "encryuuid": encryuuid,
           "qr_kind": "image", "qr_image": img_bytes,
           "qr_image_type": img_type,
           "qr_image_url": img_url,
           "expires_in": _QR_EXPIRES_IN, "created": time.time()}
    return out


def poll_qr_login(sess):
    """轮询一次扫码状态。返回 {"status", "message", "credentials"?}。

    成功时 credentials 里是 {"tianyi189_cookie": ...}，且已在函数内
    用 check_login() 验证通过；验证不过按 failed 处理、不存假凭据。
    """
    if time.time() - sess.get("created", 0) > _QR_EXPIRES_IN:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    s = sess["session"]
    # 轮询参数放 query string，appId 用 appConf 的 appKey，date 带毫秒，
    # Referer 用登录页 URL；缺 appConf 的旧会话用页面值兜底。
    try:
        r = s.post(_QR_STATE_URL,
                   params={"appId": sess.get("app_key") or sess.get("app_id")
                           or _QR_APP_ID,
                           "clientType": sess.get("client_type")
                           or _QR_CLIENT_TYPE,
                           "returnUrl": sess.get("return_url")
                           or _QR_RETURN_URL,
                           "paramId": sess.get("paramId", ""),
                           "uuid": sess["uuid"],
                           "encryuuid": sess["encryuuid"],
                           "date": _now_date_ms(), "timeStamp": _now_ms(),
                           "cb_SaveName": "0",
                           "isOauth2": ("true" if sess.get("is_oauth2")
                                        else "false"),
                           "state": ""},
                   headers={"Referer": sess.get("login_page_url")
                            or "https://open.e.189.cn",
                            "Reqid": sess["reqId"], "lt": sess["lt"]},
                   timeout=15)
    except requests.RequestException as e:
        return {"status": "waiting", "message": f"轮询失败（网络错误），继续等待：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "waiting", "message": "轮询返回非 JSON，继续等待"}
    status = j.get("status")
    try:
        status = int(status)
    except Exception:
        status = None
    if status == 0:
        redirect_url = str(j.get("redirectUrl") or "")
        if not redirect_url:
            return {"status": "failed", "message": "扫码成功但未返回 redirectUrl，请刷新重试"}
        try:
            r2 = s.post(_QR_SESSION_URL,
                        params={"redirectURL": redirect_url,
                                "clientType": "TELEPC",
                                "version": _QR_VERSION,
                                "channelId": _QR_CHANNEL_ID,
                                "rand": _now_ms()},
                        timeout=15)
        except requests.RequestException as e:
            return {"status": "failed",
                    "message": f"扫码成功但换取会话失败（网络错误）：{e}"}
        res_code = None
        # 诊断：只记换会话响应的顶层字段名（不记值），看服务端到底给了什么
        r2_keys = ""
        try:
            r2j = r2.json() or {}
            res_code = int(r2j.get("res_code"))
            r2_keys = ",".join(sorted(str(k) for k in r2j.keys()))
        except Exception:
            m = re.search(r"<res_code>(\d+)</res_code>", r2.text or "")
            if m:
                res_code = int(m.group(1))
            r2_keys = "xml:" + (r2.text or "")[:80].replace("\n", " ")
        if res_code != 0:
            return {"status": "failed",
                    "message": f"扫码成功但换取会话失败（res_code={res_code}），请刷新重试"}
        cookie, err = _harvest_cookie(s, redirect_url, r2_keys=r2_keys)
        if err:
            return {"status": "failed", "message": err}
        return {"status": "confirmed", "message": "扫码登录成功",
                "credentials": {"tianyi189_cookie": cookie}}
    if status == -106:
        return {"status": "waiting", "message": "等待扫码…"}
    if status == -11002:
        return {"status": "scanned", "message": "已扫码，请在手机上确认"}
    if status == -11001:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    msg = str(j.get("msg") or j.get("message") or "未知错误")
    return {"status": "failed",
            "message": f"扫码失败（status={status}，{msg}），请刷新重新获取"}


# ---------------- 短信验证码登录 ----------------

def _sms_pubkey(sess, page):
    """取 RSA 公钥：优先 encryptConf.do 的 pubKey，页面 j_rsaKey 为备选。"""
    try:
        r = sess.post(_SMS_ENCRYPT_CONF_URL, data={"appId": _QR_APP_ID},
                      timeout=15)
        j = r.json()
        data = (j or {}).get("data") or {}
        pub = str(data.get("pubKey") or "")
        if pub:
            return pub
    except Exception:
        pass
    if page.get("j_rsaKey"):
        return page["j_rsaKey"]
    raise Tianyi189Error("天翼短信登录：取不到 RSA 公钥（encryptConf 与页面都无结果）")


def start_sms_login():
    """初始化一次短信登录会话（拉登录页 + 取 RSA 公钥）。

    返回 session dict（只放内存）。此时还不知道手机号，发码前是否要
    图形验证码由 send_sms_code() 调 smsNeedcaptcha 后才知道。
    失败抛 Tianyi189Error。
    """
    sess = requests.Session()
    sess.headers.update({
        "User-Agent": UA,
        "Referer": "https://open.e.189.cn/",
        "Accept": "application/json;charset=UTF-8",
    })
    sess.cookies.clear()
    page = _init_login_page(sess)
    pubkey = _sms_pubkey(sess, page)
    return {"kind": "sms", "cloud": "tianyi189", "session": sess,
            "captchaToken": page["captchaToken"], "lt": page["lt"],
            "paramId": page["paramId"], "reqId": page["reqId"],
            "pubkey": pubkey, "phone": "", "captcha_text": "",
            "expires_in": _SMS_EXPIRES_IN, "created": time.time()}


def get_sms_captcha(sess):
    """拉一次图形验证码图片字节（仅当 smsNeedcaptcha 返回 0 时调用）。

    字节存进会话（前端走 /sms/captcha 取图，不直接访问 189）。
    """
    s = sess["session"]
    try:
        r = s.get(_SMS_PIC_CAPTCHA_URL,
                  params={"token": sess["captchaToken"],
                          "REQID": sess["reqId"], "rnd": _now_ms()},
                  timeout=15)
    except requests.RequestException as e:
        raise Tianyi189Error(f"天翼短信登录：拉图形验证码失败（网络错误）：{e}")
    if r.status_code != 200 or not r.content:
        raise Tianyi189Error("天翼短信登录：拉图形验证码失败（无图片内容）")
    sess["captcha_image"] = r.content
    sess["captcha_image_type"] = (
        r.headers.get("Content-Type") or "image/jpeg").split(";")[0] or "image/jpeg"
    return r.content


def send_sms_code(sess, phone, captcha_text=""):
    """发短信验证码。返回 {"sent": bool, "needs_captcha": bool, "message": str}。

    先调 smsNeedcaptcha：返回 0 且本次没带图形验证码 -> needs_captcha=True
    （调用方展示图形验证码，用户填完再调一次，带上 captcha_text）；
    返回 1 或已带图形验证码 -> 调 sendSmsCode 发码。
    """
    phone = (phone or "").strip()
    # 容错：去掉空格、横杠和 +86/86 前缀（用户常带格式粘贴进来）
    phone = re.sub(r"[\s\-]", "", phone)
    if phone.startswith("+86"):
        phone = phone[3:]
    elif phone.startswith("86") and len(phone) == 13:
        phone = phone[2:]
    if not _SMS_PHONE_RE.match(phone):
        return {"sent": False, "needs_captcha": False,
                "message": "手机号格式不对（应为 11 位 1 开头的手机号）"}
    if time.time() - sess.get("created", 0) > _SMS_EXPIRES_IN:
        return {"sent": False, "needs_captcha": False,
                "message": "登录会话已过期，请重新点「发送验证码」"}
    s = sess["session"]
    try:
        mobile_rsa = rsa_pkcs1v15_encrypt(sess["pubkey"], phone)
    except Exception as e:
        return {"sent": False, "needs_captcha": False,
                "message": f"手机号加密失败：{e}"}
    try:
        r = s.post(_SMS_NEED_CAPTCHA_URL,
                   headers={"REQID": sess["reqId"]},
                   data={"mobile": mobile_rsa, "appKey": _QR_APP_ID},
                   timeout=15)
    except requests.RequestException as e:
        return {"sent": False, "needs_captcha": False,
                "message": f"查询图形验证码失败（网络错误）：{e}"}
    need = (r.text or "").strip()
    if need == "0" and not (captcha_text or "").strip():
        return {"sent": False, "needs_captcha": True,
                "message": "该手机号发码前需要先填图形验证码"}
    if need not in ("0", "1"):
        return {"sent": False, "needs_captcha": False,
                "message": f"查询图形验证码失败（服务端返回异常：{need[:100]}）"}
    try:
        r = s.post(_SMS_SEND_CODE_URL,
                   headers={"REQID": sess["reqId"]},
                   data={"mobile": mobile_rsa, "appKey": _QR_APP_ID,
                         "captchaToken": sess["captchaToken"],
                         "validateCode": (captcha_text or "").strip()},
                   timeout=15)
    except requests.RequestException as e:
        return {"sent": False, "needs_captcha": False,
                "message": f"发送验证码失败（网络错误）：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"sent": False, "needs_captcha": False,
                "message": "发送验证码失败（返回非 JSON）"}
    result = j.get("result")
    try:
        result = int(result)
    except Exception:
        result = None
    if result == 0:
        sess["phone"] = phone
        sess["captcha_text"] = (captcha_text or "").strip()
        return {"sent": True, "needs_captcha": False,
                "message": "验证码已发送（60 秒内不要重发）"}
    if result in (20104, 51129):
        return {"sent": False, "needs_captcha": False,
                "message": "发送太频繁了（24 小时内超限），请明天再试"}
    if result == 20107:
        return {"sent": False, "needs_captcha": False,
                "message": "手机号无效（20107）：该号可能不是此 189 账号绑定的手机号，"
                           "请换 189 账号绑定的手机号重填；或改用扫码登录"}
    if result == 20101:
        return {"sent": False, "needs_captcha": True,
                "message": "图形验证码填错了，请重新填写"}
    return {"sent": False, "needs_captcha": False,
            "message": f"发送验证码失败（result={result}，{j.get('msg') or '未知错误'}）"}


def verify_sms_code(sess, code, captcha_text=""):
    """用短信码登录。返回 {"status", "message", "credentials"?}。

    成功时 credentials 里是 {"tianyi189_cookie": ...}，且已在函数内
    用 check_login() 验证通过；验证不过按 failed 处理、不存假凭据。
    """
    code = (code or "").strip()
    if not code:
        return {"status": "failed", "message": "请先输入短信验证码"}
    phone = sess.get("phone") or ""
    if not phone:
        return {"status": "failed", "message": "请先点「发送验证码」"}
    if time.time() - sess.get("created", 0) > _SMS_EXPIRES_IN:
        return {"status": "failed", "message": "登录会话已过期，请重新点「发送验证码」"}
    s = sess["session"]
    try:
        user_rsa = rsa_pkcs1v15_encrypt(sess["pubkey"], phone)
        code_rsa = rsa_pkcs1v15_encrypt(sess["pubkey"], code)
    except Exception as e:
        return {"status": "failed", "message": f"加密失败：{e}"}
    graphic = (captcha_text or sess.get("captcha_text") or "").strip()
    try:
        r = s.post(_SMS_LOGIN_SUBMIT_URL,
                   headers={"lt": sess["lt"], "REQID": sess["reqId"]},
                   data={"apToken": "", "appKey": _QR_APP_ID,
                         "pageKey": "normal", "accountType": "02",
                         "userName": user_rsa, "epd": code_rsa,
                         "validateCode": "", "smsValidateCode": graphic,
                         "captchaToken": sess["captchaToken"],
                         "returnUrl": _QR_RETURN_URL, "mailSuffix": "",
                         "dynamicCheck": "TRUE", "clientType": _QR_CLIENT_TYPE,
                         "cb_SaveName": "0", "isOauth2": "false",
                         "state": "", "paramId": sess["paramId"]},
                   timeout=15)
    except requests.RequestException as e:
        return {"status": "failed", "message": f"提交登录失败（网络错误）：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "failed", "message": "提交登录失败（返回非 JSON）"}
    result = j.get("result")
    try:
        result = int(result)
    except Exception:
        result = None
    if result == 0 and j.get("toUrl"):
        cookie, err = _harvest_cookie(s, str(j["toUrl"]))
        if err:
            return {"status": "failed", "message": err}
        return {"status": "confirmed", "message": "短信登录成功",
                "credentials": {"tianyi189_cookie": cookie}}
    if result == 51177:
        return {"status": "failed", "message": "短信验证码不对，请重新输入"}
    if result in (51175, 51176):
        return {"status": "failed", "message": "短信验证码已过期，请重新点「发送验证码」"}
    if result == -2:
        return {"status": "failed", "message": "图形验证码不对，请重新填写"}
    if result in (68, -3):
        return {"status": "failed", "message": "网络受限（24 小时），请明天再试"}
    if result in (-66, 51323):
        return {"status": "failed", "message": "登录出错次数太多，请稍后再试"}
    if result in (-133, -134):
        return {"status": "failed",
                "message": "该账号需要二次验证（短信登录不支持），请用粘贴方式登录"}
    return {"status": "failed",
            "message": f"登录失败（result={result}，{j.get('msg') or '未知错误'}）"}
