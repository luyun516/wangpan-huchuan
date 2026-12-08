"""百度网盘客户端（网页版 Cookie 登录）。

移植自 Alist drivers/baidu_netdisk（baidu_driver.go / baidu_util.go，
见 ~/workspace/multicloud-research/）。认证方式按本应用注册表的要求
改用粘贴的整段 pan.baidu.com Cookie（须含 BDUSS），不再走 Alist 的
OAuth access_token / refresh_token：

  * 接口 URL 与参数（method / 表单字段名）全部照驱动原样；
  * 驱动里以 ``?access_token=`` 传递凭证的地方，改为请求头带 Cookie；
  * 百度 Cookie 没有刷新接口，过期只能重新登录再复制 —— check_login
    负责识别“已退出登录”的响应并报出来。

重要约定：
  * Cookie **不打印**：绝不在日志/异常/返回值里出现。服务端回传的新
    Cookie 会自动合并进已存 CK 并回写保存（2026-12-03 用户令：自动刷新），
    只按名覆盖，不丢原串里服务端没回传的字段，空值不覆盖。
  * 本模块的 id 一律是**云盘完整路径**（根目录 "/"，其余如 "/剧名/Season 1/x.mp4"），
    与驱动的 path 模型一致；list / download / delete / mkdir 都直接用它。
    fs_id 只在内存里缓存（供 official 直链兜底用），不暴露给调用方。

TODO/未验证（已取源码里没有这些定义，见文末说明）：
  * types.go / meta.go 不在已取源码中：list 返回条目的字段名
    （server_filename / path / size / isdir / fs_id）、PrecreateResp
    （return_type / uploadid / block_list）、UploadServerResp
    （servers[].server / bak_servers[].server）按驱动调用处的用法推断，
    未经实测。
  * 常量 UPLOAD_FALLBACK_API / UPLOAD_URL_EXPIRE_TIME /
    UPLOAD_RETRY_COUNT / UPLOAD_TIMEOUT / CustomCrackUA 默认值
    同样不在已取源码中，下文用到时以该常量名标注并给了经验默认值。
"""

import hashlib
import json
import posixpath
import re
import time
import uuid

import requests

from ..core.cookie_util import merge_cookie_string, response_cookie_pairs

BASE = "https://pan.baidu.com/rest/2.0"
# 驱动 request() 的重试策略：Attempts(3)，Delay 1s，BackOff
MAX_ATTEMPTS = 3
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
REFERER = "https://pan.baidu.com/"
# linkCrack / linkCrackVideo 用的 UA 是驱动的 CustomCrackUA；
# TODO/未验证：该字段默认值不在已取源码中，这里暂用 pan.baidu.com。
CRACK_UA = "pan.baidu.com"
# linkOfficial 的 HEAD 请求用的 UA（驱动写死 "pan.baidu.com"）
OFFICIAL_UA = "pan.baidu.com"

# 分片大小（驱动 getSliceSize）：非会员 4MB，会员 16MB，超级会员 32MB；
# 单文件最多 2048 个分片（MaxSliceNum）。
SLICE_DEFAULT = 4 * 1024 * 1024
SLICE_VIP = 16 * 1024 * 1024
SLICE_SVIP = 32 * 1024 * 1024
MAX_SLICE_NUM = 2048
# 秒传 / precreate 需要的“首 256KB MD5”（驱动 Put 里的 SliceSize 常量）
SLICE_MD5_LEN = 256 * 1024
# 哈希预读步长（任务要求 8MB）
HASH_STEP = 8 * 1024 * 1024
# 上传域名缓存有效期；
# TODO/未验证：UPLOAD_URL_EXPIRE_TIME 的值不在已取源码中，暂按 1 小时。
UPLOAD_URL_TTL = 3600
# 上传域名拿不到时的兜底；
# TODO/未验证：UPLOAD_FALLBACK_API 的值不在已取源码中，暂用 c.pcs.baidu.com。
UPLOAD_FALLBACK_API = "https://c.pcs.baidu.com"
# 分片上传单次超时；
# TODO/未验证：UPLOAD_TIMEOUT 的值不在已取源码中，暂按 300 秒。
UPLOAD_SLICE_TIMEOUT = 300
# 分片上传重试次数；
# TODO/未验证：UPLOAD_RETRY_COUNT 的值不在已取源码中，暂按 2 次重试（共 3 次尝试）。
UPLOAD_SLICE_RETRIES = 2

# 驱动 request() 里触发 token 刷新的 errno；Cookie 没有刷新接口，
# 这里一律视为“登录已失效”。
AUTH_ERRNOS = {111, -6, 20016}


class BaiduError(Exception):
    """百度网盘接口错误（已转成人话）。"""


class _UploadIdExpired(BaiduError):
    """uploadid 过期/失效（驱动的 ErrUploadIDExpired），触发整轮重传。"""


def _friendly_errno(errno, raw_msg, where):
    low = (raw_msg or "").lower()
    if errno in AUTH_ERRNOS or "login" in low or "未登录" in raw_msg or "登录" in raw_msg and "失效" in raw_msg:
        return ("百度 Cookie 已失效（请重新登录 pan.baidu.com，"
                "再复制整段 Cookie 粘贴过来）")
    if errno == 31061:
        return f"百度秒传未命中（文件不在百度服务器上，需完整上传）：{where}"
    if errno == -8 or "already exists" in low or "已存在" in raw_msg:
        return f"百度网盘上已存在同名文件/目录：{where}"
    if errno == 31023:
        return f"百度返回 31023（该文件暂不支持此方式获取直链）：{where}"
    if raw_msg:
        return f"百度接口返回错误 errno={errno}（{where}）：{raw_msg}"
    return f"百度接口返回错误 errno={errno}（{where}）"


class BaiduClient:
    """百度网盘客户端。cookie 为 pan.baidu.com 登录后复制的整段 Cookie 字符串。"""

    def __init__(self, cookie="", timeout=30, on_cookie=None):
        self.cookie = (cookie or "").strip()
        self.timeout = timeout
        # on_cookie(new_cookie)：服务端下发新 Cookie 且合并后有变化时回调，
        # 调用方负责持久化（见 core/clouds.py 工厂）。
        self.on_cookie = on_cookie
        self.session = requests.Session()
        # 路径 -> fs_id（list_all 时顺手缓存，供 official 直链兜底用）
        self._fsid = {}
        # 会员类型：0 普通（4MB 分片）、1 会员（16MB）、2 超级会员（32MB）；
        # check_login 调 /xpan/nas?method=uinfo 后填入，未知时按 0 处理。
        self.vip_type = 0
        # 上传域名缓存（驱动 getUploadUrl：缓存 1h，并发合并单飞）
        self._upload_url = ""
        self._upload_url_at = 0.0

    # ---------- 基础请求 ----------

    def _has_bduss(self):
        return "BDUSS=" in self.cookie

    def _headers(self, extra=None):
        h = {
            "Cookie": self.cookie,
            "User-Agent": UA,
            "Referer": REFERER,
            "Accept": "application/json, text/plain, */*",
        }
        if extra:
            h.update(extra)
        return h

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

    def _request(self, method, url, params=None, data=None, timeout=None,
                 expect_json=True):
        """统一请求：返回解析后的 JSON dict；失败抛 BaiduError。

        照驱动 request()：errno != 0 即失败；网络异常重试 3 次（BackOff）。
        与驱动不同：不带 access_token、不刷新 token（百度 Cookie 没有刷新
        接口，续命只靠服务端每次响应回传的 Set-Cookie 合并回写）；
        errno 111/-6/20016 直接报“Cookie 已失效”。
        """
        if not self.cookie:
            raise BaiduError("尚未填写百度网盘 Cookie：请先在 pan.baidu.com "
                             "登录后复制整段 Cookie（含 BDUSS）粘贴过来")
        last_err = None
        for attempt in range(MAX_ATTEMPTS):
            try:
                r = self.session.request(
                    method, url, params=params, data=data,
                    headers=self._headers(),
                    timeout=timeout or self.timeout,
                    allow_redirects=False,
                )
            except requests.Timeout as e:
                last_err = BaiduError(f"百度接口请求超时：{e}")
            except requests.RequestException as e:
                last_err = BaiduError(f"无法连接百度接口：{e}")
            else:
                if r.status_code in (401, 403):
                    raise BaiduError(
                        "百度 Cookie 已失效（HTTP %s）：请重新登录 "
                        "pan.baidu.com 后复制整段 Cookie 粘贴过来"
                        % r.status_code)
                # 自动刷新：服务端回传的新 Cookie 合并进已存 CK，有变化即回写保存
                self._sync_cookie(response_cookie_pairs(r))
                if not expect_json:
                    return r
                try:
                    j = r.json()
                except Exception:
                    raise BaiduError(
                        f"百度返回了非 JSON（HTTP {r.status_code}），"
                        "可能触发了风控")
                if not isinstance(j, dict):
                    raise BaiduError(
                        f"百度返回了意料之外的内容（HTTP {r.status_code}）")
                errno = int(j.get("errno") or 0)
                if errno != 0:
                    raise BaiduError(_friendly_errno(
                        errno, str(j.get("errmsg") or j.get("show_msg") or ""),
                        url))
                return j
            if attempt < MAX_ATTEMPTS - 1:
                time.sleep(1 * (attempt + 1))
        raise last_err or BaiduError("百度接口请求失败")

    def _get(self, pathname, params=None, timeout=None):
        """驱动 get()：GET https://pan.baidu.com/rest/2.0 + pathname。"""
        return self._request("GET", BASE + pathname, params=params,
                             timeout=timeout)

    def _post_form(self, pathname, params=None, form=None, timeout=None):
        """驱动 postForm()：POST 同上地址，query 串 params，表单体 form。"""
        return self._request("POST", BASE + pathname, params=params,
                             data=form, timeout=timeout)

    # ---------- 登录校验 ----------

    def check_login(self):
        """用驱动 Init() 的 /xpan/nas?method=uinfo 校验 Cookie 是否有效。

        不抛异常。百度 Cookie 没有专门的刷新接口，续命只靠每次请求后
        服务端回传的 Set-Cookie 合并回写；彻底失效只能重新登录再复制。
        """
        if not self.cookie:
            return {"ok": False, "message": "未填写百度网盘 Cookie：请先在 "
                    "pan.baidu.com 登录后复制整段 Cookie（含 BDUSS）粘贴过来"}
        if not self._has_bduss():
            return {"ok": False, "message": "Cookie 里没有找到 BDUSS：请确认复制的是 "
                    "pan.baidu.com 登录后的完整 Cookie（不是其它站点的）"}
        try:
            j = self._get("/xpan/nas", {"method": "uinfo"}, timeout=15)
        except BaiduError as e:
            return {"ok": False, "message": str(e)}
        except Exception as e:  # 兜底：绝不抛到调用方
            return {"ok": False, "message": f"百度登录校验失败：{e}"}
        try:
            self.vip_type = int(j.get("vip_type") or 0)
        except (TypeError, ValueError):
            self.vip_type = 0
        vip_msg = {0: "", 1: "（普通会员）", 2: "（超级会员）"}.get(
            self.vip_type, "")
        return {"ok": True,
                "message": f"百度登录正常{vip_msg}",
                "vip_type": self.vip_type}

    def refresh_credentials(self):
        """刷新凭据：调一次轻量保活（/xpan/nas?method=uinfo），触发服务端轮换 Cookie。

        保活请求本身会走 _request()，响应里的 Set-Cookie 由 _sync_cookie
        合并进已存 CK 并回写保存。changed 表示本次 CK 真的换新了。
        服务端不下发新值时 changed=False（仍有效，不算失败）；CK 已失效
        时 ok=False，需重新登录。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self.cookie:
            return {"ok": False, "changed": False,
                    "message": "未配置百度网盘 Cookie，无法刷新"}
        before = self.cookie
        res = self.check_login()
        changed = self.cookie != before
        if not res.get("ok"):
            return {"ok": False, "changed": changed,
                    "message": res.get("message") or "百度 Cookie 校验失败"}
        if changed:
            return {"ok": True, "changed": True,
                    "message": "百度 Cookie 已自动更新并保存"}
        return {"ok": True, "changed": False,
                "message": "百度 Cookie 仍有效，本次服务端未下发新值"}

    # ---------- 列目录 ----------

    def list_all(self, parent_id):
        """列出某目录的直接子项（不递归）。

        驱动 getFiles()：GET /xpan/file?method=list&dir=&web=web，
        start/limit=200 分页拉满。id 取条目 path（完整路径）。
        """
        parent_id = parent_id or "/"
        out = []
        start = 0
        limit = 200
        while True:
            j = self._get("/xpan/file", {
                "method": "list",
                "dir": parent_id,
                "web": "web",
                "start": str(start),
                "limit": str(limit),
            })
            raw = j.get("list") or []
            if not raw:
                break
            for f in raw:
                if not isinstance(f, dict):
                    continue
                # TODO/未验证：条目字段名（server_filename/path/size/isdir/fs_id）
                # 取自驱动对 File 结构体的用法，types.go 不在已取源码中。
                path = str(f.get("path") or "")
                name = str(f.get("server_filename") or "")
                if not name and path:
                    name = path.rstrip("/").rsplit("/", 1)[-1]
                if not path and name:
                    path = posixpath.join(parent_id, name)
                try:
                    size = int(f.get("size") or 0)
                except (TypeError, ValueError):
                    size = 0
                try:
                    is_dir = int(f.get("isdir") or 0) == 1
                except (TypeError, ValueError):
                    is_dir = False
                if path and f.get("fs_id") is not None:
                    try:
                        self._fsid[path] = str(int(f["fs_id"]))
                    except (TypeError, ValueError):
                        pass
                out.append({
                    "id": path,
                    "name": name,
                    "size": size,
                    "is_dir": is_dir,
                })
            if len(raw) < limit:
                break
            start += limit
        return out

    def list_dirs(self, parent_id):
        """只返回子文件夹 [{id, name}]，供“选择目标目录”用。"""
        return [{"id": it["id"], "name": it["name"]}
                for it in self.list_all(parent_id) if it.get("is_dir")]

    # ---------- 下载直链 ----------

    def download_url(self, file_id):
        """取文件下载直链。返回 (url, headers)。

        直链选择（见 baidu_util.go 三个 Link 实现）：
          * 首选 linkCrack：GET https://pan.baidu.com/api/filemetas，
            target=["<完整路径>"]&dlink=1&web=5&origin=dlna，取 info[0].dlink。
            它是**路径型**接口，与本模块“id 即完整路径”的模型直接契合，
            不用先查 fs_id；且它是 pan.baidu.com 的网页接口，走 Cookie
            认证，不依赖 access_token。
          * 兜底 linkOfficial：GET /xpan/multimedia?method=filemetas&
            fsids=[fs_id]&dlink=1，取 list[0].dlink，再 HEAD 跟 302
            取 Location。驱动原版要在 dlink 后拼 ``&access_token=``，
            Cookie 登录没有 access_token 可拼，故这里改成 HEAD 时直接带
            Cookie；且它要 fs_id，需先从 list 缓存/父目录现查，多一次请求，
            所以只作兜底。
          * 不用 linkCrackVideo：它是 /api/mediainfo?type=VideoURL，
            只给视频返回播放用 dlink（驱动还为它特判 errno 31023），
            不是通用文件直链。
        三种 dlink 都是直指 CDN 文件内容的直链，支持 HTTP Range；
        open_range 还会强制校验 206/200，Range 不可用会直接报错而不是
        静默错位。
        """
        # ---- 首选：crack（路径型）----
        try:
            j = self._request(
                "GET", "https://pan.baidu.com/api/filemetas",
                params={
                    "target": json.dumps([file_id]),
                    "dlink": "1",
                    "web": "5",
                    "origin": "dlna",
                })
            info = j.get("info") or []
            if info and isinstance(info[0], dict):
                url = str(info[0].get("dlink") or "")
                if url:
                    return url, self._download_headers(CRACK_UA)
        except BaiduError:
            pass  # crack 失败则落到 official 兜底
        # ---- 兜底：official（需 fs_id）----
        fs_id = self._fs_id_for_path(file_id)
        if not fs_id:
            raise BaiduError(
                "百度未返回下载直链（crack 接口无 dlink，且查不到该文件的 "
                "fs_id，无法走 official 接口）：文件可能已被删除或触发风控")
        j = self._get("/xpan/multimedia", {
            "method": "filemetas",
            "fsids": "[%s]" % fs_id,
            "dlink": "1",
        })
        lst = j.get("list") or []
        if not lst or not isinstance(lst[0], dict):
            raise BaiduError("百度未返回下载直链（official 接口无数据）")
        dlink = str(lst[0].get("dlink") or "")
        if not dlink:
            raise BaiduError("百度返回的下载直链为空")
        # 驱动 linkOfficial：NoRedirectClient HEAD（UA pan.baidu.com），取 Location。
        # Cookie 版：HEAD 直接带 Cookie，不拼 access_token。
        try:
            r = self.session.head(
                dlink, headers=self._headers({"User-Agent": OFFICIAL_UA}),
                timeout=self.timeout, allow_redirects=False)
            loc = (r.headers.get("location") or "").strip()
            if loc:
                dlink = loc
        except requests.RequestException:
            pass  # HEAD 失败不致命，仍返回原始 dlink 让 open_range 去试
        return dlink, self._download_headers(OFFICIAL_UA)

    def _download_headers(self, ua):
        return {
            "Cookie": self.cookie,
            "Referer": REFERER,
            "User-Agent": ua,
        }

    def _fs_id_for_path(self, path):
        """取某路径的 fs_id：先查 list 缓存，否则列父目录现查。"""
        if path in self._fsid:
            return self._fsid[path]
        parent = posixpath.dirname(path.rstrip("/")) or "/"
        name = path.rstrip("/").rsplit("/", 1)[-1]
        try:
            for it in self.list_all(parent):
                if it.get("name") == name:
                    return self._fsid.get(it["id"])
        except BaiduError:
            return None
        return None

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。

        返回 bytes（保证读满 length 或抛错）。stream=True 且最多只读
        length 字节 —— 若服务端忽略 Range 返回整个文件，直接读会撑爆内存。
        非 206/200、或 200 且 offset>0（服务端忽略 Range）都抛 BaiduError。
        """
        h = dict(headers or {})
        h["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        try:
            r = self.session.get(url, headers=h, timeout=timeout, stream=True)
        except requests.Timeout:
            raise BaiduError(f"读取百度文件超时（偏移 {offset}）")
        except requests.RequestException as e:
            raise BaiduError(f"读取百度文件失败（偏移 {offset}）：{e}")
        try:
            if r.status_code not in (200, 206):
                raise BaiduError(
                    f"百度下载直链返回 HTTP {r.status_code}（偏移 {offset}）："
                    "直链可能已过期，请重试或重新获取直链")
            if r.status_code == 200 and offset > 0:
                raise BaiduError(
                    "百度下载直链不支持分段读取（Range），无法边下边传")
            try:
                total = int(r.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                total = 0
            if total and total > length + 1 and r.status_code == 200:
                raise BaiduError(
                    "百度下载直链忽略了 Range（返回整个文件），无法边下边传，"
                    "已中止以免占满内存")
            buf = bytearray()
            last_t = time.monotonic()
            stall = 90
            for chunk in r.iter_content(min(1024 * 1024, max(4096, length))):
                now = time.monotonic()
                if now - last_t > stall:
                    raise BaiduError(
                        f"百度下载在偏移 {offset} 处停滞超过 {stall}s"
                        "（限速或连接中断），请重试")
                last_t = now
                if not chunk:
                    continue
                need = length - len(buf)
                buf.extend(chunk[:need])
                if len(buf) >= length:
                    break
            if len(buf) < length:
                raise BaiduError(
                    f"百度下载在偏移 {offset} 处提前结束"
                    f"（仅收到 {len(buf)}/{length} 字节）：直链可能已过期，请重试")
            return bytes(buf)
        finally:
            r.close()

    # ---------- 建目录 / 上传 ----------

    def _create(self, path, size, isdir, uploadid="", block_list="",
                mtime=0, ctime=0):
        """驱动 create()：POST /xpan/file?method=create。

        表单：path / size / isdir / rtype=3（+ uploadid / block_list /
        local_mtime / local_ctime）。返回原始 JSON dict（create 成功时
        含新文件的 fs_id 等字段）。
        """
        form = {
            "path": path,
            "size": str(int(size)),
            "isdir": str(int(isdir)),
            "rtype": "3",
        }
        if mtime and ctime:
            form["local_mtime"] = str(int(mtime))
            form["local_ctime"] = str(int(ctime))
        if uploadid:
            form["uploadid"] = uploadid
        if block_list:
            form["block_list"] = block_list
        return self._post_form("/xpan/file", {"method": "create"}, form)

    def _manage(self, opera, filelist):
        """驱动 manage()：POST /xpan/file?method=filemanager&opera=<op>。

        表单：async=0 / filelist=<JSON> / ondup=fail。
        delete 传路径字符串列表；move/rename/copy 传对象列表（本模块只用 delete）。
        """
        return self._post_form("/xpan/file",
                               {"method": "filemanager", "opera": opera},
                               {"async": "0",
                                "filelist": json.dumps(filelist),
                                "ondup": "fail"})

    def ensure_dir(self, rel_dir, parent_id):
        """在 parent_id 下按 rel_dir 逐级建目录（驱动 MakeDir 的 create 调用，
        isdir=1）。rel_dir 为 "" 时原样返回 parent_id。

        每级先列目录看是否已存在（存在则直接进下一级）；不存在才 create。
        create 报“已存在”时重列一次确认，确认存在也视为成功。
        返回最终目录的 id（即完整路径）。
        """
        parent_id = parent_id or "/"
        rel = (rel_dir or "").strip().strip("/")
        if not rel:
            return parent_id
        cur = parent_id
        for seg in [s for s in rel.split("/") if s and s != "."]:
            target = posixpath.join(cur, seg)
            exists = False
            try:
                for it in self.list_all(cur):
                    if it.get("is_dir") and it.get("name") == seg:
                        exists = True
                        target = it["id"]
                        break
            except BaiduError:
                pass  # 列目录失败不致命，直接尝试 create，让服务端判重
            if not exists:
                try:
                    self._create(target, 0, 1)
                except BaiduError:
                    # 可能并发/缓存导致已存在：重列一次确认
                    try:
                        for it in self.list_all(cur):
                            if it.get("is_dir") and it.get("name") == seg:
                                exists = True
                                target = it["id"]
                                break
                    except BaiduError:
                        pass
                    if not exists:
                        raise
            cur = target
        return cur

    def _get_slice_size(self, filesize):
        """驱动 getSliceSize()：按会员类型定分片大小，并保证分片数 <= 2048。"""
        if self.vip_type == 1:
            size = SLICE_VIP
        elif self.vip_type == 2:
            size = SLICE_SVIP
        else:
            size = SLICE_DEFAULT
        while size < SLICE_SVIP and filesize > MAX_SLICE_NUM * size:
            size *= 2
        return size

    def _hash_pass(self, source, size, slice_size, cancel):
        """一次预读算齐三个哈希（驱动 Put 里的多路并行哈希）：

        * content_md5：整文件 MD5；
        * block_list：每片一个 MD5（分片按 slice_size 切）；
        * slice_md5：前 256KB 的 MD5。
        按 8MB 步长调 source.read_at(offset, length)，不把整文件读进内存。
        返回 (content_md5, slice_md5, block_list_json_str)。
        """
        file_md5 = hashlib.md5()
        slice_md5_h = hashlib.md5()
        block_list = []
        count = (size + slice_size - 1) // slice_size
        for i in range(count):
            if cancel is not None and cancel():
                raise RuntimeError("已取消")
            off = i * slice_size
            left = min(slice_size, size - off)
            slice_h = hashlib.md5()
            pos = off
            while left > 0:
                if cancel is not None and cancel():
                    raise RuntimeError("已取消")
                step = min(HASH_STEP, left)
                chunk = source.read_at(pos, step)
                if len(chunk) != step:
                    raise BaiduError(
                        f"读取源文件失败（偏移 {pos}）：只读到 "
                        f"{len(chunk)}/{step} 字节")
                file_md5.update(chunk)
                slice_h.update(chunk)
                if pos < SLICE_MD5_LEN:
                    take = min(len(chunk), SLICE_MD5_LEN - pos)
                    slice_md5_h.update(chunk[:take])
                pos += step
                left -= step
            block_list.append(slice_h.hexdigest())
        return (file_md5.hexdigest(), slice_md5_h.hexdigest(),
                json.dumps(block_list))

    def _request_upload_url(self, path, uploadid):
        """驱动 requestForUploadUrl()：GET d.pcs.baidu.com 拿上传域名。

        GET https://d.pcs.baidu.com/rest/2.0/pcs/file
            ?method=locateupload&appid=250528&path=&uploadid=&upload_version=2.0
        取 servers[0].server，空则取 bak_servers[0].server。
        """
        j = self._request(
            "GET", "https://d.pcs.baidu.com/rest/2.0/pcs/file",
            params={"method": "locateupload",
                    "appid": "250528",
                    "path": path,
                    "uploadid": uploadid,
                    "upload_version": "2.0"})
        # TODO/未验证：servers / bak_servers 字段名取自驱动用法，
        # UploadServerResp 类型定义不在已取源码中。
        servers = j.get("servers") or []
        bak = j.get("bak_servers") or []
        for lst in (servers, bak):
            if lst and isinstance(lst[0], dict):
                u = str(lst[0].get("server") or "")
                if u:
                    return u
        raise BaiduError("百度未返回上传服务器地址")

    def _get_upload_url(self, path, uploadid):
        """驱动 getUploadUrl()：上传域名缓存 1h，失败回落到 UPLOAD_FALLBACK_API。"""
        now = time.time()
        if self._upload_url and now - self._upload_url_at < UPLOAD_URL_TTL:
            return self._upload_url
        try:
            url = self._request_upload_url(path, uploadid)
        except BaiduError:
            url = UPLOAD_FALLBACK_API
        self._upload_url = url
        self._upload_url_at = now
        return url

    def _precreate(self, path, size, block_list_str, content_md5="",
                   slice_md5=""):
        """驱动 precreate()：POST /xpan/file?method=precreate。

        表单：path / size / isdir=0 / autoinit=1 / rtype=3 / block_list
        （首次上传还带 content-md5 / slice-md5）。返回原始 JSON dict，
        含 return_type / uploadid / block_list；return_type==2 表示秒传命中。
        """
        now = int(time.time())
        form = {
            "path": path,
            "size": str(int(size)),
            "isdir": "0",
            "autoinit": "1",
            "rtype": "3",
            "block_list": block_list_str,
            "local_mtime": str(now),
            "local_ctime": str(now),
        }
        if content_md5 and slice_md5:
            form["content-md5"] = content_md5
            form["slice-md5"] = slice_md5
        return self._post_form("/xpan/file", {"method": "precreate"}, form)

    def _upload_slice(self, upload_url, path, uploadid, partseq, name, data):
        """驱动 uploadSlice / doUploadSlice()：

        POST {upload_url}/rest/2.0/pcs/superfile2
            ?method=upload&type=tmpfile&path=&uploadid=&partseq=
        multipart 表单 file 字段带分片内容（驱动用 multipart.File + ContentLength）。
        响应 error_code/errno 非 0 即失败；正文含 uploadid invalid/expired/
        not found 即 uploadid 过期。单片重试 2 次（指数退避）。
        """
        # TODO/未验证：驱动在 query 里带 access_token；Cookie 登录无此参数，
        # 这里改为请求头带 Cookie。分片上传域名是否接受 Cookie 鉴权未经实测。
        params = {"method": "upload",
                  "type": "tmpfile",
                  "path": path,
                  "uploadid": uploadid,
                  "partseq": str(int(partseq))}
        last_err = None
        for attempt in range(UPLOAD_SLICE_RETRIES + 1):
            if attempt > 0:
                time.sleep(min(2 ** (attempt - 1), 8))
            try:
                r = self.session.post(
                    upload_url + "/rest/2.0/pcs/superfile2",
                    params=params,
                    files={"file": (name, data)},
                    headers=self._headers(),
                    timeout=UPLOAD_SLICE_TIMEOUT)
            except requests.Timeout as e:
                last_err = BaiduError(f"百度分片 {partseq} 上传超时：{e}")
                continue
            except requests.RequestException as e:
                last_err = BaiduError(f"百度分片 {partseq} 上传失败：{e}")
                continue
            try:
                j = r.json()
            except Exception:
                last_err = BaiduError(
                    f"百度分片 {partseq} 返回了非 JSON（HTTP {r.status_code}）")
                continue
            body = r.text or ""
            lower = body.lower()
            if ("uploadid" in lower and
                    ("invalid" in lower or "expired" in lower or
                     "not found" in lower)):
                raise _UploadIdExpired("百度 uploadid 已过期，需重新 precreate")
            err_code = int(j.get("error_code") or 0)
            errno = int(j.get("errno") or 0)
            if err_code != 0 or errno != 0:
                raise BaiduError(
                    f"百度分片 {partseq} 上传失败：{body[:300]}")
            return
        raise last_err or BaiduError(f"百度分片 {partseq} 上传失败")

    def upload_file(self, name, size, parent_id, source, progress=None,
                    cancel=None, on_stage=None, resume=None,
                    on_resume_save=None):
        """上传文件，照驱动 Put() 的流程：

        1. 空文件直接拒绝（驱动 ErrBaiduEmptyFilesNotAllowed）；
        2. 哈希预读（on_stage("hash")）：整文件 MD5 + 每片 MD5 + 首 256KB MD5；
        3. 秒传 PutRapid：create(path, size, isdir=0, block_list=[content_md5])，
           成功即返回 fast=True；
        4. precreate（带 content-md5 / slice-md5 / block_list）：
           return_type==2 也是秒传命中，fast=True；
        5. on_stage("upload")，按 precreate 返回的 block_list（待传分片序号）
           逐片 POST 到上传域名；每片成功后调 progress(done, total)；
        6. create(path, size, isdir=0, uploadid, block_list) 完成文件。
        uploadid 过期时重 precreate 一次、全部重传（驱动行为）。

        断点续传（resume / on_resume_save）：
        百度原生支持续传——对同一文件（同 path/size/block_list）重调
        precreate，服务端返回同一 uploadid 和仅含未传分片的 block_list，
        已传分片直接跳过，这是主要续传机制。另外每成功传完一片就调一次
        on_resume_save({"uploadid", "part_size", "done_parts"}) 把进度
        写进库；重试时若 precreate 返回的 uploadid 与保存的相同，保存的
        done_parts（此前服务端已确认收到的分片）即使出现在待传清单里
        也可以信任并跳过——这是 precreate 行为异常时的兜底。precreate
        返回了新 uploadid 时，旧会话的进度即作废（旧 uploadid 下的分片
        已不在新会话里），只按新 precreate 的清单传。resume 结构不对、
        part_size 与当前分片大小不一致、或 uploadid 不匹配时都静默丢弃，
        从头走正常流程，绝不因陈旧 resume 数据报错。resume 数据只含
        uploadid / part_size / done_parts，不含任何凭据。
        秒传命中（fast=True）时不保存任何 resume 数据。

        source 须有 read_at(offset, length) -> bytes；size 以传入参数为准。
        返回 {"fid": <完整路径>, "fast": bool}：fid 取完整路径（与本模块的
        id 模型一致；create 响应里其实也含 fs_id，但路径才是调用方后续
        list/download/delete 通用的 id）。
        """
        if not self.cookie:
            raise BaiduError("尚未填写百度网盘 Cookie：请先在 pan.baidu.com "
                             "登录后复制整段 Cookie（含 BDUSS）粘贴过来")
        size = int(size)
        if size < 1:
            raise BaiduError("百度网盘不允许上传空文件")
        parent_id = parent_id or "/"
        path = posixpath.join(parent_id, name)
        if cancel is not None and cancel():
            raise RuntimeError("已取消")

        slice_size = self._get_slice_size(size)

        # ---- 断点续传：校验上次保存的会话（结构不对就静默丢弃）----
        # 只有 part_size 与本次一致时，已传分片的序号才对得上（分片大小
        # 由会员类型决定，会员状态变了就按新大小重切、旧进度作废）。
        saved_uploadid = ""
        saved_done = set()
        if isinstance(resume, dict):
            try:
                _ru = str(resume.get("uploadid") or "")
                _rps = int(resume.get("part_size") or 0)
                _rd = resume.get("done_parts") or []
                _cnt = (size + slice_size - 1) // slice_size
                if _ru and _rps == slice_size and isinstance(_rd, (list, tuple)):
                    saved_done = {int(p) for p in _rd
                                  if 0 <= int(p) < _cnt}
                    saved_uploadid = _ru
            except (TypeError, ValueError):
                saved_uploadid = ""
                saved_done = set()

        def _save_resume(uploadid, done_parts):
            """每片成功后把进度写回调用方（写库失败不影响上传本身）。"""
            if on_resume_save is None or not uploadid:
                return
            try:
                on_resume_save({
                    "uploadid": str(uploadid),
                    "part_size": int(slice_size),
                    "done_parts": sorted(int(p) for p in done_parts),
                })
            except Exception:
                pass

        def _slice_len(partseq):
            return min(slice_size, size - partseq * slice_size)

        if on_stage is not None:
            on_stage("hash")
        content_md5, slice_md5, block_list_str = self._hash_pass(
            source, size, slice_size, cancel)

        # ---- 3. 秒传 PutRapid ----
        try:
            self._create(path, size, 0, block_list=json.dumps([content_md5]))
            return {"fid": path, "fast": True}
        except BaiduError:
            pass  # 秒传未命中，走正常上传流程

        # ---- 4. precreate ----
        pre = self._precreate(path, size, block_list_str,
                              content_md5, slice_md5)
        # TODO/未验证：return_type / uploadid / block_list 字段名取自驱动用法，
        # PrecreateResp 类型定义不在已取源码中。
        try:
            return_type = int(pre.get("return_type") or 0)
        except (TypeError, ValueError):
            return_type = 0
        if return_type == 2:
            return {"fid": path, "fast": True}
        uploadid = str(pre.get("uploadid") or "")
        if not uploadid:
            raise BaiduError("百度 precreate 未返回 uploadid，无法上传")
        try:
            todo = [int(x) for x in (pre.get("block_list") or [])]
        except (TypeError, ValueError):
            todo = []
        count = (size + slice_size - 1) // slice_size
        if not todo:
            # precreate 没给待传清单：默认全部都要传。
            todo = list(range(count))
        # 已传分片 = precreate 清单之外的分片（百度原生续传信号）。
        done_set = set(range(count)) - set(todo)
        if saved_uploadid and saved_uploadid == uploadid and saved_done:
            # 同一个 uploadid：保存的 done_parts 是此前服务端逐片确认
            # 收到的，即使 precreate 的清单里还列着它们也可信任并跳过。
            # uploadid 不同则旧进度已作废，不用。
            done_set |= saved_done
        todo = [p for p in range(count) if p not in done_set]
        done = sum(_slice_len(p) for p in done_set)
        _save_resume(uploadid, done_set)
        if done > 0 and progress is not None:
            progress(done, size)

        # ---- 5. 分片上传（uploadid 过期则重 precreate、全部重传一次）----
        if on_stage is not None:
            on_stage("upload")
        for attempt in range(2):
            try:
                upload_url = self._get_upload_url(path, uploadid)
                for partseq in todo:
                    if cancel is not None and cancel():
                        raise RuntimeError("已取消")
                    off = partseq * slice_size
                    ln = min(slice_size, size - off)
                    data = source.read_at(off, ln)
                    if len(data) != ln:
                        raise BaiduError(
                            f"读取源文件失败（偏移 {off}）：只读到 "
                            f"{len(data)}/{ln} 字节")
                    self._upload_slice(upload_url, path, uploadid, partseq,
                                       name, data)
                    done_set.add(partseq)
                    done += ln
                    _save_resume(uploadid, done_set)
                    if progress is not None:
                        progress(done, size)
                break
            except _UploadIdExpired:
                if attempt == 1:
                    raise BaiduError("百度 uploadid 过期，重试后仍失败")
                # 驱动行为：重 precreate（不带 md5），全部重传
                pre = self._precreate(path, size, block_list_str)
                if int(pre.get("return_type") or 0) == 2:
                    return {"fid": path, "fast": True}
                uploadid = str(pre.get("uploadid") or "")
                if not uploadid:
                    raise BaiduError("百度 precreate 未返回 uploadid，无法上传")
                try:
                    todo = [int(x) for x in (pre.get("block_list") or [])]
                except (TypeError, ValueError):
                    todo = []
                if not todo:
                    todo = list(range(count))
                # 新 uploadid：旧会话进度作废，只认新 precreate 的清单。
                done_set = set(range(count)) - set(todo)
                todo = [p for p in range(count) if p not in done_set]
                done = sum(_slice_len(p) for p in done_set)
                _save_resume(uploadid, done_set)
                self._upload_url = ""  # 换 uploadid 后重新拿上传域名
                continue

        # ---- 6. create 完成 ----
        self._create(path, size, 0, uploadid=uploadid,
                     block_list=block_list_str)
        return {"fid": path, "fast": False}

    # ---------- 删除 ----------

    def delete_file(self, file_id):
        """驱动 Remove()：manage("delete", [完整路径])。

        成功返回 True；失败返回 False（不抛），让上层决定是否重试/保留源文件。
        """
        try:
            self._manage("delete", [file_id])
            return True
        except Exception:
            return False


# ---------------------------------------------------------------------------
# 扫码登录（2026-12-03 新增，2026-12-04 两次重写）
# 参照（均已读一手源码核对）：
#   * peterq/pan-light pc/login/baidu.go（Go，2020–2021）
#   * CharlesPikachu/DecryptLogin baidupanScanQR（Python，2022）
#   * linux.do《百度VPS挂机宝》保活脚本 qr_login()（Python，2026，作者称
#     已运行 5 天——现行唯一确认可跑的实现）
# 流程（2026-12-04 深挖结论，见 ~/workspace/baidu-qr-deep-research.md）：
#   1. 生成 gid（客户端 UUID，32 位大写十六进制），GET getqrcode 带全参：
#      lp=pc, qrloginfrom=pc, gid, oauthLog="", callback=tangram_<ms>,
#      apiver=v3, tt=<ms>, tpl=netdisk, logPage, _=<ms>。回 JSONP
#      {imgurl, sign, errno}。tpl=mn 会把码盖到通用 passport 上下文，
#      网盘 App 不认。imgurl 是二维码图片地址，服务端先拉一份字节存进
#      会话（前端走 /qr/image 取图）；拉不到就把 imgurl 原样给前端直连。
#   2. 轮询 GET channel/unicast，参数 channel_id=<sign> + gid（与取码
#      时同一个）+ tpl=netdisk + _sdkFrom=1 + callback=tangram_<ms>（每轮
#      现取）+ apiver=v3 + tt=<ms> + _=<ms>，超时 15 秒即重试。
#      errno=1 等待，errno=0 + channel_v.status=0 + v（bduss）= 已确认。
#      【根因】缺 gid 的轮询命中一条永远收不到确认的通道——服务端把扫码
#      会话绑到 gid；旧实现（pan-light/DecryptLogin）不传 gid，是 3–6
#      年前的老实现，2026 年服务端已不认。失败是系统性的（每次都失败），
#      且服务端对错误通道的回应恰好就是干净的 errno=1。
#      unicast 是一次性推送，错过即丢，无兜底状态接口；故 confirmed 后把
#      凭据缓存在会话里（_confirmed_credentials），前端中断后重 poll 可
#      直接找回，不再开新 unicast。
#   3. GET qrbdusslogin 换 Cookie，参数按 linux.do：u 为真实网盘地址
#      （URL 编码）、time（秒）、alg=v3、elapsed=7、rinfo、callback=
#      bd__cbs__login，allow_redirects=False；成功 = 响应含 "no": "0"；
#      收 Session jar 全部 Set-Cookie 拼成 baidu_cookie，缺 BDUSS= 时
#      手动补 BDUSS=<v>；main.py 的 _login_confirmed 再 check_login() 自检。
# 备注：不设 Referer；不要用 OAuth 扫码流（要 AppKey、给 access_token，
# 与本工具的 Cookie 客户端不兼容）。
# ---------------------------------------------------------------------------

_QR_GET_URL = "https://passport.baidu.com/v2/api/getqrcode"
_QR_UNICAST_URL = "https://passport.baidu.com/channel/unicast"
_QR_BDUSS_LOGIN_URL = "https://passport.baidu.com/v3/login/main/qrbdusslogin"
_QR_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
_QR_EXPIRES_IN = 300  # 秒；服务端 TTL 未知，300 秒给扫码留足时间。


def start_qr_login():
    """生成一个扫码登录会话。返回 session dict（只放内存，不进 store）。

    含 qr_kind="image"：二维码图片字节在 qr_image 里（前端走 /qr/image
    取图）；若服务端拉图失败，qr_image 为 None，qr_image_url 给前端直连。
    失败抛 BaiduError。
    """
    s = requests.Session()
    # 只设桌面 UA，不设 Referer（两份参照实现都不设）。
    s.headers.update({"User-Agent": _QR_UA})
    # gid：客户端生成的会话标识，服务端把扫码会话绑到它上面；unicast
    # 轮询必须带同一个 gid，否则命中一条永远收不到确认的通道（2026-12-04
    # 深挖结论：缺 gid 是确认事件收不到的根因，见 baidu-qr-deep-research.md）。
    # 格式：32 位大写十六进制（UUID 去连字符大写）。
    gid = str(uuid.uuid4()).upper().replace("-", "")
    ts = int(time.time() * 1000)
    # getqrcode 按 2026 现行实现（linux.do）带全参；tpl=netdisk 是网盘
    # 上下文（tpl=mn 会把码盖到通用 passport，网盘 App 不认）。
    try:
        r = s.get(_QR_GET_URL, params={
            "lp": "pc", "qrloginfrom": "pc", "gid": gid, "oauthLog": "",
            "callback": "tangram_%d" % ts, "apiver": "v3", "tt": str(ts),
            "tpl": "netdisk", "logPage": "traceId:pc_loginv4,logPage:loginv4",
            "_": str(ts)}, timeout=15)
    except requests.RequestException as e:
        raise BaiduError(f"百度扫码登录：获取二维码失败（网络错误）：{e}")
    try:
        j = _qr_strip_jsonp(r.text)
    except Exception:
        raise BaiduError("百度扫码登录：获取二维码失败（返回非 JSON）")
    imgurl = str((j or {}).get("imgurl") or "")
    sign = str((j or {}).get("sign") or "")
    if not imgurl or not sign:
        raise BaiduError("百度扫码登录：获取二维码失败：%s"
                         % (j.get("errmsg") or "未返回 imgurl/sign"))
    # imgurl 有时是不带 scheme 的相对地址（passport.baidu.com/v2/...），
    # 补上 https:// 才能服务端拉图、前端直连。
    if not imgurl.startswith(("http://", "https://")):
        imgurl = "https://" + imgurl.lstrip("/") 
    img_bytes, img_type = None, "image/png"
    try:
        r2 = s.get(imgurl, timeout=15)
        if r2.status_code == 200 and r2.content:
            img_bytes = r2.content
            img_type = (r2.headers.get("Content-Type") or "image/png"
                        ).split(";")[0] or "image/png"
    except requests.RequestException:
        img_bytes = None
    if img_bytes is None:
        # 重试一次：换全新 Session（不带 getqrcode 落下的 Cookie）。
        # 实测同一条连接偶尔会读超时，换连接常能成功；再失败就让前端直连。
        try:
            s2 = requests.Session()
            s2.headers.update({"User-Agent": _QR_UA})
            r3 = s2.get(imgurl, timeout=15)
            if r3.status_code == 200 and r3.content:
                img_bytes = r3.content
                img_type = (r3.headers.get("Content-Type") or "image/png"
                            ).split(";")[0] or "image/png"
        except requests.RequestException:
            img_bytes = None
    return {"kind": "qr", "cloud": "baidu", "session": s, "sign": sign,
            "gid": gid,
            "qr_kind": "image", "qr_image": img_bytes,
            "qr_image_type": img_type, "qr_image_url": imgurl,
            "expires_in": _QR_EXPIRES_IN, "created": time.time()}


def _qr_strip_jsonp(text):
    """去 JSONP 包裹（括号/回调名），返回解析后的 JSON。"""
    t = (text or "").strip()
    i, k = t.find("{"), t.rfind("}")
    if i >= 0 and k > i:
        t = t[i:k + 1]
    return json.loads(t)


def poll_qr_login(sess):
    """轮询一次扫码状态。返回 {"status", "message", "credentials"?}。"""
    if time.time() - sess.get("created", 0) > _QR_EXPIRES_IN:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    # 粘滞缓存：之前某轮已确认过（凭据已换到），前端中断后重 poll 直接
    # 返回，不再开新 unicast（unicast 是一次性推送，确认过的通道再
    # 轮询只回 errno=1，确认就丢了）。
    if sess.get("_confirmed_credentials"):
        return {"status": "confirmed", "message": "扫码登录成功",
                "credentials": dict(sess["_confirmed_credentials"])}
    s = sess["session"]
    try:
        # unicast 是长轮询：服务端无状态变化时会挂起连接再回包，给 15 秒
        # 读超时（linux.do 口径；超时即重试，不视为失败）。
        # 关键参数：gid 必须与取码时同一个（服务端把扫码会话绑到 gid，
        # 缺 gid 的轮询命中一条永远收不到确认的通道）；_sdkFrom=1；
        # callback 用真实名 tangram_<毫秒>，每轮现取。
        # 注意：errno:1 = 还没扫，不是报错；errno:0 + channel_v.status=0
        # 才是已确认。
        ts = int(time.time() * 1000)
        r = s.get(_QR_UNICAST_URL,
                  params={"channel_id": sess["sign"],
                          "gid": sess.get("gid") or "",
                          "tpl": "netdisk", "_sdkFrom": "1",
                          "callback": "tangram_%d" % ts,
                          "apiver": "v3", "tt": ts, "_": ts},
                  timeout=15)
    except requests.RequestException as e:
        return {"status": "waiting", "message": f"轮询失败（网络错误），继续等待：{e}"}
    try:
        outer = _qr_strip_jsonp(r.text)
    except Exception:
        return {"status": "waiting", "message": "轮询返回无法解析，继续等待"}
    errno = (outer or {}).get("errno")
    try:
        errno = int(errno)
    except Exception:
        errno = None
    if errno == -1:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    inner_raw = (outer or {}).get("channel_v") or ""
    try:
        inner = json.loads(inner_raw) if isinstance(inner_raw, str) else inner_raw
    except Exception:
        inner = {}
    if not isinstance(inner, dict):
        inner = {}
    if errno == 0 and str(inner.get("status") or "") == "0" and inner.get("v"):
        bduss = str(inner["v"])
        # 换取 Cookie：参数按 2026 现行实现（linux.do），成功 = 响应含
        # "no": "0"。u 用真实网盘地址；allow_redirects=False，优先从
        # session jar 取 BDUSS/STOKEN。
        try:
            ts2 = int(time.time() * 1000)
            r2 = s.get(_QR_BDUSS_LOGIN_URL,
                       params={"v": ts2, "bduss": bduss,
                               "u": "https%3A%2F%2Fpan.baidu.com%2F",
                               "loginVersion": "v4", "qrcode": 1,
                               "tpl": "netdisk", "apiver": "v3",
                               "tt": ts2, "traceid": "",
                               "time": str(ts2 // 1000), "alg": "v3",
                               "sig": "", "elapsed": "7", "shaOne": "",
                               "rinfo": '{"fuid":""}',
                               "callback": "bd__cbs__login"},
                       timeout=15, allow_redirects=False)
            ok = '"no": "0"' in (r2.text or "")
        except requests.RequestException as e:
            return {"status": "failed",
                    "message": f"扫码成功但换取 Cookie 失败（网络错误）：{e}"}
        if not ok:
            return {"status": "failed",
                    "message": "扫码成功但换取 Cookie 失败（服务端未确认），请刷新重试"}
        cookie = "; ".join(f"{c.name}={c.value}" for c in s.cookies if c.value)
        if "BDUSS=" not in cookie:
            cookie = (cookie + "; " if cookie else "") + "BDUSS=" + bduss
        creds = {"baidu_cookie": cookie}
        # 粘滞缓存：确认结果留在会话里，前端中断后重 poll 可直接找回。
        sess["_confirmed_credentials"] = dict(creds)
        return {"status": "confirmed", "message": "扫码登录成功",
                "credentials": creds}
    return {"status": "waiting", "message": "等待扫码…"}


# ---------------------------------------------------------------------------
# 分享直传（免转存）：百度网盘分享解析与下载
# 口径：baiduwp-php API 文档（DeepWiki）+ 本仓 pansou-pilot 的
#   checkBaidu（src/service/check_service.go，生产在用的核链逻辑）
#   * 取 shareid/uk：GET https://pan.baidu.com/s/<surl>，页内
#     window.yunData 里 shareid / share_uk；标题“链接不存在”即死链。
#   * 验码：POST https://pan.baidu.com/share/verify?shareid=&uk=，
#     表单 {pwd, vcode:"", vcode_str:""}，Referer 为 init 页；
#     errno 0 返回 randsk，-9/-12 为提取码错误或缺失。randsk 作
#     BDCLND Cookie 用（不是 sekey 参数——sekey 参数走不通，实测）。
#   * 列文件：GET https://pan.baidu.com/share/list?web=1&page=1&num=100
#     &order=time&desc=1&showempty=0&shorturl=<surl>&root=1&clienttype=0，
#     头 Cookie: BDCLND=<randsk>、Referer 为分享页；响应 list[]
#     （server_filename/fs_id/isdir/size/path）与 sign/timestamp
#     （sign 有效期约 5 分钟）。子目录改用 dir=<完整路径>（baiduwp-php
#     的 /parse/list 同款参数——未实测）。
#   * 取直链：GET https://pan.baidu.com/share/download?shareid=&uk=
#     &fid_list=[fs_id]&sign=&timestamp=&sekey=<randsk>&channel=chunlei
#     &clienttype=12&app_id=250528&bdstoken=&logid=，302 Location 即
#     dlink（或 JSON 里 dlink）。sign/timestamp 取文件所在目录那次
#     list 的响应；过期（>4 分钟）时重列该目录刷新。
# 实测状态（2026-12-08）：
#   * verify 通：两条真实链接（1-3T82ScmmHORlxNCzBiDxQ 密码 yyds、
#     1OXzjUIG6tvGwC4YxD3EOAg 密码 8888）均返回 errno 0 + randsk。
#   * list 未通：第一条 list 返回 errno 2 / 140“啊哦，链接出错了”，
#     第二条 errno -21“来晚啦，该分享已被取消”；另三条旧链接标题
#     直接是“链接不存在”（errno 140）。结论：手头旧链接全死，无
#     一条活分享可验 list/download；本节按 pansou 生产核链逻辑 +
#     baiduwp-php 文档实现 + 单元测试 mock，list/download 标未实测。
#   * errno 映射（pansou）：-9/-12=提取码错误或缺失；-7/105/115/
#     117/145=链接失效；-21=分享已被取消。
# ---------------------------------------------------------------------------

_SHARE_LIST_NUM = 100
_SHARE_MAX_DEPTH = 10
_SHARE_SIGN_TTL = 240  # sign 约 5 分钟有效，4 分钟后重列刷新


def parse_share_surl(url):
    """从百度分享链接解析出 (surl, passcode)。

    支持 https://pan.baidu.com/s/1-XXXX（带 1- 前缀）与 /s/1XXXX；
    提取码取 ?pwd= 参数或「提取码：xxxx」文案。
    """
    raw = (url or "").strip()
    if not raw:
        raise BaiduError("分享链接不能为空")
    passcode = ""
    m = re.search(r"[?&](?:pwd|password|passcode|code)=([0-9A-Za-z]{1,8})",
                  raw, re.I)
    if m:
        passcode = m.group(1)
    else:
        m = re.search(r"(?:提取码|提取密码|访问码|口令|密码)[：:\s]*([0-9A-Za-z]{4,8})",
                      raw)
        if m:
            passcode = m.group(1)
    m = re.search(r"/s/([A-Za-z0-9_\-]+)(?:[?#/ ]|$)", raw)
    if not m:
        raise BaiduError("无法从链接解析百度分享 surl（应为 /s/<surl> 形式）")
    return m.group(1), passcode


# 为保持与阿里驱动的命名习惯一致，也提供类方法入口。
BaiduClient.parse_share_surl = staticmethod(parse_share_surl)


class BaiduShareClient:
    """百度分享源适配器：匿名（只靠提取码）列分享、取直链。

    UrlStreamSource 只要求 download_url(fid) 与 open_range(...)。
    本客户端不依赖百度登录 Cookie；取链用的 sign/timestamp 随列目录
    缓存，过期自动重列刷新。
    """

    def __init__(self, timeout=45):
        self.timeout = timeout
        self.session = requests.Session()
        self._surl = ""
        self._passcode = ""
        self._shareid = ""
        self._uk = ""
        self._randsk = ""
        # fid -> {"sign", "timestamp", "dir", "ts"}，取链时用。
        self._meta = {}

    def set_share(self, surl, passcode=""):
        """绑定本次要取链的分享（download_url(fid) 时用）。"""
        self._surl = surl
        self._passcode = passcode or ""
        self._shareid = ""
        self._uk = ""
        self._randsk = ""
        self._meta = {}
        return self

    @property
    def share_url(self):
        return "https://pan.baidu.com/s/%s" % self._surl

    def _logid(self):
        return (str(int(time.time() * 1000)) +
                str(uuid.uuid4().int % 10000000000))

    def _init(self):
        """取 shareid/uk，验码拿 randsk。已初始化过直接返回。"""
        if self._randsk or (self._shareid and not self._passcode):
            return
        if not self._surl:
            raise BaiduError("百度分享客户端未绑定分享（请先调 set_share）")
        try:
            r = self.session.get(self.share_url,
                                 headers={"User-Agent": UA},
                                 timeout=self.timeout)
        except requests.RequestException as e:
            raise BaiduError(f"百度分享页请求失败：{e}")
        if "链接不存在" in r.text or "分享的文件已经被删除" in r.text:
            raise BaiduError("百度分享链接不存在或已被删除")
        m = re.search(r'shareid\s*:\s*"(\d+)"', r.text)
        m2 = re.search(r'share_uk\s*:\s*"(\d+)"', r.text)
        if not m or not m2:
            raise BaiduError("百度分享链接无法解析（页面里没有 shareid/uk，"
                             "链接可能已失效）")
        self._shareid, self._uk = m.group(1), m2.group(1)
        if not self._passcode:
            return
        init_url = ("https://pan.baidu.com/share/init?surl=%s"
                    % self._surl[2:] if self._surl.startswith("1-")
                    else self.share_url)
        try:
            r = self.session.post(
                "https://pan.baidu.com/share/verify",
                params={"shareid": self._shareid, "uk": self._uk},
                data={"pwd": self._passcode, "vcode": "", "vcode_str": ""},
                headers={"Referer": init_url, "User-Agent": UA,
                         "Content-Type":
                         "application/x-www-form-urlencoded"},
                timeout=self.timeout)
            j = r.json()
        except requests.RequestException as e:
            raise BaiduError(f"百度分享验码请求失败：{e}")
        except ValueError:
            raise BaiduError("百度分享验码返回非 JSON")
        errno = j.get("errno")
        if errno == 0:
            self._randsk = str(j.get("randsk") or "")
            if not self._randsk:
                raise BaiduError("百度分享验码未返回 randsk")
            return
        if errno in (-9, -12):
            raise BaiduError("百度分享提取码错误或缺失")
        if errno in (-7, 105, 115, 117, 145, -21):
            raise BaiduError("百度分享链接已失效（errno %s）" % errno)
        raise BaiduError("百度分享验码失败（errno %s）" % errno)

    def _list_headers(self):
        h = {
            "Referer": self.share_url,
            "User-Agent": UA,
            "Accept": "application/json, text/plain, */*",
        }
        if self._randsk:
            h["Cookie"] = "BDCLND=" + self._randsk
        return h

    def share_list_page(self, dir_path="/", page=1):
        """列分享内某一目录的一页。返回 (items, has_more)。

        items 为 [{fid, name, size, is_dir, path}]；同时缓存本页每个
        文件的 sign/timestamp（取链用）。
        """
        self._init()
        params = {"web": 1, "page": page, "num": _SHARE_LIST_NUM,
                  "order": "time", "desc": 1, "showempty": 0,
                  "shorturl": self._surl, "clienttype": 0}
        if dir_path in ("/", "", None):
            params["root"] = 1
        else:
            params["dir"] = dir_path
        try:
            r = self.session.get("https://pan.baidu.com/share/list",
                                 params=params,
                                 headers=self._list_headers(),
                                 timeout=self.timeout)
            j = r.json()
        except requests.RequestException as e:
            raise BaiduError(f"百度分享列目录失败：{e}")
        except ValueError:
            raise BaiduError("百度分享列目录返回非 JSON")
        errno = j.get("errno")
        if errno != 0:
            if errno in (-9, -12):
                raise BaiduError("百度分享需要提取码或提取码错误")
            if errno in (-7, 105, 115, 117, 145, -21):
                raise BaiduError("百度分享链接已失效（errno %s）" % errno)
            raise BaiduError(
                "百度分享列目录失败（errno %s）：%s"
                % (errno, j.get("show_msg") or j.get("errmsg") or ""))
        sign = str(j.get("sign") or "")
        timestamp = j.get("timestamp")
        items = []
        for f in j.get("list") or []:
            if not isinstance(f, dict):
                continue
            name = str(f.get("server_filename") or "")
            if not name:
                continue
            fid = f.get("fs_id")
            if fid is None:
                continue
            try:
                size = int(f.get("size") or 0)
            except (TypeError, ValueError):
                size = 0
            is_dir = int(f.get("isdir") or 0) == 1
            path = str(f.get("path") or "")
            items.append({"fid": str(fid), "name": name, "size": size,
                          "is_dir": is_dir, "path": path})
            if not is_dir and sign:
                self._meta[str(fid)] = {
                    "sign": sign, "timestamp": timestamp,
                    "dir": dir_path, "ts": time.time(),
                }
        return items, len(items) >= _SHARE_LIST_NUM

    def _share_list_into(self, dir_path, rel_dir, out, depth):
        if depth > _SHARE_MAX_DEPTH:
            return
        page = 1
        while True:
            items, has_more = self.share_list_page(dir_path, page)
            for it in items:
                if it["is_dir"]:
                    sub = ((rel_dir + "/" + it["name"]) if rel_dir
                           else it["name"])
                    self._share_list_into(it["path"] or
                                          ("/" + it["name"]), sub, out,
                                          depth + 1)
                else:
                    out.append({"fid": it["fid"], "name": it["name"],
                                "size": it["size"], "rel_dir": rel_dir})
            if not has_more:
                break
            page += 1

    def share_list_recursive(self, surl=None, passcode=None):
        """递归列出分享内全部文件。返回 [{fid, name, size, rel_dir}]。

        surl/passcode 不传时用 set_share 绑定的；传了则重新绑定。
        """
        if surl:
            self.set_share(surl, passcode or "")
        out = []
        self._share_list_into("/", "", out, 0)
        if not out:
            raise BaiduError("百度分享里没有找到文件（分享可能已失效、"
                             "提取码错误或为空）")
        return out

    def share_download_url(self, file_id):
        """取分享文件直链。返回 (url, headers)。

        GET /share/download，302 Location 即 dlink（或 JSON 里 dlink）。
        sign/timestamp 用列目录时缓存的；超过 4 分钟重列该目录刷新。
        未实测（无活分享可验）。
        """
        self._init()
        meta = self._meta.get(str(file_id)) or {}
        if (not meta.get("sign") or
                time.time() - float(meta.get("ts") or 0) > _SHARE_SIGN_TTL):
            # sign 缺失或过期：重列该文件所在目录刷新缓存。
            self.share_list_page(meta.get("dir") or "/", 1)
            meta = self._meta.get(str(file_id)) or {}
        if not meta.get("sign"):
            raise BaiduError("百度分享取直链失败：没有该文件的 sign"
                             "（请先列目录）")
        params = {"shareid": self._shareid, "uk": self._uk,
                  "fid_list": json.dumps([int(file_id)]),
                  "sign": meta["sign"], "timestamp": meta["timestamp"],
                  "sekey": self._randsk, "channel": "chunlei",
                  "clienttype": 12, "app_id": 250528, "bdstoken": "",
                  "logid": self._logid()}
        try:
            r = self.session.get("https://pan.baidu.com/share/download",
                                 params=params,
                                 headers=self._list_headers(),
                                 timeout=self.timeout,
                                 allow_redirects=False)
        except requests.RequestException as e:
            raise BaiduError(f"百度分享取直链失败：{e}")
        loc = (r.headers.get("Location") or "").strip()
        if loc:
            return loc, {}
        try:
            j = r.json()
        except ValueError:
            raise BaiduError(
                "百度分享取直链失败（HTTP %s，无 Location 也无 JSON）"
                % r.status_code)
        if isinstance(j, dict):
            url = str(j.get("dlink") or "")
            if url:
                return url, {}
            raise BaiduError(
                "百度分享取直链失败（errno %s）：%s"
                % (j.get("errno"), j.get("show_msg") or j.get("errmsg")
                   or "未返回 dlink"))
        raise BaiduError("百度分享取直链失败：返回内容无法解析")

    def download_url(self, fid, name=None, size=None):
        return self.share_download_url(str(fid))

    def open_range(self, url, headers, offset, length, timeout=120):
        """按 Range 取一段字节；失败抛 BaiduError。"""
        h = dict(headers or {})
        h["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        try:
            r = self.session.get(url, headers=h, timeout=timeout)
        except requests.RequestException as e:
            raise BaiduError(f"百度分享下载失败：{e}")
        if r.status_code not in (200, 206):
            raise BaiduError(f"百度分享下载失败：HTTP {r.status_code}")
        if r.status_code == 200 and offset > 0:
            raise BaiduError("百度分享直链不支持分段读取（Range）")
        return r.content
