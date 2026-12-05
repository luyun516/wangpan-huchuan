"""夸克网盘客户端（网页版 Cookie 登录）。

接口与请求格式照 OpenList 的 drivers/quark_uc 开源实现移植，
不引入扫码登录 —— 只支持粘贴整段 CK，避免新开会话顶掉用户
NAS 上已有 Alist / 手机端的夸克登录态。

重要约定（2026-12-03 用户令：自动刷新）：
  * CK **自动回写**：夸克会在响应里下发新的 Cookie（尤其 __puus/__pus），
    本应用把服务端回传的新值合并进已存 CK 并经 on_cookie 回调保存，
    后台定期保活，不用每次手动重抓。合并只按名覆盖，不丢原串里服务端
    没回传的字段，空值不覆盖。
  * 注意：若同一份 CK 还在 Alist 里用，两边都可能回写，以最后一次为准。
  * 所有接口返回统一中文错误，重点区分「CK 失效」「风控」「限速」。
"""

import base64
import email.utils
import hashlib
import html
import json
import mimetypes
import re
import time
import uuid
import requests

from ..core.cookie_util import merge_cookie_string, response_cookie_pairs

API_HOST = "https://drive.quark.cn/1/clouddrive"
REFERER = "https://pan.quark.cn"
ORIGIN = "https://pan.quark.cn"
PR = "ucpro"
# 夸克 PC 客户端接口版本号（取直链等接口需带，否则可能拿到校验不过的直链）
API_VERSION = "2.1.5"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) quark-cloud-drive/2.5.20 "
      "Chrome/100.0.4896.160 Electron/18.3.5.4-b478491100 "
      "Safari/537.36 Channel/pckk_other_ch")

# OSS 分片直传用的签名 UA / Referer（照 OpenList quark_uc upPart/upCommit）
_OSS_UA = ("aliyun-sdk-js/6.6.1 Chrome 98.0.4758.80 "
           "on Windows 10 64-bit")
_OSS_REFERER = "https://pan.quark.cn/"


def _oss_time():
    """OSS 签名用的 UTC 时间（HTTP 日期格式，如 Wed, 03 Dec 2026 08:00:00 GMT）。"""
    return email.utils.formatdate(time.time(), usegmt=True)


def _mime_type(name):
    mt, _ = mimetypes.guess_type(name or "")
    return mt or "application/octet-stream"


class QuarkError(Exception):
    """夸克接口错误（已转成人话）。"""


class QuarkAuthExpired(QuarkError):
    """CK 失效 / 未登录。"""


class QuarkShareNoSaveUnsupported(QuarkError):
    """该分享不支持「免转存」直传：服务端要求先转存到自己网盘再取链。

    免转存取链（把 pwd_id/stoken/share_fid_token 直接交给 /file/download）
    对大多数分享有效，但个别分享类型服务端仍强制先转存；此时只能走老路
    （转存 → 下载 → 删临时文件），需要占用自己网盘空间。
    """


class _StaleResumeError(Exception):
    """内部信号：续传会话已失效，调用方应丢弃它从头重传一次。

    只在 upload_file / _upload_once 内部使用，不向上传出。
    """


def _friendly(code: int, message: str) -> str:
    msg = (message or "").strip()
    low = msg.lower()
    if code == 31001 or "require login" in low or "登录" in msg and "失效" in msg:
        return "夸克登录已失效（CK 过期）：请在 Alist 后台或浏览器重新复制一份 CK 粘贴过来"
    if code in (31002, 31003) or "invalid" in low and "cookie" in low:
        return "夸克 CK 无效：请确认复制的是完整 Cookie（含 __pus / __puus 等字段）"
    if "freq" in low or "limit" in low or "风控" in msg or "频繁" in msg:
        return "夸克触发了频率限制/风控：请稍后再试，或降低监测频率"
    if "vip" in low or "会员" in msg or "限速" in msg:
        return "夸克提示需要会员或已限速：非会员大文件下载会明显变慢"
    if "capacity" in low or "空间" in msg:
        return "夸克空间不足：" + msg
    return msg or f"夸克接口返回错误（code={code}）"


class QuarkClient:
    """夸克网盘客户端。cookie 为浏览器/Alist 里复制的整段 Cookie 字符串。"""

    def __init__(self, cookie: str, timeout: int = 30, on_cookie=None):
        self.cookie = (cookie or "").strip()
        self.timeout = timeout
        # on_cookie(new_cookie)：服务端下发新 Cookie 且合并后有变化时回调，
        # 调用方负责持久化（见 core/clouds.py 工厂）。
        self.on_cookie = on_cookie
        self.session = requests.Session()
        # 探测字段，便于自检展示（不影响请求）
        self.last_status = None
        self.last_code = None
        # 夸克在响应里下发的最新 __pus/__pus（下划线只有一个），
        # 只在内存里留一份，**用于 CDN 下载请求**。
        # CDN 防盗链校验会比对这两个 token，CK 里的旧值会让 CDN 返 412。
        self._live_tokens = {}

    # ---------- 基础请求 ----------

    def _headers(self, extra=None):
        h = {
            "Cookie": self.cookie,
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "User-Agent": UA,
            "Referer": REFERER + "/",
            "Origin": ORIGIN,
            "Accept-Language": "zh-CN,zh;q=0.9",
        }
        if extra:
            h.update(extra)
        return h

    def _url(self, path):
        """拼接接口 URL。

        ve=2.1.5 是夸克 PC 客户端的接口版本号：油猴直链脚本与各 SDK 取
        /file/download 直链时都带这个参数，缺失时部分账号会拿到不可用
        或校验不过的直链（表现为下载时 CDN 返 412）。
        """
        return f"{API_HOST}{path}?pr={PR}&fr=pc&uc_param_str=&ve={API_VERSION}"

    def request(self, path, method="GET", params=None, body=None, timeout=None,
                full=False):
        """统一请求。默认返回 json 的 data 段；full=True 时返回整个 JSON
        （上传 pre 接口需要 metadata.part_size，必须拿全量）。

        注意：服务端回传的新 Cookie 会合并进已存 CK 并经 on_cookie 回调
        保存（自动刷新）；同时在本实例内存里留一份最新 __pus/__puus，
        供 CDN 下载请求使用 —— CDN 防盗链会校验这两个 token，用 CK 里的旧值
        会直接返回 412。
        """
        if not self.cookie:
            raise QuarkAuthExpired("尚未填写夸克 CK：请先在夸克登录页粘贴 Cookie")
        try:
            r = self.session.request(
                method, self._url(path), params=params, json=body,
                headers=self._headers(), timeout=timeout or self.timeout,
            )
        except requests.Timeout:
            raise QuarkError("夸克接口请求超时：请检查 NAS 能否访问 pan.quark.cn")
        except requests.RequestException as e:
            raise QuarkError(f"无法连接夸克接口：{e}")

        # 记下服务端下发的最新 token（仅内存，供 CDN 下载用）
        self._capture_tokens(r)
        # 自动刷新：服务端回传的新 Cookie 合并进已存 CK，有变化即回写保存
        self._sync_cookie(response_cookie_pairs(r))

        try:
            j = r.json()
        except Exception:
            raise QuarkError(f"夸克返回了非 JSON（HTTP {r.status_code}），可能触发了风控")

        status = j.get("status", r.status_code)
        code = j.get("code", 0)
        self.last_status, self.last_code = status, code
        if status == 401 or code == 31001:
            raise QuarkAuthExpired(_friendly(code, j.get("message", "")))
        if status >= 400 or code != 0:
            raise QuarkError(_friendly(code, j.get("message", "")))
        return j if full else j.get("data")

    def _capture_tokens(self, resp):
        """从响应 Set-Cookie 里提取最新的 __pus/__puus（仅存内存）。"""
        try:
            for c in resp.cookies:
                name = (c.name or "").strip()
                if name in ("__pus", "__puus") and c.value:
                    self._live_tokens[name] = c.value
        except Exception:
            pass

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

    def _download_cookie(self) -> str:
        """构造下载直链用的 Cookie：原 CK + 服务端下发的最新 token。

        CDN 防盗链会校验 __pus/__puus，CK 里的旧值会导致 412；
        这里把内存里捕获到的新值覆盖上去（已存 CK 本身也会在每次请求后
        由 _sync_cookie 合并服务端新值，这里是双保险）。
        """
        if not self._live_tokens:
            return self.cookie
        ck = self.cookie
        for name, val in self._live_tokens.items():
            # 已有同名项就替换，没有就追加
            if re.search(r"(^|;\s*)" + re.escape(name) + r"=", ck):
                ck = re.sub(r"((?:^|;\s*))" + re.escape(name) + r"=[^;]*",
                            lambda m: m.group(1) + name + "=" + val, ck)
            else:
                ck = (ck + "; " + name + "=" + val) if ck else (name + "=" + val)
        return ck

    # ---------- 登录校验 / 用户信息 ----------

    def check_login(self):
        """用 /config 校验 CK 是否有效，返回 {ok, message, ...}。

        不抛异常，便于「自检」按钮逐项展示。
        """
        try:
            data = self.request("/config", "GET", timeout=15)
            return {"ok": True, "message": "CK 有效，夸克登录正常",
                    "config": data if isinstance(data, dict) else {}}
        except QuarkAuthExpired as e:
            return {"ok": False, "message": str(e)}
        except QuarkError as e:
            return {"ok": False, "message": str(e)}

    def refresh_credentials(self):
        """刷新凭据：调一次轻量保活（/config），触发服务端轮换 Cookie。

        保活请求本身会走 request()，响应里的 Set-Cookie 由 _sync_cookie
        合并进已存 CK 并回写保存。changed 表示本次 CK 真的换新了。
        服务端不下发新值时 changed=False（仍有效，不算失败）；CK 已失效
        时 ok=False，需重新登录。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self.cookie:
            return {"ok": False, "changed": False,
                    "message": "未配置夸克 CK，无法刷新"}
        before = self.cookie
        res = self.check_login()
        changed = self.cookie != before
        if not res.get("ok"):
            return {"ok": False, "changed": changed,
                    "message": res.get("message") or "夸克 CK 校验失败"}
        if changed:
            return {"ok": True, "changed": True,
                    "message": "夸克 CK 已自动更新并保存"}
        return {"ok": True, "changed": False,
                "message": "夸克 CK 仍有效，本次服务端未下发新值"}

    # ---------- 列目录 ----------

    def list_dir(self, pdir_fid="0", page=1, size=100):
        """列出某文件夹下的文件/子目录。返回 (items, total)。

        item: {fid, name, size, is_dir, updated_at, category}
        """
        data = self.request("/file/sort", "GET", params={
            "pdir_fid": pdir_fid,
            "_page": page,
            "_size": size,
            "_fetch_total": "1",
            "fetch_all_file": "1",
            "fetch_risk_file_name": "1",
            "_sort": "file_type:asc,updated_at:desc",
        })
        if not isinstance(data, dict):
            return [], 0
        raw = data.get("list") or []
        total = 0
        meta = data.get("metadata") or {}
        if isinstance(meta, dict):
            total = int(meta.get("_total") or meta.get("total") or 0)
        items = []
        for f in raw:
            if not isinstance(f, dict):
                continue
            # 夸克的 "file" 字段：True=文件，False=文件夹（OpenList types.go）
            is_dir = not bool(f.get("file", True))
            try:
                sz = int(f.get("size") or 0)
            except (TypeError, ValueError):
                sz = 0
            items.append({
                # 通用接口要求 "id"；夸克原生字段叫 fid，两者都给
                "id": str(f.get("fid") or ""),
                "fid": str(f.get("fid") or ""),
                "name": html.unescape(str(f.get("file_name") or "")),
                "size": sz,
                "is_dir": is_dir,
                "category": int(f.get("category") or 0),
                "updated_at": int(f.get("updated_at") or f.get("l_updated_at") or 0),
            })
        return items, total

    def list_all(self, pdir_fid="0", max_pages=200):
        """分页拉取整个文件夹（只列当前层，不递归）。"""
        out, page = [], 1
        while page <= max_pages:
            items, total = self.list_dir(pdir_fid, page, 100)
            out.extend(items)
            if not items or len(items) < 100 or (total and len(out) >= total):
                break
            page += 1
        return out

    def list_all_recursive(self, pdir_fid="0", max_depth=8, max_pages=200,
                           max_items=20000):
        """递归列出文件夹下的全部条目（含各级子目录）。

        夸克的分享/资源目录几乎都是「目录/剧名/季/正片」这种多层结构，
        只列当前层会漏掉二级及更深目录里的文件。返回的每一项都带
        ``rel_path``（相对根目录的路径，如 ``剧名/Season 1/x.mp4``），
        便于搬运时在云盘里还原同样的目录层级。

        安全约束：
          * max_depth 限制递归层数，防止异常深的目录树拖死请求
          * max_items 限制总条目数，防止超大目录把内存/风控打爆
          * 遇到环（同一目录被反复引用）用 visited 去重，不会死循环
        """
        out = []
        visited = set()
        # 栈里放 (目录fid, 相对前缀, 当前深度)
        stack = [(str(pdir_fid or "0"), "", 0)]
        while stack:
            fid, prefix, depth = stack.pop()
            if fid in visited:
                continue
            visited.add(fid)
            try:
                items, total = self.list_dir(fid, 1, 100)
            except (QuarkAuthExpired, QuarkError):
                # 单个子目录读失败不影响其它目录，跳过即可
                continue
            # 该目录可能超过一页，补齐剩余页。
            # 关键：必须按「当前页返回条数」判断是否继续翻，不能用累计的 items
            # 长度。原来写成 len(items)==100，第一页 extend 后变 200，条件立即
            # 失效，导致每个目录最多只读两页（200 条）——这就是上千文件却只
            # 识别到几百个的根因。
            cur_n = len(items)          # 当前页条数（不是累计数）
            page = 2
            while cur_n >= 100 and page <= max_pages:
                try:
                    more, _ = self.list_dir(fid, page, 100)
                except (QuarkAuthExpired, QuarkError):
                    break
                if not more:
                    break
                items.extend(more)
                cur_n = len(more)       # 只看这一页，满 100 才继续翻下一页
                if total and len(items) >= total:   # 云端给了总数，够了就停
                    break
                page += 1

            for it in items:
                name = it.get("name") or ""
                rel = f"{prefix}{name}"
                entry = dict(it)
                entry["rel_path"] = rel
                # rel_dir 不带尾斜杠："" 表示就在源根目录，其余如 "剧名/Season 1"
                entry["rel_dir"] = prefix.rstrip("/")
                out.append(entry)
                if len(out) >= max_items:
                    return out
                if it.get("is_dir") and depth < max_depth:
                    stack.append((it["fid"], rel + "/", depth + 1))
        return out

    def list_files_recursive(self, pdir_fid="0", max_depth=8, **kw):
        """递归取出所有文件（跳过目录本身），带 rel_path / rel_dir。"""
        items = self.list_all_recursive(pdir_fid, max_depth=max_depth, **kw)
        return [it for it in items if not it.get("is_dir") and int(it.get("size") or 0) > 0]

    def list_dirs(self, pdir_fid="0"):
        """只返回子文件夹，供「选择夸克源目录」用。"""
        return [it for it in self.list_all(pdir_fid) if it.get("is_dir")]

    # ---------- 下载直链 ----------

    def download_url(self, fid):
        """取文件下载直链。返回 (url, headers)。

        下载请求头必须**同时**带 UA + Referer + Cookie 三件套：夸克直链走
        CDN（dl-pc-zb.drive.quark.cn），有防盗链校验，缺任何一样都返回
        HTTP 412 Precondition Failed。
        Cookie 用原 CK 加上服务端本次下发的最新 __pus/__puus（见
        _download_cookie）——CK 里的旧 token 过不了 CDN 的校验。
        """
        data = self.request("/file/download", "POST", body={"fids": [fid]})
        if not isinstance(data, list) or not data:
            raise QuarkError("夸克未返回下载直链（文件可能已被删除或触发风控）")
        url = (data[0] or {}).get("download_url") or ""
        if not url:
            raise QuarkError("夸克返回的下载直链为空（非会员大文件可能被限速拦截）")
        headers = {
            "Cookie": self._download_cookie(),
            "Referer": REFERER + "/",
            "User-Agent": UA,
        }
        return url, headers

    def share_download_url(self, fid, share_fid_token, pwd_id, stoken):
        """免转存取分享文件直链。返回 (url, headers)。

        不把分享文件转存到自己网盘，直接把分享凭证（pwd_id / stoken /
        share_fid_token）交给 /file/download 换直链——与自己网盘文件取链
        是同一个端点、同一套 CDN 校验（UA + Referer + Cookie 三件套）。
        依据：YunX（CYQawa/YunX，AGPL）getShareDownloadLinkWithoutSave，
        及 yenkj/quarkapi 的 getDownloadUrl(fid, shareIdToken)。

        注意：个别分享类型服务端仍要求先转存再取链，此时接口报错，
        这里转成 QuarkShareNoSaveUnsupported，调用方不要静默改走转存
        （那会占用用户网盘空间），而应明确告诉用户这个分享只能先转存。
        网络超时/连不上仍按 QuarkError 原样上抛（可重试）。
        """
        body = {
            "fids": [fid],
            "fids_token": [share_fid_token or ""],
            "pwd_id": pwd_id,
            "stoken": stoken,
            "speedup_session": "",
            "token": "",
        }
        try:
            data = self.request("/file/download", "POST", body=body)
        except QuarkAuthExpired:
            raise
        except QuarkError as e:
            msg = str(e)
            if "无法连接" in msg or "超时" in msg:
                raise
            raise QuarkShareNoSaveUnsupported(
                "该夸克分享不支持免转存直传（服务端要求先转存到自己网盘再下载，"
                "需要占用网盘空间）：" + msg)
        if not isinstance(data, list) or not data:
            raise QuarkShareNoSaveUnsupported(
                "该夸克分享不支持免转存直传（服务端未返回直链，可能要求先转存）")
        url = (data[0] or {}).get("download_url") or ""
        if not url:
            raise QuarkShareNoSaveUnsupported(
                "该夸克分享不支持免转存直传（服务端未返回直链，可能要求先转存）")
        headers = {
            "Cookie": self._download_cookie(),
            "Referer": REFERER + "/",
            "User-Agent": UA,
        }
        return url, headers

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。

        返回 bytes。关键：用 stream=True 且最多只读 length 字节 ——
        若 CDN 忽略了 Range、返回整个 12G 文件，直接 r.content 会撑爆内存。
        """
        h = dict(headers or {})
        h["Range"] = f"bytes={offset}-{offset + length - 1}"
        try:
            r = self.session.get(url, headers=h, timeout=timeout, stream=True)
        except requests.Timeout:
            raise QuarkError(f"读取夸克文件超时（偏移 {offset}）：大文件非会员可能限速")
        except requests.RequestException as e:
            raise QuarkError(f"读取夸克文件失败（偏移 {offset}）：{e}")
        try:
            if r.status_code not in (200, 206):
                if r.status_code == 412:
                    # CDN 防盗链校验没过：直链过期 / token 旧 / 三件套缺失。
                    # 换一条新直链通常就能解决，所以这里明确提示上层去换链重试。
                    raise QuarkError(
                        f"夸克下载直链返回 HTTP 412（偏移 {offset}）："
                        "CDN 防盗链校验未通过（直链已过期或登录态已更新），"
                        "需要重新获取直链")
                raise QuarkError(
                    f"夸克下载直链返回 HTTP {r.status_code}（偏移 {offset}）："
                    "直链可能已过期或需要会员，请重试或重新登录 CK")
            if r.status_code == 200 and offset > 0:
                # 服务端忽略了 Range：不能当成分片数据用，否则内容错位
                raise QuarkError(
                    "夸克下载直链不支持分段读取（Range），无法边下边传。"
                    "请点「自检」查看，或联系作者")
            try:
                total = int(r.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                total = 0
            if total and total > length + 1 and r.status_code == 200:
                raise QuarkError(
                    "夸克下载直链忽略了 Range（返回整个文件），无法边下边传，"
                    "已中止以免占满内存。请点「自检」查看")
            # 只读取请求的字节数，绝不把整个响应读进内存
            # 停流超时：timeout 只管「拿到响应头」，读 body 时若夸克限速到
            # 几字节几字节地给，iter_content 会一直吊着不报错。这里用 90s
            # 没有新字节就主动失败，让上层重试而不是干等几小时看着像卡死。
            buf = bytearray()
            last_t = time.monotonic()
            stall = 90
            for chunk in r.iter_content(min(1024 * 1024, max(4096, length))):
                now = time.monotonic()
                if now - last_t > stall:
                    raise QuarkError(
                        f"夸克下载在偏移 {offset} 处停滞超过 {stall}s"
                        f"（限速或连接中断）：大文件非会员直链常限速，可重试或重登 CK")
                last_t = now
                if not chunk:
                    continue
                need = length - len(buf)
                buf.extend(chunk[:need])
                if len(buf) >= length:
                    break
            if len(buf) < length:
                raise QuarkError(
                    f"夸克下载在偏移 {offset} 处提前结束（仅收到 {len(buf)}/{length} 字节）："
                    "直链可能已过期，请重试")
            return bytes(buf)
        finally:
            r.close()

    def probe_range(self, fid, probe_len=64 * 1024, retries=2):
        """自检用：取直链并试读开头一小段，验证 Range 可用性。

        直链带签名且有效期较短，偶尔刚签发就被 CDN 判 412。这属于
        「换一条新直链就好」的瞬时问题，不该直接判自检失败，所以这里
        换链重试若干次；每次重试都会重新签发直链并带上最新 token。
        """
        last_err = None
        for attempt in range(max(1, retries + 1)):
            try:
                url, headers = self.download_url(fid)
                t0 = time.time()
                head = self.open_range(url, headers, 0, min(probe_len, 4096))
                return {
                    "ok": True,
                    "url_host": (url.split("/")[2] if "//" in url else url[:40]),
                    "range_supported": True,
                    "head_bytes": len(head),
                    "latency_ms": int((time.time() - t0) * 1000),
                    "retried": attempt,
                }
            except QuarkAuthExpired:
                raise
            except QuarkError as e:
                last_err = e
                if attempt < retries:
                    time.sleep(0.6)
                    continue
                raise
        raise last_err or QuarkError("夸克直链探测失败")

    # ---------- 分享链接（转存） ----------

    @staticmethod
    def parse_share_pwd_id(url: str):
        """从夸克分享链接里解析出 pwd_id 与提取码。

        支持的链接形态（实测）：
          https://pan.quark.cn/s/xxxxxxxxxxxx          ← 常见
          https://pan.quark.cn/s/xxxxxxxxxxxx?pwd=abcd
          https://pan.quark.cn/share/xxxxxxxxxxxx
          「链接：https://pan.quark.cn/s/xxx 提取码：abcd」整段文案
          纯 pwd_id：xxxxxxxxxxxx

        返回 (pwd_id, passcode)
        """
        raw = (url or "").strip()
        if not raw:
            raise QuarkError("分享链接不能为空")

        passcode = ""
        m = re.search(
            r"[?&](?:pwd|passcode|password|code|extractcode|accesscode)=([0-9A-Za-z]{1,8})",
            raw, re.I)
        if m:
            passcode = m.group(1)
        else:
            m = re.search(
                r"(?:提取码|提取密码|访问码|口令|密码)[：:\s]*([0-9A-Za-z]{4,8})", raw)
            if m:
                passcode = m.group(1)
                raw = (raw[:m.start()] + " " + raw[m.end():]).strip()

        pwd_id = ""
        for pat in (r"/s/([A-Za-z0-9]{8,32})",          # pan.quark.cn/s/xxx
                    r"/share/([A-Za-z0-9]{8,32})",     # /share/xxx
                    r"\?pwd_id=([A-Za-z0-9]{8,32})"):
            m = re.search(pat, raw, re.I)
            if m:
                pwd_id = m.group(1)
                break
        if not pwd_id:
            # 纯 pwd_id
            seg = re.split(r"[/?#&\s]+", raw.strip())
            for s in seg:
                if re.fullmatch(r"[A-Za-z0-9]{8,32}", s):
                    pwd_id = s
                    break
        if not pwd_id:
            raise QuarkError(
                f"无法从链接中识别夸克分享ID：{url}\n"
                "请粘贴完整分享链接（形如 https://pan.quark.cn/s/xxxxxxxxxxxx），"
                "提取码请单独填在「提取码」框里。")
        return pwd_id, passcode

    def share_token(self, pwd_id: str, passcode: str = "") -> str:
        """用 pwd_id + 提取码换取分享访问令牌 stoken。"""
        data = self.request("/share/sharepage/token", "POST", body={
            "pwd_id": pwd_id,
            "passcode": passcode or "",
        })
        if not isinstance(data, dict):
            raise QuarkError("夸克未返回分享令牌（分享可能已失效或提取码错误）")
        stoken = data.get("stoken") or ""
        if not stoken:
            msg = data.get("message") or ""
            if "passcode" in str(msg).lower() or "提取码" in str(msg):
                raise QuarkError("夸克分享提取码不正确或已过期")
            raise QuarkError("夸克未返回分享令牌（分享可能已失效）")
        return stoken

    def share_detail(self, pwd_id: str, stoken: str, pdir_fid: str = "0"):
        """列出分享内某一层的文件。返回 (items, total)。

        item: {fid, name, size, is_dir, share_fid_token, updated_at}
        """
        out, page, total = [], 1, 0
        while page <= 200:
            data = self.request("/share/sharepage/detail", "GET", params={
                "pwd_id": pwd_id,
                "stoken": stoken,
                "pdir_fid": pdir_fid or "0",
                "force": "0",
                "_fetch_share": "1",
                "_size": 100,
                "_fetch_total": "1",
                "_page": page,
            })
            if not isinstance(data, dict):
                break
            meta = data.get("metadata") or {}
            if isinstance(meta, dict):
                try:
                    total = int(meta.get("_total") or 0)
                except (TypeError, ValueError):
                    total = 0
            raw = data.get("list") or []
            for f in raw:
                if not isinstance(f, dict):
                    continue
                is_dir = not bool(f.get("file", True))
                try:
                    sz = int(f.get("size") or 0)
                except (TypeError, ValueError):
                    sz = 0
                out.append({
                    "fid": str(f.get("fid") or ""),
                    "name": html.unescape(str(f.get("file_name") or "")),
                    "size": sz,
                    "is_dir": is_dir,
                    # 转存时必须带上这个 token，否则服务端拒绝
                    "share_fid_token": f.get("share_fid_token") or "",
                    "updated_at": int(f.get("updated_at") or f.get("l_updated_at") or 0),
                })
            if not raw or len(raw) < 100 or (total and len(out) >= total):
                break
            page += 1
        return out, total

    def share_detail_recursive(self, pwd_id: str, stoken: str, root_fid: str = "0",
                               max_depth: int = 6, max_items: int = 5000):
        """递归列出分享内全部文件（含子目录），返回 [{fid,name,size,rel_path,...}]。

        root_fid 默认 "0"（整个分享）；也可传某个顶层文件夹的 fid，
        只列它内部的文件，此时 rel_path 相对于该文件夹。
        """
        out = []
        visited = set()
        stack = [(root_fid or "0", "", 0)]
        while stack:
            fid, prefix, depth = stack.pop()
            if fid in visited:
                continue
            visited.add(fid)
            try:
                items, _ = self.share_detail(pwd_id, stoken, fid)
            except (QuarkAuthExpired, QuarkError):
                continue
            for it in items:
                rel = f"{prefix}{it['name']}"
                # 目录本身不加入结果：只转存里面的文件，
                # 否则会把「剧名A」这个空目录也当成待转存内容
                if it.get("is_dir"):
                    if depth < max_depth:
                        stack.append((it["fid"], rel + "/", depth + 1))
                    continue
                entry = dict(it)
                entry["rel_path"] = rel
                entry["rel_dir"] = prefix.rstrip("/")
                out.append(entry)
                if len(out) >= max_items:
                    return out
        return out

    def share_top_items(self, pwd_id: str, stoken: str):
        """列分享根目录的直接子项（含文件夹本身）。

        与 share_detail_recursive 不同：这里**保留目录条目**，因为转存时
        提交文件夹的 fid 才能让夸克把整个文件夹连结构一起转过来（否则
        只提交里面的视频 fid 会被平铺到目标目录，文件夹结构全丢）。
        返回 [{fid,name,size,is_dir,share_fid_token}]。
        """
        items, _ = self.share_detail(pwd_id, stoken, "0")
        return items

    def save_share(self, pwd_id: str, stoken: str, to_pdir_fid: str,
                   fid_list=None, fid_token_list=None, pdir_fid: str = "0",
                   wait: bool = True, timeout: int = 120):
        """把分享里的文件转存到自己网盘的 to_pdir_fid 目录。

        fid_list 为空时表示「转存全部」（服务端按整份分享处理）。
        转存是异步任务：提交后返回 task_id，需轮询 /task 直到 status=2，
        完成后 data.save_as_top_fids 里是转存后的新文件 fid。

        返回 {"task_id":..., "new_fids":[...], "status":...}
        """
        body = {
            "fid_list": list(fid_list or []),
            "fid_token_list": list(fid_token_list or []),
            "to_pdir_fid": to_pdir_fid or "0",
            "pwd_id": pwd_id,
            "stoken": stoken,
            "pdir_fid": pdir_fid or "0",
            "scene": "link",
        }
        data = self.request("/share/sharepage/save", "POST", body=body)
        if not isinstance(data, dict):
            raise QuarkError("夸克未返回转存任务号")
        task_id = str(data.get("task_id") or "")
        if not task_id:
            raise QuarkError("夸克转存提交失败（未返回任务号），源文件未受影响")
        if not wait:
            return {"task_id": task_id, "new_fids": [], "status": "pending"}

        deadline = time.time() + max(15, timeout)
        last = ""
        while time.time() < deadline:
            time.sleep(1.5)
            try:
                q = self.request("/task", "GET", params={
                    "task_id": task_id,
                    "retry_index": 0,
                })
            except Exception as e:
                last = str(e)
                continue
            if not isinstance(q, dict):
                continue
            status = str(q.get("status") or "")
            save_as = q.get("save_as") or {}
            new_fids = save_as.get("save_as_top_fids") or []
            if status == "2":
                return {"task_id": task_id, "new_fids": list(new_fids), "status": status}
            if status in ("3", "4"):
                raise QuarkError("夸克转存任务失败（可能是容量不足或分享已失效）")
            last = status
        raise QuarkError(f"夸克转存任务超时未完成（task_id={task_id}），"
                         "文件可能仍在转存中，可稍后重试")

    # ---------- 删除（异步任务）----------

    def delete(self, fid):
        """删除文件/文件夹（移入回收站）。返回 task_id。"""
        data = self.request("/file/delete", "POST", body={
            "action_type": 1,
            "exclude_fids": [],
            "filelist": [fid],
        })
        if not isinstance(data, dict) or not data.get("task_id"):
            raise QuarkError("夸克删除未返回任务号，未确认删除成功（源文件保留）")
        return str(data["task_id"])

    def task_status(self, task_id, retry_index=0):
        """查询异步任务状态。返回 (finished, data)。status==2 视为完成。"""
        data = self.request("/task", "GET", params={
            "task_id": task_id,
            "retry_index": retry_index,
        })
        if not isinstance(data, dict):
            return False, {}
        return int(data.get("status") or 0) == 2, data

    def wait_delete(self, fid, timeout=60):
        """删除并等待任务完成。只有确认完成才返回 True —— 用于「成功后删源」。"""
        tid = self.delete(fid)
        deadline = time.time() + timeout
        i = 0
        while time.time() < deadline:
            finished, _ = self.task_status(tid, i)
            if finished:
                return True
            i += 1
            time.sleep(1)
        raise QuarkError(f"夸克删除任务超时未确认（task_id={tid}），源文件未删除")

    def delete_file(self, fid):
        """删除文件/文件夹并等待确认（供搬运成功后删源）。"""
        return self.wait_delete(fid)

    # ---------- 建目录（目标） ----------

    def _find_dir_fid(self, parent_id, name):
        for it in self.list_all(parent_id):
            if it.get("is_dir") and it.get("name") == name:
                return it.get("fid") or it.get("id") or ""
        return ""

    def _find_fid(self, parent_id, name, size=None):
        for it in self.list_all(parent_id):
            if it.get("name") == name and not it.get("is_dir"):
                if size is None or int(it.get("size") or 0) == int(size):
                    return it.get("fid") or it.get("id") or ""
        return ""

    def make_dir(self, parent_id, name):
        """在 parent_id 下建一个子目录，返回新目录 fid。

        照 OpenList drivers/quark_uc MakeDir 移植：
        POST /file {dir_init_lock:false, dir_path:"", file_name, pdir_fid}。
        同名已存在时不报错，返回已有目录的 fid。
        """
        try:
            self.request("/file", "POST", body={
                "dir_init_lock": False,
                "dir_path": "",
                "file_name": name,
                "pdir_fid": str(parent_id),
            })
        except QuarkError as e:
            if "同名" not in str(e):
                raise
            # 同名冲突：下面按名字找已有目录
        time.sleep(0.5)
        fid = self._find_dir_fid(str(parent_id), name)
        if not fid:
            raise QuarkError(f"夸克新建目录「{name}」后未找到（可能被风控拦截）")
        return fid

    def ensure_dir(self, rel_dir, parent_id="0"):
        """按 rel_dir（如 "剧名/Season 1"）逐级建目录，返回最深一级 fid。"""
        cur = str(parent_id or "0")
        for seg in (rel_dir or "").replace("\\", "/").split("/"):
            seg = seg.strip()
            if not seg or seg in (".", ".."):
                continue
            cur = self.make_dir(cur, seg)
        return cur

    # ---------- 上传（目标） ----------
    # 流程照 OpenList drivers/quark_uc Put 移植（driver.go Put + util.go
    # upPre/upHash/upPart/upCommit/upFinish）：
    #   pre → hash 秒传 → 分片 PUT 到阿里 OSS → commit → finish。
    # 全程流式：哈希预检走 source.iter_blocks()，分片走 source.read_at()，
    # 不写磁盘。分片大小以 pre 返回的 metadata.part_size 为准。

    # ---------- 断点续传辅助 ----------
    # 夸克上传是阿里 OSS 分片上传：pre 返回 task_id / upload_id /
    # bucket / obj_key / auth_info / callback / part_size，分片 PUT
    # 到 OSS，最后 CompleteMultipartUpload + finish。只要同一份
    # upload_id 还在服务端，剩下的分片就能接着传——这是真续传，
    # 不是从头重传。已传分片以 OSS ListParts（GET ?uploadId=...，
    # 用同一套 /file/upload/auth 签名）查到的为准；查不到就沿用
    # 本地已存的 etag（分片按“PUT 成功→记 etag→存库”的顺序落盘，
    # 已存的不会多于服务端实际已传的），合并步骤还会再校验一次。

    @staticmethod
    def _oss_host(upload_url):
        """从 pre 返回的 upload_url 里剥出 OSS host（去 scheme、去路径）。

        upload_url 可能是 http:// 或 https:// 开头（如
        http://pds.quark.cn），必须把 scheme 剥干净只留 host，否则
        拼出的地址会变成 https://<bucket>.http://pds.quark.cn/...
        导致 DNS 查不到。
        """
        raw = upload_url or ""
        if raw.startswith("https://"):
            raw = raw[8:]
        elif raw.startswith("http://"):
            raw = raw[7:]
        return raw.split("/")[0]

    @staticmethod
    def _parse_resume(resume, name, size, parent_id):
        """校验上次留下的续传会话，合法就返回规范化后的会话 dict，
        否则返回 None（调用方静默丢弃、从头传）。

        只认本盘自己的结构；字段缺失/类型不对/与本次文件对不上
        （大小、目录、文件名、part_size）都算不合法。
        resume 里只存上传会话标识与分片进度：task_id / upload_id /
        bucket / obj_key / oss_host / auth_info / callback / part_size /
        done_parts / etags。auth_info 是本次上传专用的签名凭据
        （调 /file/upload/auth 取分片签名时必须带上，没有它续传
        不可能），不是用户的登录 CK / access_token / refresh_token，
        不含任何用户凭据。
        """
        if not isinstance(resume, dict):
            return None
        try:
            sess = {}
            for key in ("task_id", "upload_id", "bucket", "obj_key",
                        "auth_info", "oss_host"):
                val = resume.get(key)
                if not isinstance(val, str) or not val:
                    return None
                sess[key] = val
            # callback：合并分片时要原样回传给 OSS 签名，必须是 dict
            cb = resume.get("callback")
            if not isinstance(cb, dict):
                return None
            sess["callback"] = cb
            part_size = resume.get("part_size")
            if isinstance(part_size, bool) or not isinstance(part_size, int) \
                    or part_size <= 0 or part_size > 1024 * 1024 * 1024:
                return None
            sess["part_size"] = part_size
            if resume.get("size") is not None:
                try:
                    if int(resume.get("size")) != int(size):
                        return None
                except (TypeError, ValueError):
                    return None
            sess["size"] = int(size)
            if resume.get("parent_id") is not None \
                    and str(resume.get("parent_id")) != str(parent_id):
                return None
            sess["parent_id"] = str(parent_id)
            if resume.get("name") not in (None, name):
                return None
            sess["name"] = name
            fid = resume.get("fid") or ""
            if not isinstance(fid, str):
                return None
            sess["fid"] = fid
            mime = resume.get("mime") or _mime_type(name)
            sess["mime"] = mime if isinstance(mime, str) else _mime_type(name)
            total_parts = (int(size) + part_size - 1) // part_size \
                if int(size) > 0 else 0
            done = resume.get("done_parts") or []
            etags = resume.get("etags") or {}
            if not isinstance(done, list) or not isinstance(etags, dict):
                return None
            clean_tags = {}
            for pn in done:
                if isinstance(pn, bool) or not isinstance(pn, int):
                    continue
                if pn < 1 or pn > total_parts:
                    continue
                tag = etags.get(str(pn))
                if tag is None:
                    tag = etags.get(pn)
                if isinstance(tag, str) and tag:
                    clean_tags[pn] = tag
            sess["done_parts"] = sorted(clean_tags)
            sess["etags"] = {str(k): v for k, v in sorted(clean_tags.items())}
            sess["version"] = 1
            return sess
        except Exception:
            return None

    def _oss_list_parts(self, sess):
        """向 OSS 查该 upload_id 已传的分片，返回 {分片号: ETag}。

        用 /file/upload/auth 给 ListParts 请求签名（与 PUT/合并同一套
        OSS V1 签名，canonical string 按 PUT/POST 的格式类推）；
        返回 None 表示查不到/验不出来——调用方沿用本地已存进度，
        不因此报错。服务端明确说上传已不存在（404 / NoSuchUpload /
        InvalidUploadId）时抛 _StaleResumeError。CK 失效直接抛
        QuarkAuthExpired。
        """
        import xml.etree.ElementTree as ET
        parts = {}
        marker = ""
        while True:
            tstr = _oss_time()
            auth_meta = ("GET\n\n\n%s\nx-oss-date:%s\nx-oss-user-agent:%s\n"
                         "/%s/%s?uploadId=%s"
                         % (tstr, tstr, _OSS_UA, sess["bucket"],
                            sess["obj_key"], sess["upload_id"]))
            try:
                aresp = self.request("/file/upload/auth", "POST", body={
                    "auth_info": sess["auth_info"],
                    "auth_meta": auth_meta,
                    "task_id": sess["task_id"],
                })
            except QuarkAuthExpired:
                raise
            except (QuarkError, requests.RequestException):
                return None
            auth_key = (aresp or {}).get("auth_key") or ""
            if not auth_key:
                return None
            url = ("https://%s.%s/%s?uploadId=%s"
                   % (sess["bucket"], sess["oss_host"], sess["obj_key"],
                      sess["upload_id"]))
            if marker:
                url += "&part-number-marker=%s" % marker
            try:
                r = self.session.get(url, headers={
                    "Authorization": auth_key,
                    "Referer": _OSS_REFERER,
                    "x-oss-date": tstr,
                    "x-oss-user-agent": _OSS_UA,
                }, timeout=60)
            except requests.RequestException:
                return None
            if r.status_code != 200:
                body = r.content or b""
                if r.status_code == 404 or b"NoSuchUpload" in body \
                        or b"InvalidUploadId" in body:
                    raise _StaleResumeError(
                        "夸克续传会话已不存在（upload_id 过期或已完成）")
                return None
            try:
                root = ET.fromstring(r.content)
            except Exception:
                return None

            def _local(tag):
                return (tag or "").rsplit("}", 1)[-1]

            fields = {}
            for el in root.iter():
                ln = _local(el.tag)
                if ln in ("IsTruncated", "NextPartNumberMarker"):
                    fields[ln] = (el.text or "").strip()
            for part in root.iter():
                if _local(part.tag) != "Part":
                    continue
                num_s, tag = "", ""
                for ch in part:
                    ln = _local(ch.tag)
                    if ln == "PartNumber":
                        num_s = (ch.text or "").strip()
                    elif ln == "ETag":
                        tag = (ch.text or "").strip()
                try:
                    num = int(num_s)
                except (TypeError, ValueError):
                    continue
                if num >= 1 and tag:
                    parts[num] = tag
            if fields.get("IsTruncated", "").lower() != "true":
                break
            marker = fields.get("NextPartNumberMarker", "")
            if not marker:
                break
        return parts

    def _oss_upload_part(self, task_id, auth_info, bucket, oss_base, obj_key,
                         upload_id, mime, part_number, data):
        """向 OSS 传一个分片（先向夸克取一次性签名再 PUT），返回 ETag。"""
        tstr = _oss_time()
        auth_meta = ("PUT\n\n%s\n%s\nx-oss-date:%s\n"
                     "x-oss-user-agent:%s\n/%s/%s?partNumber=%d&uploadId=%s"
                     % (mime, tstr, tstr, _OSS_UA, bucket, obj_key,
                        part_number, upload_id))
        aresp = self.request("/file/upload/auth", "POST", body={
            "auth_info": auth_info,
            "auth_meta": auth_meta,
            "task_id": task_id,
        })
        auth_key = (aresp or {}).get("auth_key") or ""
        if not auth_key:
            raise QuarkError("夸克上传鉴权未返回 auth_key")
        url = ("https://%s.%s/%s?partNumber=%d&uploadId=%s"
               % (bucket, oss_base, obj_key, part_number, upload_id))
        r = self.session.put(url, data=data, headers={
            "Authorization": auth_key,
            "Content-Type": mime,
            "Referer": _OSS_REFERER,
            "x-oss-date": tstr,
            "x-oss-user-agent": _OSS_UA,
        }, timeout=300)
        if r.status_code != 200:
            raise QuarkError(
                f"夸克分片 {part_number} 上传失败（HTTP {r.status_code}）")
        return r.headers.get("Etag") or r.headers.get("ETag") or ""

    def upload_file(self, name, size, parent_id, source,
                    progress=None, cancel=None, on_stage=None,
                    resume=None, on_resume_save=None):
        """把 source 的内容上传到夸克 parent_id 目录下。

        source: 需提供 read_at(offset, length) -> bytes 与
            iter_blocks(block)（算哈希用），即 UrlStreamSource。
        progress: progress(sent, total)，只在真正上传阶段调用。
        on_stage: on_stage(stage, message)，"hash" / "upload"。
        resume: 上次失败留下的续传会话（见 _parse_resume）；校验不过
            或服务端已不认时静默丢弃、从头传，绝不因此报错。
        on_resume_save: 每成功传完一片就调一次
            on_resume_save(更新后的 resume 字典)；为 None 时不调用。
        返回 {"fid": str, "fast": bool}，fast=True 表示秒传，未实际传字节。
        """
        if not self.cookie:
            raise QuarkAuthExpired("尚未填写夸克 CK：请先在夸克登录页粘贴 Cookie")
        size = int(size)
        mime = _mime_type(name)

        # 断点续传：先校验上次的会话；校验不过就静默丢弃、从头传。
        # 会话被证实不可用时 _upload_once 抛 _StaleResumeError，这里
        # 只从头重传一次；取消与 CK 失效直接抛，不触发重传。
        resumed = self._parse_resume(resume, name, size, parent_id)
        try:
            return self._upload_once(name, size, parent_id, source, mime,
                                     progress, cancel, on_stage,
                                     resumed, on_resume_save)
        except _StaleResumeError:
            if resumed is None:
                raise
            return self._upload_once(name, size, parent_id, source, mime,
                                     progress, cancel, on_stage,
                                     None, on_resume_save)

    def _upload_once(self, name, size, parent_id, source, mime,
                     progress=None, cancel=None, on_stage=None,
                     resumed=None, on_resume_save=None):
        """一次上传尝试。resumed 为 None 时走全新流程；有值时只传缺的分片。

        续传会话被证实不可用时抛 _StaleResumeError（由 upload_file 接住
        后从头重传一次）；取消与 CK 失效直接抛，不触发重传。
        """
        def _cancelled():
            return bool(cancel and cancel())

        def _save(sess):
            if on_resume_save:
                try:
                    on_resume_save(dict(sess))
                except Exception:
                    pass

        was_resumed = resumed is not None
        if resumed is None:
            # 1) 哈希预检（秒传凭据）：MD5 + SHA1 各算一遍，流式不落盘
            if on_stage:
                on_stage("hash", "正在计算文件 MD5/SHA1（夸克秒传预检）…")
            md5h, sha1h = hashlib.md5(), hashlib.sha1()
            for blk in source.iter_blocks(8 * 1024 * 1024):
                if _cancelled():
                    raise RuntimeError("已取消")
                md5h.update(blk)
                sha1h.update(blk)
            md5s, sha1s = md5h.hexdigest(), sha1h.hexdigest()

            # 2) pre：创建上传任务，拿 task_id / OSS 地址 / 分片大小
            now_ms = int(time.time() * 1000)
            pre = self.request("/file/upload/pre", "POST", body={
                "ccp_hash_update": True,
                "dir_name": "",
                "file_name": name,
                "format_type": mime,
                "l_created_at": now_ms,
                "l_updated_at": now_ms,
                "pdir_fid": str(parent_id),
                "size": size,
            }, full=True)
            if not isinstance(pre, dict):
                raise QuarkError("夸克上传预创建返回异常")
            pdata = pre.get("data") or {}
            pmeta = pre.get("metadata") or {}
            task_id = pdata.get("task_id") or ""
            fid = pdata.get("fid") or ""
            if pdata.get("finish"):
                return {"fid": fid, "fast": True}
            if not task_id:
                raise QuarkError("夸克上传预创建未返回 task_id")
            bucket = pdata.get("bucket") or ""
            obj_key = pdata.get("obj_key") or ""
            upload_id = pdata.get("upload_id") or ""
            upload_url = pdata.get("upload_url") or ""
            auth_info = pdata.get("auth_info") or ""
            callback = pdata.get("callback") or {}
            try:
                part_size = int(pmeta.get("part_size") or 0)
            except (TypeError, ValueError):
                part_size = 0
            if part_size <= 0:
                part_size = 4 * 1024 * 1024  # 未返回时按 4MB 兜底

            # 3) 秒传：哈希命中则直接完成，不传字节
            hresp = self.request("/file/update/hash", "POST", body={
                "md5": md5s, "sha1": sha1s, "task_id": task_id})
            if isinstance(hresp, dict) and hresp.get("finish"):
                return {"fid": hresp.get("fid") or fid, "fast": True}

            resumed = {
                "version": 1,
                "task_id": task_id,
                "fid": fid,
                "bucket": bucket,
                "obj_key": obj_key,
                "upload_id": upload_id,
                "oss_host": self._oss_host(upload_url),
                "auth_info": auth_info,
                "callback": callback,
                "part_size": part_size,
                "size": size,
                "parent_id": str(parent_id),
                "name": name,
                "mime": mime,
                "done_parts": [],
                "etags": {},
            }
            # 会话刚建好、还没传出任何分片也先存一次：中途失败重试时
            # 能复用同一个 task_id/upload_id，不用重算哈希、重建会话。
            _save(resumed)
        else:
            # 续传：跳过哈希预检（会话已存在，重算哈希没有意义；
            # 若文件其实已在库里，stale 重传那次会走秒传）。
            # 先向 OSS 查已传分片（服务端真相优先）；查不到就沿用本地
            # 已存的进度，最后的合并步骤还会再校验一次。
            server_parts = self._oss_list_parts(resumed)
            if server_parts is not None:
                resumed["done_parts"] = sorted(server_parts)
                resumed["etags"] = {str(k): v
                                    for k, v in sorted(server_parts.items())}

        task_id = resumed["task_id"]
        fid = resumed["fid"]
        bucket = resumed["bucket"]
        obj_key = resumed["obj_key"]
        upload_id = resumed["upload_id"]
        oss_base = resumed["oss_host"]
        auth_info = resumed["auth_info"]
        callback = resumed["callback"]
        part_size = resumed["part_size"]

        # 4) 分片上传到 OSS（每分片先向夸克取一次性签名，再 PUT）
        if on_stage:
            on_stage("upload", "正在续传到夸克…"
                     if was_resumed else "正在上传到夸克…")
        total_parts = (size + part_size - 1) // part_size if size > 0 else 0
        etags = {}
        for k, v in (resumed.get("etags") or {}).items():
            try:
                pn = int(k)
            except (TypeError, ValueError):
                continue
            if 1 <= pn <= total_parts and isinstance(v, str) and v:
                etags[pn] = v
        done = set(etags)
        sent = 0
        for pn in sorted(done):
            sent += min(part_size, size - (pn - 1) * part_size)
        if progress and sent:
            progress(sent, size)
        for i in range(total_parts):
            if _cancelled():
                raise RuntimeError("已取消")
            pn = i + 1
            if pn in done:
                continue
            off = i * part_size
            ln = min(part_size, size - off)
            last_err = None
            etag = None
            for attempt in range(3):
                if _cancelled():
                    raise RuntimeError("已取消")
                try:
                    data = source.read_at(off, ln)
                    etag = self._oss_upload_part(
                        task_id, auth_info, bucket, oss_base, obj_key,
                        upload_id, mime, pn, data)
                    break
                except QuarkAuthExpired:
                    raise
                except (QuarkError, requests.RequestException) as e:
                    last_err = e
                    if attempt < 2:
                        time.sleep(1 * (attempt + 1))
                        continue
                    if was_resumed:
                        raise _StaleResumeError(
                            "夸克续传会话失效，改从头上传：%s" % e)
                    raise QuarkError(
                        f"夸克分片 {pn} 上传失败（已重试 3 次）：{e}")
            etags[pn] = etag
            done.add(pn)
            resumed["done_parts"] = sorted(done)
            resumed["etags"] = {str(k): v
                                for k, v in sorted(etags.items())}
            _save(resumed)
            sent += ln
            if progress:
                progress(sent, size)

        # 5) 合并分片（CompleteMultipartUpload）
        try:
            parts_xml = "".join(
                "<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>"
                % (pn, etags[pn]) for pn in sorted(etags))
            xml_body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                        "<CompleteMultipartUpload>\n" + parts_xml +
                        "\n</CompleteMultipartUpload>")
            content_md5 = base64.b64encode(
                hashlib.md5(xml_body.encode("utf-8")).digest()).decode()
            cb_b64 = base64.b64encode(
                json.dumps(callback, separators=(",", ":")).encode("utf-8")).decode()
            tstr = _oss_time()
            auth_meta = ("POST\n%s\napplication/xml\n%s\nx-oss-callback:%s\n"
                         "x-oss-date:%s\nx-oss-user-agent:%s\n/%s/%s?uploadId=%s"
                         % (content_md5, tstr, cb_b64, tstr, _OSS_UA,
                            bucket, obj_key, upload_id))
            aresp = self.request("/file/upload/auth", "POST", body={
                "auth_info": auth_info,
                "auth_meta": auth_meta,
                "task_id": task_id,
            })
            auth_key = (aresp or {}).get("auth_key") or ""
            if not auth_key:
                raise QuarkError("夸克合并分片鉴权未返回 auth_key")
            url = ("https://%s.%s/%s?uploadId=%s"
                   % (bucket, oss_base, obj_key, upload_id))
            r = self.session.post(url, data=xml_body.encode("utf-8"), headers={
                "Authorization": auth_key,
                "Content-MD5": content_md5,
                "Content-Type": "application/xml",
                "Referer": _OSS_REFERER,
                "x-oss-callback": cb_b64,
                "x-oss-date": tstr,
                "x-oss-user-agent": _OSS_UA,
            }, timeout=300)
            if r.status_code != 200:
                raise QuarkError(f"夸克分片合并失败（HTTP {r.status_code}）")

            # 6) finish：通知夸克落盘
            self.request("/file/upload/finish", "POST", body={
                "obj_key": obj_key, "task_id": task_id})
        except QuarkAuthExpired:
            raise
        except QuarkError as e:
            if was_resumed:
                raise _StaleResumeError(
                    "夸克续传会话合并/完成失败，改从头上传：%s" % e)
            raise
        time.sleep(1)
        if not fid:
            fid = self._find_fid(str(parent_id), name, size) or ""
        if progress:
            progress(size, size)
        return {"fid": fid, "fast": False}


class QuarkShareClient:
    """夸克分享源适配器：把「分享里的一个文件」伪装成普通源客户端。

    UrlStreamSource 只要求源客户端提供 download_url(fid) 与
    open_range(url, headers, offset, length)，这里用分享凭证（pwd_id /
    stoken / share_fid_token）实现 download_url，open_range 直接委托给
    底层 QuarkClient。于是分享文件可以像自己网盘里的文件一样被
    UrlStreamSource 流式读取、边下边传，全程不调 save_share、不写用户
    网盘一字节。

    stoken 是短效凭证：取链失败时自动用 pwd_id + passcode 换一个新的
    再试一次（长任务跑几个小时、stoken 中途过期也能自己续上）。
    """

    def __init__(self, client, pwd_id, stoken, fid_token_map, passcode=""):
        self._client = client
        self.pwd_id = pwd_id
        self.stoken = stoken
        self._tokens = dict(fid_token_map or {})
        self.passcode = passcode or ""

    def refresh_stoken(self):
        """用 pwd_id + 提取码换新的 stoken（过期后调用）。"""
        self.stoken = self._client.share_token(self.pwd_id, self.passcode)
        return self.stoken

    def download_url(self, fid):
        token = self._tokens.get(str(fid)) or ""
        try:
            return self._client.share_download_url(
                fid, token, self.pwd_id, self.stoken)
        except QuarkAuthExpired:
            raise
        except QuarkShareNoSaveUnsupported:
            raise
        except QuarkError:
            # 可能是 stoken 中途过期：换一个新的再试一次；还不行就原错上抛
            try:
                self.refresh_stoken()
            except Exception:
                raise
            return self._client.share_download_url(
                fid, token, self.pwd_id, self.stoken)

    def open_range(self, url, headers, offset, length, timeout=120):
        return self._client.open_range(url, headers, offset, length, timeout)


# ---------------------------------------------------------------------------
# 扫码登录（2026-12-03 新增）
# UOP CAS ajax API，流程见 ~/workspace/qr-research/quark.md：
#   1. GET uop.quark.cn/cas/ajax/getTokenForQrcodeLogin -> data.members.token
#   2. 二维码内容 = https://su.quark.cn/4_eMHBJ?token=...&client_id=532
#      &ssb=weblogin&uc_param_str=&uc_biz_str=S:custom|OPT:SAREA@0|...
#      （纯文本 URL，服务端用 segno 渲染成 SVG 再展示；浏览器不直接访问夸克）
#   3. 每 2 秒 GET getServiceTicketByQrcodeToken：
#      50004001 等待；2000000 + service_ticket 已确认；
#      50004002/3/4 或 message 含过期/失败字样 = 过期或失败
#   4. GET pan.quark.cn/account/info?st=<ticket>&lw=scan，收 Session jar
#      里全部 Set-Cookie 拼成 quark_cookie，check_login() 验过再保存。
# 未验证：__puus 是否在返回 Cookie 里（下载鉴权用）、二维码 TTL
# （资料称 2/3/5 分钟不等，本工具按 180 秒计）、扫码会不会顶掉用户
# 已有的 Alist / 手机登录（须真机实测）。
# ---------------------------------------------------------------------------

_QR_CLIENT_ID = "532"
_QR_TOKEN_URL = "https://uop.quark.cn/cas/ajax/getTokenForQrcodeLogin"
_QR_TICKET_URL = "https://uop.quark.cn/cas/ajax/getServiceTicketByQrcodeToken"
_QR_INFO_URL = "https://pan.quark.cn/account/info"
_QR_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
_QR_EXPIRES_IN = 180  # 秒；服务端 TTL 未证实，取资料中最小的说法


def start_qr_login():
    """生成一个扫码登录会话。返回 session dict（只放内存，不进 store）。

    含 qr_kind="content" + qr_content（二维码原始内容，调用方渲染成图）。
    失败抛 QuarkError（main.py 转成干净的错误信息）。
    """
    sess = requests.Session()
    sess.headers.update({"User-Agent": _QR_UA})
    try:
        r = sess.get(_QR_TOKEN_URL,
                     params={"client_id": _QR_CLIENT_ID, "v": "1.2",
                             "request_id": str(uuid.uuid4())},
                     timeout=15)
    except requests.RequestException as e:
        raise QuarkError(f"夸克扫码登录：获取二维码失败（网络错误）：{e}")
    try:
        j = r.json()
    except Exception:
        raise QuarkError("夸克扫码登录：获取二维码失败（返回非 JSON）")
    token = ((j.get("data") or {}).get("members") or {}).get("token") or ""
    if not token:
        raise QuarkError("夸克扫码登录：获取二维码失败：%s"
                         % (j.get("message") or "未返回 token"))
    content = ("https://su.quark.cn/4_eMHBJ?token=%s&client_id=532&ssb=weblogin"
               "&uc_param_str=&uc_biz_str=S:custom|OPT:SAREA@0|OPT:IMMERSIVE@1"
               "|OPT:BACK_BTN_STYLE@0" % token)
    return {"kind": "qr", "cloud": "quark", "token": token, "session": sess,
            "qr_kind": "content", "qr_content": content,
            "expires_in": _QR_EXPIRES_IN, "created": time.time()}


def poll_qr_login(sess):
    """轮询一次扫码状态。返回 {"status", "message", "credentials"?}。

    status: waiting（未扫）/ confirmed（已确认，credentials 里是
    {"quark_cookie": ...}）/ expired（过期，点刷新重取）/ failed。
    """
    if time.time() - sess.get("created", 0) > _QR_EXPIRES_IN:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    s = sess["session"]
    try:
        r = s.get(_QR_TICKET_URL,
                  params={"client_id": _QR_CLIENT_ID, "v": "1.2",
                          "token": sess["token"],
                          "request_id": str(uuid.uuid4())},
                  timeout=15)
    except requests.RequestException as e:
        return {"status": "waiting", "message": f"轮询失败（网络错误），继续等待：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "waiting", "message": "轮询返回非 JSON，继续等待"}
    status = str(j.get("status") or "")
    members = (j.get("data") or {}).get("members") or {}
    if status == "2000000" and members.get("service_ticket"):
        ticket = members["service_ticket"]
        try:
            s.get(_QR_INFO_URL, params={"st": ticket, "lw": "scan"}, timeout=15)
        except requests.RequestException as e:
            return {"status": "failed",
                    "message": f"扫码成功但换取 Cookie 失败（网络错误）：{e}"}
        cookie = "; ".join(f"{c.name}={c.value}" for c in s.cookies if c.value)
        if not cookie:
            return {"status": "failed",
                    "message": "扫码成功但未拿到 Cookie（可能是风控拦截），请用粘贴方式登录"}
        return {"status": "confirmed", "message": "扫码登录成功",
                "credentials": {"quark_cookie": cookie}}
    if status == "50004001":
        return {"status": "waiting", "message": "等待扫码…"}
    msg = str(j.get("message") or "")
    if status in ("50004002", "50004003", "50004004") or any(
            w in msg for w in ("expired", "failed", "error", "timeout",
                               "invalid", "过期", "失效")):
        return {"status": "expired", "message": "二维码已过期或失效，请点刷新重新获取"}
    return {"status": "waiting", "message": "等待扫码…"}
