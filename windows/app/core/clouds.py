"""云盘注册表：所有支持的云盘（源/目标通用）。

每个云盘条目：
    key          注册键（URL/配置里用）
    name         中文显示名
    root_id      根目录 id（列目录时传这个）
    client       工厂函数 make_client(store) -> 客户端实例
    config_fields  界面凭据配置：[(设置键, 标签, 占位提示, 是否密码框)]
    note         登录说明（界面展示）

客户端必须实现的通用接口（见各 cloud/*.py）：
    check_login() -> {"ok": bool, "message": str}
    list_all(parent_id) -> [{id, name, size, is_dir}]
    list_dirs(parent_id) -> [{id, name}]
    download_url(file_id) -> (url, headers)          # 源
    open_range(url, headers, offset, length) -> bytes  # 源
    ensure_dir(rel_dir, parent_id) -> parent_id      # 目标
    upload_file(name, size, parent_id, source,
                progress=None, cancel=None, on_stage=None) -> {"fid","fast"}  # 目标
    delete_file(file_id) -> bool                     # 删源
    refresh_credentials() -> {"ok", "changed", "message"}  # 凭据自动刷新：
        # 令牌类强制走已有刷新路径换新（靠 on_token 回写）；Cookie 类做一次
        # 轻量保活，服务端回传新 Cookie 时合并回写。changed 表示凭据真的
        # 换新了；ok=False 表示凭据已失效，需重新登录。没有该方法的客户端，
        # 调用方退化为 check_login() 并记「仅校验，未刷新」。
"""

# 云盘顺序 = 界面展示顺序
CLOUD_ORDER = ["quark", "mobile139", "wopan", "tianyi189", "baidu", "aliyun",
               "guangya", "pan123", "pan115"]


def _quark_client(store):
    from ..cloud.quark import QuarkClient

    def _on_cookie(new_cookie):
        store.set_setting("quark_cookie", new_cookie)

    return QuarkClient(store.get_setting("quark_cookie", ""),
                       on_cookie=_on_cookie)


def _mobile139_client(store):
    from ..cloud.mobile139 import Mobile139Client

    def _on_token(new_auth):
        store.set_setting("mobile139_authorization", new_auth)

    return Mobile139Client(store.get_setting("mobile139_authorization", ""),
                           on_token=_on_token)


def _wopan_client(store):
    from ..cloud.wopan import WoPanClient

    def _on_token(new_access, new_refresh):
        store.set_setting("wopan_access_token", new_access)
        if new_refresh:
            store.set_setting("wopan_refresh_token", new_refresh)

    return WoPanClient(
        refresh_token=store.get_setting("wopan_refresh_token", ""),
        access_token=store.get_setting("wopan_access_token", ""),
        family_id=store.get_setting("wopan_family_id", ""),
        on_token=_on_token,
        # 改名事件（4444 重试）经 store.log 记进控制台日志，可在日志页
        # 查看、导出；没接时客户端内部静默跳过。
        on_log=store.log,
    )


def _tianyi189_client(store):
    from ..cloud.tianyi189 import Tianyi189Client

    def _on_cookie(new_cookie):
        store.set_setting("tianyi189_cookie", new_cookie)

    return Tianyi189Client(store.get_setting("tianyi189_cookie", ""),
                           on_cookie=_on_cookie)


def _baidu_client(store):
    from ..cloud.baidu import BaiduClient

    def _on_cookie(new_cookie):
        store.set_setting("baidu_cookie", new_cookie)

    return BaiduClient(store.get_setting("baidu_cookie", ""),
                       on_cookie=_on_cookie)


def _aliyun_client(store):
    from ..cloud.aliyun import AliyunClient

    def _on_token(new_refresh):
        store.set_setting("aliyun_refresh_token", new_refresh)

    return AliyunClient(store.get_setting("aliyun_refresh_token", ""),
                        on_token=_on_token)


def _guangya_client(store):
    from ..cloud.guangya import GuangyaClient

    def _on_token(new_access, new_refresh):
        if new_access:
            store.set_setting("guangya_access_token", new_access)
        if new_refresh:
            store.set_setting("guangya_refresh_token", new_refresh)

    return GuangyaClient(
        # 旧版 guangya_cookie 字段作兼容兜底：若用户以前把令牌贴在里面，
        # 构造函数会从中 salvage；新版以两个令牌字段为准。
        cookie=store.get_setting("guangya_cookie", ""),
        access_token=store.get_setting("guangya_access_token", ""),
        refresh_token=store.get_setting("guangya_refresh_token", ""),
        on_token=_on_token,
    )


def _pan123_client(store):
    from ..cloud.pan123 import Pan123Client, Pan123WebClient

    def _on_token(new_token, expired_at):
        store.set_setting("pan123_access_token", new_token)
        store.set_setting("pan123_access_token_expired_at", str(expired_at))

    # 两套凭据并行：开放平台（client_id/secret 或已粘贴的 access_token）
    # 优先——可自动续期；只有扫码换到的网页 token 时走网页客户端。
    # 两体系互不通用，绝不能把网页 token 喂给 Pan123Client。
    if (store.get_setting("pan123_client_id", "")
            or store.get_setting("pan123_client_secret", "")
            or store.get_setting("pan123_access_token", "")):
        return Pan123Client(
            client_id=store.get_setting("pan123_client_id", ""),
            client_secret=store.get_setting("pan123_client_secret", ""),
            access_token=store.get_setting("pan123_access_token", ""),
            access_token_expired_at=store.get_setting(
                "pan123_access_token_expired_at", 0),
            on_token=_on_token,
        )
    web_token = store.get_setting("pan123_web_token", "")
    if web_token:
        return Pan123WebClient(web_token)
    # 啥都没配也返回开放平台客户端，让它报“未配置凭据”的友好提示。
    return Pan123Client(
        client_id="", client_secret="", access_token="",
        access_token_expired_at=0, on_token=_on_token,
    )


def _pan115_client(store):
    from ..cloud.pan115 import Pan115Client

    def _on_cookie(new_cookie):
        store.set_setting("pan115_cookie", new_cookie)

    return Pan115Client(store.get_setting("pan115_cookie", ""),
                        on_cookie=_on_cookie)


CLOUDS = {
    "quark": {
        "name": "夸克网盘",
        "root_id": "0",
        "client": _quark_client,
        "config_fields": [
            ("quark_cookie", "夸克 CK（整段 Cookie）",
             "粘贴夸克网页版完整 Cookie（含 __pus / __puus）", True),
        ],
        "note": "粘贴网页版夸克网盘的完整 Cookie（CK）。后台定期自动保活：服务端下发新 Cookie 时自动保存，不用每次手动重抓；服务端不给新值就续不上，彻底失效时仍需重新复制粘贴。（与 Alist 共用同一份 CK 时，两边都可能回写，以最后一次为准。）",
        "login": {"qr": True, "qr_note": "", "sms": False, "sms_note": "短信登录接口未在公开资料中出现，暂不支持验证码登录"},
    },
    "mobile139": {
        "name": "移动云盘 139",
        "root_id": "/",
        "client": _mobile139_client,
        "config_fields": [
            ("mobile139_authorization", "Authorization（整段 Base64）",
             "粘贴 139 云盘 Authorization（pc:账号:令牌 的 Base64）", True),
        ],
        "note": "粘贴 139 云盘网页版抓到的 Authorization（整段 Base64，以 pc: 开头解码后）。令牌与 139cas 共用同一份，续期只由 139cas 做，本工具自动同步 139cas 配置里的新令牌、绝不主动续期（避免顶掉 139cas 的登录）；只有 139cas 也没续上、令牌彻底失效时才需重新抓取。",
        "login": {"qr": False, "qr_note": "扫码登录已下线，请用浏览器登录", "browser": True, "sms": False, "sms_note": "只有账号+密码+短信二次验证，没有纯手机号短信登录"},
    },
    "wopan": {
        "name": "联通云盘",
        "root_id": "0",
        "client": _wopan_client,
        "config_fields": [
            ("wopan_refresh_token", "刷新令牌 refresh_token",
             "粘贴 refresh_token", True),
            ("wopan_access_token", "访问令牌 access_token",
             "粘贴 access_token", True),
            ("wopan_family_id", "家庭云 ID（个人云留空）",
             "留空 = 个人云", False),
        ],
        "note": "用 Alist 那套双令牌登录：把 Alist「存储 → 中国联通云盘 → 编辑」里的刷新令牌和访问令牌整段复制过来。也可用官方工具 alist.nn.ci/tool/wopan/token.html 获取。取到令牌后别再登录联通网页版，否则会把令牌踢下线；手机 App 不受影响。令牌会随用随自动刷新并保存。",
        "login": {"qr": False, "qr_note": "官方工具与驱动中没有扫码登录，只有令牌登录", "sms": False, "sms_note": "密码+短信登录的请求字段名未核实，暂不支持验证码登录"},
    },
    "tianyi189": {
        "name": "天翼云盘 189",
        "root_id": "-11",
        "client": _tianyi189_client,
        "config_fields": [
            ("tianyi189_cookie", "天翼云盘 Cookie（整段）",
             "粘贴 cloud.189.cn 登录后的完整 Cookie", True),
        ],
        "note": "粘贴天翼云盘网页版（cloud.189.cn）登录后的完整 Cookie。后台定期自动保活：服务端回传新 Cookie 时自动保存；服务端不给新值就续不上，彻底失效时仍需重新登录复制。",
        "login": {"qr": True, "qr_note": "", "sms": True, "sms_note": "手机号+短信验证码登录，不用输密码"},
    },
    "baidu": {
        "name": "百度网盘",
        "root_id": "/",
        "client": _baidu_client,
        "config_fields": [
            ("baidu_cookie", "百度网盘 Cookie（整段）",
             "粘贴 pan.baidu.com 登录后的完整 Cookie（含 BDUSS）", True),
        ],
        "note": "粘贴百度网盘网页版（pan.baidu.com）登录后的完整 Cookie（须含 BDUSS）。后台定期自动保活：服务端回传新 Cookie 时自动保存；百度 Cookie 本身没有刷新接口，服务端不给新值就续不上，彻底失效时仍需重新登录复制。",
        "login": {"qr": True, "qr_note": "", "sms": False, "sms_note": "无密码短信登录接口无法核实；只有密码+短信二次验证"},
    },
    "aliyun": {
        "name": "阿里云盘",
        "root_id": "root",
        "client": _aliyun_client,
        "config_fields": [
            ("aliyun_refresh_token", "refresh_token",
             "粘贴阿里云盘 refresh_token", True),
        ],
        "note": "粘贴阿里云盘 refresh_token（从阿里云盘网页版 / Alist 的阿里云盘存储里取）。access_token 由程序自动刷新并保存。",
        "login": {"qr": True, "qr_note": "", "sms": False, "sms_note": "短信登录需设备指纹+滑块验证，后端无法复现"},
    },
    "guangya": {
        "name": "光鸭云盘",
        "root_id": "0",
        "client": _guangya_client,
        "config_fields": [
            ("guangya_access_token", "access_token",
             "粘贴光鸭云盘 access_token", True),
            ("guangya_refresh_token", "refresh_token",
             "粘贴光鸭云盘 refresh_token", True),
        ],
        "note": "光鸭没有 Cookie 登录（Alist 驱动也不认 Cookie）：请从 Alist「存储 → 光鸭云盘 → 编辑」里把 access_token / refresh_token 分别贴过来；令牌刷新后自动保存。网页 Cookie 贴了也没用。",
        "login": {"qr": False, "qr_note": "光鸭没有扫码登录，只有手机号+短信验证码", "sms": True, "sms_note": "手机号+短信验证码登录"},
    },
    "pan123": {
        "name": "123云盘",
        "root_id": "0",
        "client": _pan123_client,
        "config_fields": [
            ("pan123_client_id", "client_id",
             "123 开放平台 client_id（123pan.com/developer 创建应用后获得）", False),
            ("pan123_client_secret", "client_secret",
             "123 开放平台 client_secret", True),
            ("pan123_access_token", "access_token",
             "直接粘贴 access_token 也可（有效期 30 天；过期后需重新粘贴，或填上面两项自动续期）", True),
            ("pan123_web_token", "网页 token（扫码登录自动填入）",
             "扫码登录成功后自动填入；也可直接粘贴网页登录的 JWT", True),
        ],
        "note": "两条登录路线（二选一）：①开放平台（open-api.123pan.com）：在 123pan.com/developer 创建应用，填入 client_id 与 client_secret，access_token 由程序自动换取并保存（有效期 30 天，过期前自动续期），也可直接粘贴 access_token；②扫码登录：用 123 云盘 App 扫码，换到网页 token（存 pan123_web_token，走网页接口，无自动续期，失效后重新扫码）。两套凭据互不通用，别把网页 token 贴进 access_token。账号密码登录不支持（APP 端接口未公开、靠签名逆向，见 app/cloud/pan123.py 文件头）。",
        "login": {"qr": True, "sms": False, "sms_note": "开放平台无短信登录；账号密码登录未做（APP 端接口靠签名逆向，不稳定）"},
    },
    "pan115": {
        "name": "115网盘",
        "root_id": "0",
        "client": _pan115_client,
        "config_fields": [
            ("pan115_cookie", "115 Cookie（整段）",
             "粘贴 115.com 登录后的完整 Cookie（含 UID / CID / SEID）", True),
        ],
        "note": "粘贴 115 网盘网页版（115.com）登录后的完整 Cookie（须含 UID / CID / SEID，KID 有就一起贴）。服务端回传的新 Cookie 会自动合并保存；彻底失效才需重新登录再复制（115 没有刷新接口）。",
        "login": {"qr": True, "sms": False, "sms_note": "115 没有手机号短信登录"},
    },
}


def cloud_name(key):
    info = CLOUDS.get(key or "")
    return info["name"] if info else (key or "未知云盘")


def make_client(key, store):
    """按注册键创建客户端实例。未知的 key 抛 ValueError。"""
    info = CLOUDS.get(key or "")
    if not info:
        raise ValueError(f"不支持的云盘：{key}")
    return info["client"](store)


def root_id(key):
    info = CLOUDS.get(key or "")
    return info["root_id"] if info else "0"


def list_files_recursive(client, parent_id, max_depth=8, max_items=20000):
    """通用递归列出某目录下全部文件（跳过目录本身），带 rel_path / rel_dir。

    只依赖 client.list_all(parent_id) -> [{id,name,size,is_dir}]。
    返回 [{id,name,size,rel_path,rel_dir}]，rel_path 如 "剧名/Season 1/x.mp4"。
    """
    out = []
    visited = set()
    stack = [(str(parent_id), "", 0)]
    while stack:
        fid, prefix, depth = stack.pop()
        if fid in visited:
            continue
        visited.add(fid)
        try:
            items = client.list_all(fid)
        except Exception:
            continue
        for it in items:
            name = it.get("name") or ""
            rel = f"{prefix}{name}"
            if it.get("is_dir"):
                if depth < max_depth:
                    stack.append((it["id"], rel + "/", depth + 1))
                continue
            entry = dict(it)
            entry["rel_path"] = rel
            entry["rel_dir"] = prefix.rstrip("/")
            out.append(entry)
            if len(out) >= max_items:
                return out
    return out
