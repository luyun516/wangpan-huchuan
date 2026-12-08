"""多网盘互传 —— 主服务入口。

把任意一个云盘里的文件，边下边传（不落硬盘）搬到任意另一个云盘，
支持 100G 大文件、保留目录层级、成功后可删除源文件。

支持的云盘（见 core/clouds.py 注册表）：
  夸克 / 移动云盘 139 / 联通云盘 / 天翼云盘 189 /
  百度网盘 / 阿里云盘 / 光鸭云盘

  /api/clouds                 云盘列表 + 各盘登录状态
  /api/cloud/<key>/config     某云盘凭据配置（粘贴式登录）
  /api/cloud/<key>/check      某云盘自检
  /api/cloud/<key>/qr/start   扫码登录：取二维码（返回 SVG 或图片）
  /api/cloud/<key>/qr/poll    扫码登录：轮询扫码状态，成功后保存凭据
  /api/cloud/<key>/qr/image   扫码登录：取二维码图片字节（189/百度）
  /api/cloud/mobile139/browser/start  139 浏览器登录：开 pywebview 登录窗口
  /api/cloud/mobile139/browser/poll   139 浏览器登录：轮询，成功后保存凭据
  /api/cloud/mobile139/browser/stop   139 浏览器登录：取消并关登录窗口
  /api/cloud/<key>/sms/start  短信登录：初始化会话（光鸭同时发码）
  /api/cloud/<key>/sms/send   短信登录：发送验证码（189）
  /api/cloud/<key>/sms/verify 短信登录：用验证码登录并保存凭据
  /api/cloud/<key>/sms/captcha 短信登录：取图形验证码图片（189）
  /api/cloud/<key>/dirs       列某云盘目录（供选择器用）
  /api/cloud/<key>/logout     清除某云盘凭据
  /api/route/*                自动搬运路线（源云盘目录 → 目标云盘目录）
  /api/transfer/*             传输列表（进度、取消、重试、批量取消）
  /api/logs                   运行日志
  /api/auto-refresh/status    凭据自动刷新状态（间隔/上次运行/各盘结果）
  /api/auto-refresh/run       凭据自动刷新：后台触发一轮（立即返回）
  /                           管理界面
"""

import json
import os
import sys
import threading
import time
from datetime import datetime

# 内置依赖目录：不依赖系统 pip，保证开箱即用
_VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor")
if os.path.isdir(_VENDOR) and _VENDOR not in sys.path:
    sys.path.insert(0, _VENDOR)

from flask import Flask, jsonify, render_template, request, Response

from .core.clouds import CLOUD_ORDER, CLOUDS, cloud_name, make_client, root_id
from .core.qr_render import qr_svg
from .core.stream_source import UrlStreamSource, StreamReadError
from .core.store import Store
from .cloud.quark import (QuarkClient, QuarkShareClient, QuarkError,
                         QuarkAuthExpired)
from .core import resume as resume_core
from .core.resume import ResumeExpired

APP_DIR = os.path.dirname(os.path.abspath(__file__))
VAR_DIR = os.environ.get("TRIM_PKGVAR") or os.path.join(APP_DIR, "..", "var")
PORT = int(os.environ.get("TRIM_SERVICE_PORT") or os.environ.get("PORT") or 8028)

os.makedirs(VAR_DIR, exist_ok=True)
store = Store(os.path.join(VAR_DIR, "app.db"))
JOBS_FILE = os.path.join(VAR_DIR, "transfer_jobs.json")

app = Flask(__name__, template_folder="templates", static_folder="static")


# ---------------------------------------------------------------------------
# 云盘通用配置 / 自检 / 列目录
# ---------------------------------------------------------------------------
def _mask(s: str) -> str:
    if not s:
        return ""
    if len(s) <= 16:
        return s[:4] + "****"
    return f"{s[:8]}****{s[-6:]}（共 {len(s)} 字符）"


def _cloud_config(key: str) -> dict:
    info = CLOUDS[key]
    fields = []
    logged_in = False
    for fkey, label, placeholder, is_secret in info["config_fields"]:
        v = store.get_setting(fkey, "")
        if v:
            logged_in = True
        fields.append({
            "key": fkey, "label": label, "placeholder": placeholder,
            "is_secret": bool(is_secret),
            "preview": _mask(v) if is_secret else v,
            "filled": bool(v),
        })
    return {"key": key, "name": info["name"], "logged_in": logged_in,
            "note": info.get("note", ""), "fields": fields,
            "login": info.get("login") or {"qr": False, "sms": False}}


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/api/clouds")
def api_clouds():
    return jsonify({"ok": True, "clouds": [
        {"key": k, "name": CLOUDS[k]["name"],
         "logged_in": _cloud_config(k)["logged_in"],
         "root_id": CLOUDS[k]["root_id"]}
        for k in CLOUD_ORDER
    ]})


@app.route("/api/cloud/<key>/config", methods=["GET", "POST"])
def api_cloud_config(key):
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    if request.method == "POST":
        d = request.get_json(silent=True) or {}
        for fkey, _label, _ph, _secret in CLOUDS[key]["config_fields"]:
            if fkey in d:
                v = str(d.get(fkey) or "").strip()
                # 含掩码时不写回（避免把真凭据覆盖成 ****）
                if v and "*" not in v:
                    store.set_setting(fkey, v)
                elif v == "":
                    store.set_setting(fkey, "")
        return jsonify({"ok": True, "config": _cloud_config(key)})
    return jsonify({"ok": True, "config": _cloud_config(key)})


@app.route("/api/cloud/<key>/logout", methods=["POST"])
def api_cloud_logout(key):
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    for fkey, _label, _ph, _secret in CLOUDS[key]["config_fields"]:
        store.set_setting(fkey, "")
    return jsonify({"ok": True, "message": f"已清除{CLOUDS[key]['name']}凭据"})


@app.route("/api/cloud/<key>/dirs")
def api_cloud_dirs(key):
    """列某云盘文件夹，供「选择目录」用。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    fid = request.args.get("fid") or root_id(key)
    try:
        client = make_client(key, store)
        items = client.list_dirs(fid)
        dirs = [{"id": x["id"], "name": x["name"]} for x in items if x.get("is_dir")]
        return jsonify({"ok": True, "fid": fid, "dirs": dirs})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})


@app.route("/api/cloud/<key>/list")
def api_cloud_list(key):
    """列某云盘文件夹的全部条目（文件+目录），供手动搬运的文件浏览器用。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    fid = request.args.get("fid") or root_id(key)
    try:
        client = make_client(key, store)
        items = client.list_all(fid)
        return jsonify({"ok": True, "fid": fid, "items": [
            {"id": x["id"], "name": x["name"], "size": x.get("size") or 0,
             "is_dir": bool(x.get("is_dir"))} for x in items]})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})


@app.route("/api/cloud/<key>/mkdir", methods=["POST"])
def api_cloud_mkdir(key):
    """在某云盘当前目录下新建一个文件夹（文件浏览器里的“新建”按钮用）。

    入参 {"parent_id": "<目录 id>", "name": "<文件夹名>"}，parent_id 为空
    时用该盘根目录。成功返回 {"ok": True, "id": "<新目录 id>"}。

    各盘驱动的建目录方法名不统一，按 make_dir / _mkdir / ensure_dir
    的顺序取第一个有的调；三个都没有的盘返回干净的 JSON 错误，不抛
    traceback。九盘现状：quark / 139 / 189 / 阿里 / 光鸭 / 123 / 联通
    有 make_dir 或 _mkdir，百度 / 115 走 ensure_dir。
    """
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    data = request.get_json(silent=True) or {}
    parent_id = data.get("parent_id") or root_id(key)
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify({"ok": False, "message": "文件夹名不能为空"})
    if "/" in name or "\\" in name:
        return jsonify({"ok": False, "message": "文件夹名不能包含 / 或 \\"})
    try:
        client = make_client(key, store)
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})
    try:
        if hasattr(client, "make_dir"):
            nid = client.make_dir(parent_id, name)
        elif hasattr(client, "_mkdir"):
            nid = client._mkdir(parent_id, name)
        elif hasattr(client, "ensure_dir"):
            nid = client.ensure_dir(name, parent_id)
        else:
            return jsonify({"ok": False,
                            "message": f"{CLOUDS[key]['name']}不支持新建文件夹"})
        return jsonify({"ok": True, "id": str(nid or "")})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})


@app.route("/api/cloud/<key>/delete", methods=["POST"])
def api_cloud_delete(key):
    """删除某云盘上选中的文件（文件浏览器里的“删除”按钮用）。

    入参 {"ids": ["<file_id>", ...]}。逐个调各盘驱动的 delete_file；
    驱动没有 delete_file 时退到 delete / delete_files。返回删掉的数量
    和失败的文件 id（附原因），前端按结果刷新列表。
    """
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    ids = (request.get_json(silent=True) or {}).get("ids") or []
    if not ids:
        return jsonify({"ok": False, "message": "没有要删除的文件"})
    try:
        client = make_client(key, store)
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})
    deleted, failed = [], []
    for fid in ids:
        try:
            if hasattr(client, "delete_file"):
                client.delete_file(fid)
            elif hasattr(client, "delete"):
                client.delete(fid)
            elif hasattr(client, "delete_files"):
                client.delete_files(file_ids=[fid])
            else:
                raise RuntimeError("该云盘驱动没有删除方法")
            deleted.append(fid)
        except Exception as e:
            failed.append({"id": fid, "error": str(e)[:200]})
    return jsonify({"ok": True, "deleted": len(deleted),
                    "failed": failed, "deleted_ids": deleted})


@app.route("/api/cloud/<key>/check", methods=["POST"])
def api_cloud_check(key):
    """真机自检：用用户填的凭据验证某云盘登录。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    try:
        client = make_client(key, store)
        return jsonify(client.check_login())
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})


# ---------------------------------------------------------------------------
# 扫码登录 / 短信验证码登录（2026-12-03 新增）
# ---------------------------------------------------------------------------
# 登录会话只放服务端内存（dict），不进 store、不落盘；只有成功后换到的
# 凭据才写 store（与粘贴流完全相同的 key）。会话里含 requests.Session
# 等不可序列化对象，服务重启即失效——用户重新扫码/发码即可。
_LOGIN_SESSIONS = {}
_LOGIN_LOCK = threading.Lock()
_LOGIN_TTL = 900  # 秒；超过该时间未完成的登录会话直接丢弃


def _login_prune():
    now = time.time()
    with _LOGIN_LOCK:
        dead = [sid for sid, s in _LOGIN_SESSIONS.items()
                if now - s.get("created", 0) > _LOGIN_TTL]
        for sid in dead:
            s = _LOGIN_SESSIONS.pop(sid, None)
    for sid in dead:
        _login_call_drop(s)


def _login_call_drop(s):
    """会话丢弃时的清理回调（浏览器登录用来关浏览器、防进程泄漏）。
    只在丢弃时调一次；回调本身的异常一律吞掉。"""
    if not s:
        return
    fn = s.get("on_drop")
    if callable(fn):
        try:
            fn(s.get("state"))
        except Exception:
            pass


def _login_new_session(key, kind, state, on_drop=None):
    import uuid
    _login_prune()
    sid = uuid.uuid4().hex
    with _LOGIN_LOCK:
        _LOGIN_SESSIONS[sid] = {"key": key, "kind": kind, "state": state,
                                "created": time.time(),
                                "on_drop": on_drop,
                                # 扫码轮询锁：同一会话一次只跑一个轮询，防止
                                # 多个轮询同时用同一个 requests.Session 抢确认事件。
                                "poll_lock": threading.Lock()}
    return sid


def _login_get_session(sid, key, kind):
    _login_prune()
    with _LOGIN_LOCK:
        s = _LOGIN_SESSIONS.get(sid or "")
    if not s or s.get("key") != key or s.get("kind") != kind:
        return None
    return s


def _login_drop_session(sid):
    with _LOGIN_LOCK:
        s = _LOGIN_SESSIONS.pop(sid or "", None)
    _login_call_drop(s)


def _login_save_credentials(key, credentials):
    """保存扫码/短信登录换到的凭据，再用现有 check_login() 验证一次。

    返回 check_login() 的结果。验证不过时凭据已保存（与粘贴流行为一致——
    粘贴也只保存不验证），但返回失败信息，让前端提示用户重新登录。
    """
    for k, v in (credentials or {}).items():
        if v:
            store.set_setting(k, v)
    try:
        client = make_client(key, store)
        return client.check_login()
    except Exception as e:
        return {"ok": False, "message": str(e)}


def _login_confirmed(key, sid, res):
    """处理一次 confirmed 结果：保存凭据 + 自检，返回给前端的 JSON。"""
    check = _login_save_credentials(key, res.get("credentials") or {})
    _login_drop_session(sid)
    if check.get("ok"):
        return jsonify({"ok": True, "status": "confirmed",
                        "message": res.get("message") or "登录成功"})
    return jsonify({"ok": False, "status": "failed",
                    "message": "凭据已保存，但自检未通过：%s"
                               % check.get("message", "")})


def _qr_start(key):
    """按云盘分发到各 cloud 模块的 start_qr_login()。"""
    if key == "quark":
        from .cloud.quark import start_qr_login
        return start_qr_login()
    if key == "baidu":
        from .cloud.baidu import start_qr_login
        return start_qr_login()
    if key == "aliyun":
        from .cloud.aliyun import start_qr_login
        return start_qr_login()
    if key == "tianyi189":
        from .cloud.tianyi189 import start_qr_login
        return start_qr_login()
    if key == "pan115":
        from .cloud.pan115 import start_qr_login
        return start_qr_login()
    if key == "pan123":
        from .cloud.pan123 import start_qr_login
        return start_qr_login(
            loginuuid_file=os.path.join(VAR_DIR, "qr123_loginuuid.txt"))
    raise ValueError(f"不支持扫码登录：{cloud_name(key)}")


def _qr_poll(key, state):
    if key == "quark":
        from .cloud.quark import poll_qr_login
        return poll_qr_login(state)
    if key == "baidu":
        from .cloud.baidu import poll_qr_login
        return poll_qr_login(state)
    if key == "aliyun":
        from .cloud.aliyun import poll_qr_login
        return poll_qr_login(state)
    if key == "tianyi189":
        from .cloud.tianyi189 import poll_qr_login
        return poll_qr_login(state)
    if key == "pan115":
        from .cloud.pan115 import poll_qr_login
        return poll_qr_login(state)
    if key == "pan123":
        from .cloud.pan123 import poll_qr_login
        return poll_qr_login(state)
    raise ValueError(f"不支持扫码登录：{cloud_name(key)}")


def _sms_start(key, phone):
    """短信登录初始化：光鸭 = 初始化 + 发码；189 = 只初始化（发码另调）。"""
    if key == "guangya":
        from .cloud.guangya import start_sms_login
        return start_sms_login(phone)
    if key == "tianyi189":
        from .cloud.tianyi189 import start_sms_login
        return start_sms_login()
    raise ValueError(f"不支持验证码登录：{cloud_name(key)}")


def _sms_send(key, state, phone, captcha):
    if key == "tianyi189":
        from .cloud.tianyi189 import send_sms_code
        return send_sms_code(state, phone, captcha)
    if key == "guangya":
        # 光鸭 start 时已发码；再次调用即重发（新会话替换旧会话内容）
        from .cloud.guangya import start_sms_login
        new_state = start_sms_login(phone)
        state.clear()
        state.update(new_state)
        return {"sent": True, "needs_captcha": False,
                "message": "验证码已重新发送（60 秒内不要重发）"}
    raise ValueError(f"不支持验证码登录：{cloud_name(key)}")


def _sms_verify(key, state, code, captcha):
    if key == "guangya":
        from .cloud.guangya import verify_sms_code
        return verify_sms_code(state, code)
    if key == "tianyi189":
        from .cloud.tianyi189 import verify_sms_code
        return verify_sms_code(state, code, captcha)
    raise ValueError(f"不支持验证码登录：{cloud_name(key)}")


@app.route("/api/cloud/<key>/qr/start", methods=["POST"])
def api_cloud_qr_start(key):
    """扫码登录：取二维码。content 型返回 SVG 字符串，image 型走 /qr/image。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    login = CLOUDS[key].get("login") or {}
    if not login.get("qr"):
        return jsonify({"ok": False,
                        "message": login.get("qr_note") or "该盘暂无扫码登录"})
    try:
        state = _qr_start(key)
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})
    sid = _login_new_session(key, "qr", state)
    out = {"ok": True, "session": sid, "qr_kind": state.get("qr_kind"),
           "expires_in": state.get("expires_in") or 180}
    if state.get("qr_kind") == "content" and state.get("qr_content"):
        try:
            out["qr_svg"] = qr_svg(state["qr_content"])
        except Exception as e:
            return jsonify({"ok": False, "message": f"二维码渲染失败：{e}"})
    elif state.get("qr_kind") == "image":
        if state.get("qr_image"):
            out["qr_image"] = True  # 前端走 /qr/image 取图
        elif state.get("qr_image_url"):
            out["qr_image_url"] = state["qr_image_url"]
        else:
            return jsonify({"ok": False, "message": "二维码图片获取失败，请刷新重试"})
    else:
        return jsonify({"ok": False, "message": "二维码获取失败（未返回内容）"})
    return jsonify(out)


def _sniff_image_type(data, default="image/png"):
    """按文件头识别图片类型（189 的 image.do 曾出现头写 jpeg、内容是 PNG）。"""
    if not data:
        return default
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return default


@app.route("/api/cloud/<key>/qr/image")
def api_cloud_qr_image(key):
    """扫码登录：取二维码图片字节（189/百度；服务端代拉，不暴露给浏览器）。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    s = _login_get_session(request.args.get("session"), key, "qr")
    if not s:
        return jsonify({"ok": False, "message": "扫码会话已过期，请重新获取二维码"}), 404
    img = s["state"].get("qr_image")
    if not img:
        return jsonify({"ok": False, "message": "二维码图片不存在"}), 404
    return Response(img, mimetype=_sniff_image_type(
        img, s["state"].get("qr_image_type") or "image/png"))


@app.route("/api/cloud/<key>/qr/poll", methods=["POST"])
def api_cloud_qr_poll(key):
    """扫码登录：轮询一次。confirmed 时保存凭据并自检。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    d = request.get_json(silent=True) or {}
    sid = d.get("session") or ""
    s = _login_get_session(sid, key, "qr")
    if not s:
        return jsonify({"ok": False, "status": "expired",
                        "message": "扫码会话已过期，请重新获取二维码"})
    lock = s.get("poll_lock")
    if lock is not None and not lock.acquire(blocking=False):
        # 已有一个轮询在跑（旧版前端每 2 秒发一个会堆起来）：直接回 waiting，
        # 不让两个轮询同时用同一个 requests.Session 抢确认事件。
        return jsonify({"ok": True, "status": "waiting",
                        "message": "等待扫码…"})
    try:
        res = _qr_poll(key, s["state"])
    except Exception as e:
        return jsonify({"ok": False, "status": "waiting",
                        "message": f"轮询异常，继续等待：{e}"})
    finally:
        if lock is not None:
            try:
                lock.release()
            except Exception:
                pass
    status = res.get("status")
    # 记一行日志（不含任何凭据），下次再失败直接看日志就知道卡在哪一步。
    try:
        msg = res.get("message") or ""
        if status != "waiting" or "网络错误" in msg or "无法解析" in msg:
            store.log(f"[qr] {CLOUDS[key]['name']}扫码轮询：{status}：{msg}",
                      "info" if status == "confirmed" else "warning")
    except Exception:
        pass
    if status == "confirmed" and res.get("credentials"):
        return _login_confirmed(key, sid, res)
    return jsonify({"ok": status in ("waiting", "scanned"), "status": status,
                    "message": res.get("message") or ""})


# ---------------------------------------------------------------------------
# 139 浏览器登录（2026-12-08 新增，替代已下线的扫码登录；2026-12-08 晚改
#   为 Windows 版 pywebview：另开一个“139 登录”窗口（Edge WebView2），
#   用户在里面扫码登录；二维码直接在那个窗口里显示，控制台不截二维码图。
#   confirmed 时与扫码流一样：保存凭据 + 自检。会话丢弃（过期/失败/
#   取消）时关登录窗口。
# ---------------------------------------------------------------------------
def _browser139_on_drop(state):
    try:
        from .cloud.mobile139 import stop_browser_login
        stop_browser_login(state)
    except Exception:
        pass


@app.route("/api/cloud/mobile139/browser/start", methods=["POST"])
def api_cloud_mobile139_browser_start():
    """139 浏览器登录：开 pywebview 登录窗口（139 官方登录页），返回会话。"""
    try:
        from .cloud.mobile139 import start_browser_login
        state = start_browser_login()
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})
    sid = _login_new_session("mobile139", "browser", state,
                             on_drop=_browser139_on_drop)
    return jsonify({"ok": True, "session": sid,
                    "expires_in": 300})


@app.route("/api/cloud/mobile139/browser/poll", methods=["POST"])
def api_cloud_mobile139_browser_poll():
    """139 浏览器登录：轮询一次。confirmed 时保存凭据并自检。"""
    d = request.get_json(silent=True) or {}
    sid = d.get("session") or ""
    s = _login_get_session(sid, "mobile139", "browser")
    if not s:
        return jsonify({"ok": False, "status": "expired",
                        "message": "浏览器登录会话已过期，请重新点浏览器登录"})
    lock = s.get("poll_lock")
    if lock is not None and not lock.acquire(blocking=False):
        return jsonify({"ok": True, "status": "waiting",
                        "message": "等待扫码…"})
    try:
        from .cloud.mobile139 import poll_browser_login
        res = poll_browser_login(s["state"])
    except Exception as e:
        return jsonify({"ok": False, "status": "waiting",
                        "message": f"轮询异常，继续等待：{e}"})
    finally:
        if lock is not None:
            try:
                lock.release()
            except Exception:
                pass
    status = res.get("status")
    if status == "confirmed" and res.get("credentials"):
        _browser139_on_drop(s["state"])
        return _login_confirmed("mobile139", sid, res)
    if status in ("failed", "expired"):
        _login_drop_session(sid)
    return jsonify({"ok": status in ("waiting", "scanned"), "status": status,
                    "message": res.get("message") or ""})


@app.route("/api/cloud/mobile139/browser/stop", methods=["POST"])
def api_cloud_mobile139_browser_stop():
    """139 浏览器登录：用户取消，关登录窗口、丢会话。"""
    d = request.get_json(silent=True) or {}
    sid = d.get("session") or ""
    s = _login_get_session(sid, "mobile139", "browser")
    if s:
        _login_drop_session(sid)
    return jsonify({"ok": True})

@app.route("/api/cloud/<key>/sms/start", methods=["POST"])
def api_cloud_sms_start(key):
    """短信登录：初始化会话。光鸭同时完成发码；189 只初始化，发码另调。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    login = CLOUDS[key].get("login") or {}
    if not login.get("sms"):
        return jsonify({"ok": False,
                        "message": login.get("sms_note") or "该盘暂无验证码登录"})
    d = request.get_json(silent=True) or {}
    try:
        state = _sms_start(key, (d.get("phone") or "").strip())
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})
    sid = _login_new_session(key, "sms", state)
    if key == "guangya":
        return jsonify({"ok": True, "session": sid, "sent": True,
                        "message": "验证码已发送"})
    return jsonify({"ok": True, "session": sid, "sent": False,
                    "message": "已初始化，请点「发送验证码」"})


@app.route("/api/cloud/<key>/sms/send", methods=["POST"])
def api_cloud_sms_send(key):
    """短信登录：发送验证码（189：先查是否要图形验证码；光鸭：重发）。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    d = request.get_json(silent=True) or {}
    s = _login_get_session(d.get("session"), key, "sms")
    if not s:
        return jsonify({"ok": False, "message": "短信会话已过期，请重新点「发送验证码」"})
    try:
        res = _sms_send(key, s["state"], (d.get("phone") or "").strip(),
                        (d.get("captcha") or "").strip())
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})
    out = {"ok": bool(res.get("sent")), "sent": bool(res.get("sent")),
           "needs_captcha": bool(res.get("needs_captcha")),
           "message": res.get("message") or ""}
    return jsonify(out)


@app.route("/api/cloud/<key>/sms/captcha")
def api_cloud_sms_captcha(key):
    """短信登录：取图形验证码图片字节（189；refresh=1 强制重拉一张）。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    s = _login_get_session(request.args.get("session"), key, "sms")
    if not s:
        return jsonify({"ok": False, "message": "短信会话已过期，请重新点「发送验证码」"}), 404
    state = s["state"]
    if request.args.get("refresh") or not state.get("captcha_image"):
        try:
            from .cloud.tianyi189 import get_sms_captcha
            get_sms_captcha(state)
        except Exception as e:
            return jsonify({"ok": False, "message": str(e)}), 400
    img = state.get("captcha_image")
    if not img:
        return jsonify({"ok": False, "message": "图形验证码不存在"}), 404
    return Response(img, mimetype=_sniff_image_type(
        img, state.get("captcha_image_type") or "image/jpeg"))


@app.route("/api/cloud/<key>/sms/verify", methods=["POST"])
def api_cloud_sms_verify(key):
    """短信登录：用验证码登录。成功时保存凭据并自检。"""
    if key not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的云盘：{key}"}), 404
    d = request.get_json(silent=True) or {}
    sid = d.get("session") or ""
    s = _login_get_session(sid, key, "sms")
    if not s:
        return jsonify({"ok": False, "status": "failed",
                        "message": "短信会话已过期，请重新点「发送验证码」"})
    try:
        res = _sms_verify(key, s["state"], (d.get("code") or "").strip(),
                          (d.get("captcha") or "").strip())
    except Exception as e:
        return jsonify({"ok": False, "status": "failed",
                        "message": f"验证失败：{e}"})
    status = res.get("status")
    if status == "confirmed" and res.get("credentials"):
        return _login_confirmed(key, sid, res)
    return jsonify({"ok": False, "status": status or "failed",
                    "message": res.get("message") or ""})


# ---------------------------------------------------------------------------
# 凭据自动刷新（后台线程，2026-12-03 用户令：账号太多，手动重抓 Cookie
# 太费时间）。令牌类强制走各驱动已有刷新路径换新；Cookie 类做轻量保活，
# 服务端回传新 Cookie 时合并回写。彻底失效的盘只在状态里标明，需重登。
# ---------------------------------------------------------------------------
AUTO_REFRESH_INTERVALS = (3, 6, 12, 24)
AUTO_REFRESH_DEFAULT_HOURS = 6
# 首轮延迟（秒）：服务启动后 5 分钟跑第一次。测试可用环境变量改短，
# 如 AUTO_REFRESH_FIRST_DELAY_SEC=5；生产默认 300。
try:
    _AUTO_REFRESH_FIRST_DELAY = max(
        0, int(os.environ.get("AUTO_REFRESH_FIRST_DELAY_SEC") or 300))
except (TypeError, ValueError):
    _AUTO_REFRESH_FIRST_DELAY = 300
_AUTO_REFRESH_LOCK = threading.Lock()  # 防重入：同一时间只跑一轮


def _auto_refresh_interval_hours():
    """读设置里的刷新间隔（小时），非法值回落默认 6 小时。"""
    try:
        h = int(store.get_setting("auto_refresh_interval_hours", "") or 0)
    except (TypeError, ValueError):
        h = 0
    return h if h in AUTO_REFRESH_INTERVALS else AUTO_REFRESH_DEFAULT_HOURS


def _auto_refresh_configured(key):
    """该云盘是否配了凭据（任一 config 字段非空即算配了）。"""
    for fkey, _label, _ph, _secret in CLOUDS[key]["config_fields"]:
        if store.get_setting(fkey, ""):
            return True
    return False


def _auto_refresh_one(key):
    """刷新单个云盘，返回 {"ok", "changed", "message"}，绝不抛异常。

    有 refresh_credentials() 的走它；没有的退化为 check_login()，
    并记「仅校验，未刷新」。
    """
    try:
        client = make_client(key, store)
    except Exception as e:
        return {"ok": False, "changed": False,
                "message": f"创建客户端失败：{e}"}
    try:
        refresh = getattr(client, "refresh_credentials", None)
        if callable(refresh):
            res = refresh() or {}
            return {"ok": bool(res.get("ok")),
                    "changed": bool(res.get("changed")),
                    "message": str(res.get("message") or "")}
        chk = client.check_login()
        return {"ok": bool(chk.get("ok")), "changed": False,
                "message": "仅校验，未刷新（该盘驱动无 refresh_credentials）"}
    except Exception as e:
        return {"ok": False, "changed": False, "message": f"刷新异常：{e}"}


def auto_refresh_run_once():
    """跑一轮全部云盘的凭据刷新；同一时间只跑一轮，重复触发直接跳过。

    返回 True 表示本轮实际执行，False 表示已有轮次在跑。
    每轮结果写 store 设置 auto_refresh_last_run / auto_refresh_status，
    并写一行 [auto-refresh] 日志。
    """
    if not _AUTO_REFRESH_LOCK.acquire(blocking=False):
        return False
    try:
        now = datetime.now().isoformat(timespec="seconds")
        results = {}
        for key in CLOUD_ORDER:
            if key not in CLOUDS:
                continue
            if not _auto_refresh_configured(key):
                results[key] = {"ok": None, "changed": False,
                                "message": "未配置凭据", "at": now}
                continue
            res = _auto_refresh_one(key)
            res["at"] = now
            results[key] = res
        store.set_setting("auto_refresh_last_run", now)
        store.set_setting("auto_refresh_status",
                          json.dumps(results, ensure_ascii=False))
        ok_n = sum(1 for r in results.values() if r.get("ok") is True)
        ch_n = sum(1 for r in results.values() if r.get("changed"))
        fails = [CLOUDS[k]["name"] for k, r in results.items()
                 if r.get("ok") is False]
        msg = (f"[auto-refresh] 本轮完成：{ok_n}/{len(results)} 盘正常，"
               f"{ch_n} 盘凭据已换新")
        if fails:
            msg += f"，失败：{'、'.join(fails)}（需重新登录）"
        store.log(msg, "info" if not fails else "warning")
        return True
    finally:
        _AUTO_REFRESH_LOCK.release()


def _auto_refresh_loop():
    """后台线程：启动后 5 分钟跑第一次，之后按间隔跑，单盘失败不影响其他盘。"""
    time.sleep(_AUTO_REFRESH_FIRST_DELAY)
    while True:
        try:
            auto_refresh_run_once()
        except Exception as e:
            try:
                store.log(f"[auto-refresh] 轮次异常：{e}", "error")
            except Exception:
                pass
        try:
            hours = _auto_refresh_interval_hours()
        except Exception:
            hours = AUTO_REFRESH_DEFAULT_HOURS
        time.sleep(hours * 3600)


def auto_refresh_start():
    threading.Thread(target=_auto_refresh_loop, daemon=True).start()


@app.route("/api/auto-refresh/status")
def api_auto_refresh_status():
    """凭据自动刷新状态：间隔、上次运行时间、各盘上次结果。"""
    try:
        status = json.loads(store.get_setting("auto_refresh_status", "")
                            or "{}")
        if not isinstance(status, dict):
            status = {}
    except Exception:
        status = {}
    return jsonify({"ok": True,
                    "interval_hours": _auto_refresh_interval_hours(),
                    "last_run": store.get_setting("auto_refresh_last_run", ""),
                    "running": bool(_AUTO_REFRESH_LOCK.locked()),
                    "results": status})


@app.route("/api/auto-refresh/run", methods=["POST"])
def api_auto_refresh_run():
    """后台触发一轮凭据刷新，立即返回已启动，不阻塞等结果。

    可选 JSON {"interval": 3/6/12/24}：保存刷新间隔（前端下拉框改动时调）。
    """
    d = request.get_json(silent=True) or {}
    if "interval" in d:
        try:
            h = int(d.get("interval") or 0)
        except (TypeError, ValueError):
            h = 0
        if h in AUTO_REFRESH_INTERVALS:
            store.set_setting("auto_refresh_interval_hours", str(h))
    if _AUTO_REFRESH_LOCK.locked():
        return jsonify({"ok": True, "message": "已有刷新在进行中，请稍后查看结果",
                        "interval_hours": _auto_refresh_interval_hours()})
    threading.Thread(target=auto_refresh_run_once, daemon=True).start()
    return jsonify({"ok": True, "message": "已启动一轮凭据刷新，稍后查看结果",
                    "interval_hours": _auto_refresh_interval_hours()})


# ---------------------------------------------------------------------------
# 传输任务（进度 / 取消 / 批量取消）
# ---------------------------------------------------------------------------
class UploadJob:
    """单个传输任务的状态（任意源云盘 → 任意目标云盘）。"""

    STAGE_TO_STATE = {
        "hash": "hashing", "create": "uploading", "put": "uploading",
        "upload": "uploading", "complete": "uploading",
    }

    def __init__(self, name: str, size: int, remote_folder: str,
                 path: str = "", remote_name: str = "", kind: str = "transfer",
                 src_cloud: str = "", tgt_cloud: str = "", src_fid: str = "",
                 target_id: str = "", delete_after: bool = True,
                 rel_dir: str = "", share: dict = None):
        # share: 分享直传任务的分享上下文
        #   {pwd_id, passcode, stoken, fid_token, share_url}
        #   有它表示源是分享链接（不是自己盘里的文件）：不删源、不记 moved，
        #   重试/重启恢复时凭 pwd_id + passcode 重新换 stoken。
        self.share = dict(share) if isinstance(share, dict) else None
        self.id = f"{int(time.time() * 1000)}-{next(_job_seq)}"
        self.kind = kind
        self.name = name
        self.path = path
        self.size = size
        self.sent = 0
        self.remote_folder = remote_folder
        self.remote_name = remote_name
        self.state = "pending"
        self.message = ""
        self.started_at = int(time.time())
        self.finished_at = 0
        self.cancelled = False
        self.paused = False
        self._resume_state = "uploading"
        self.resume = None          # 断点续传状态（驱动自定义 dict，落盘保留）
        self.resumed_from = 0       # 本次任务从第几字节续起的（0 = 从头）
        self.fell_back = False      # 续传会话失效过、已改为从头重传
        self.on_done = None
        self.attempts = 0
        self._samples = []
        self.src_cloud = src_cloud
        self.tgt_cloud = tgt_cloud
        self.src_fid = src_fid
        self.target_id = target_id
        self.delete_after = bool(delete_after)
        self.rel_dir = rel_dir

    def update(self, sent: int, total: int, stage: str = ""):
        if total:
            self.size = total
        self.sent = max(self.sent, sent) if stage != "put" else sent
        st = self.STAGE_TO_STATE.get(stage or "")
        if st and self.state not in ("done", "failed", "fast", "cancelled", "paused"):
            self.state = st
        now = time.time()
        self._samples.append((now, self.sent))
        if len(self._samples) > 12:
            self._samples.pop(0)

    def speed(self) -> float:
        """近 30 秒的平均速度（只取最近的采样点，避免大文件初期显示 0）。"""
        if len(self._samples) < 2:
            return 0.0
        now = time.time()
        pts = [(t, s) for t, s in self._samples if now - t <= 30]
        if len(pts) < 2:
            pts = self._samples[-2:]
        (t0, s0), (t1, s1) = pts[0], pts[-1]
        dt = t1 - t0
        return max(0.0, (s1 - s0) / dt) if dt > 0 else 0.0

    def eta(self) -> int:
        sp = self.speed()
        if sp <= 0 or not self.size or self.state != "uploading":
            return 0
        return int(max(0, self.size - self.sent) / sp)

    def pause(self) -> bool:
        """暂停：后台线程会在下一个分片边界停住，已传进度保留。"""
        if self.cancelled or self.state not in ACTIVE_STATES or self.state == "paused":
            return False
        self._resume_state = self.state
        self.paused = True
        self.state = "paused"
        self.message = "已暂停，点「继续」接着传"
        self._samples.clear()
        return True

    def unpause(self) -> bool:
        if self.state != "paused":
            return False
        self.paused = False
        self.state = self._resume_state or "uploading"
        self.message = "继续传输…"
        return True

    def to_dict(self):
        if self.state in ("done", "fast"):
            pct = 100
        elif self.size:
            pct = round(self.sent * 100.0 / self.size, 1)
        else:
            pct = 0
        return {
            "id": self.id, "kind": self.kind, "name": self.name,
            "size": self.size, "sent": self.sent, "percent": min(pct, 100),
            "state": self.state, "message": self.message,
            "speed": round(self.speed(), 1), "eta": self.eta(),
            "remote_folder": self.remote_folder, "remote_name": self.remote_name,
            "started_at": self.started_at, "finished_at": self.finished_at,
            "src_cloud": self.src_cloud, "tgt_cloud": self.tgt_cloud,
            "src_cloud_name": cloud_name(self.src_cloud),
            "tgt_cloud_name": cloud_name(self.tgt_cloud),
            "paused": bool(self.paused),
            "resumed": bool(self.resume),
            "resumed_from": int(self.resumed_from or 0),
            # 分享直传标记（不含提取码，只给前端展示用）
            "share": bool(self.share),
            "share_url": (self.share or {}).get("share_url") or "",
        }

    def to_store(self):
        d = self.to_dict()
        d.update({"path": self.path, "resume": self.resume,
                  "attempts": self.attempts, "src_fid": self.src_fid,
                  "target_id": self.target_id,
                  "delete_after": self.delete_after,
                  "rel_dir": self.rel_dir,
                  "share": self.share})
        return d

    @classmethod
    def from_store(cls, d):
        j = cls(d.get("name") or "", int(d.get("size") or 0),
                d.get("remote_folder") or "", d.get("path") or "",
                d.get("remote_name") or "", d.get("kind") or "transfer",
                d.get("src_cloud") or "", d.get("tgt_cloud") or "",
                d.get("src_fid") or "", d.get("target_id") or "",
                d.get("delete_after", True), d.get("rel_dir") or "",
                d.get("share") if isinstance(d.get("share"), dict) else None)
        j.id = d.get("id") or j.id
        j.sent = int(d.get("sent") or 0)
        j.state = d.get("state") or "pending"
        j.message = d.get("message") or ""
        j.started_at = int(d.get("started_at") or 0)
        j.finished_at = int(d.get("finished_at") or 0)
        j.attempts = int(d.get("attempts") or 0)
        j.resume = d.get("resume") if isinstance(d.get("resume"), dict) else None
        j.resumed_from = int(d.get("resumed_from") or 0)
        if j.resume and not j.resumed_from:
            j.resumed_from = int(j.resume.get("sent") or 0)
        return j


_upload_jobs = {}
_job_seq = iter(range(1, 10 ** 9))
_job_lock = threading.Lock()
_upload_sem = threading.Semaphore(3)
_upload_sem_n = 3
_upload_sem_lock = threading.Lock()


def _acquire_upload_slot():
    """按当前并行数取一个上传名额，返回取到的信号量（释放时还给同一个）。"""
    global _upload_sem, _upload_sem_n
    try:
        n = int(route_sync.config().get("parallel") or 3)
    except Exception:
        n = 3
    n = max(1, min(n, 8))
    with _upload_sem_lock:
        if n != _upload_sem_n:
            _upload_sem = threading.Semaphore(n)
            _upload_sem_n = n
        sem = _upload_sem
    sem.acquire()
    return sem


ACTIVE_STATES = ("pending", "hashing", "uploading", "create", "put", "complete",
                 "paused")


def _friendly_error(e) -> str:
    return str(e)


def _fire_done(job, ok: bool, message: str):
    cb = getattr(job, "on_done", None)
    if cb:
        try:
            cb(ok, message)
        except Exception as e:
            try:
                store.log(f"任务回调异常：{e}", "error")
            except Exception:
                pass
        job.on_done = None


def _save_jobs():
    with _job_lock:
        items = sorted(list(_upload_jobs.values()),
                       key=lambda x: x.started_at, reverse=True)[:300]
    payload = []
    for j in items:
        try:
            payload.append(j.to_store())
        except Exception:
            continue
    try:
        os.makedirs(os.path.dirname(JOBS_FILE), exist_ok=True)
        tmp = JOBS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)
        os.replace(tmp, JOBS_FILE)
    except Exception as e:
        try:
            store.log(f"传输任务持久化失败：{e}", "error")
        except Exception:
            pass


# 续传断点：驱动每传完一片就回传一次状态。落盘不能跟着分片走（一片一写
# JSON 会把磁盘打满），这里只置脏标记，由后台线程每 3 秒合并写一次；
# 进程被强杀最多丢最近 3 秒的分片记录（重传这几片，不影响整体续传）。
_CK_DIRTY = threading.Event()

def _fmt_size(n) -> str:
    try:
        v = float(n or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or unit == "TB":
            return f"{v:.1f}{unit}"
        v /= 1024
    return f"{v:.1f}TB"


def _ck_mark_dirty():
    _CK_DIRTY.set()


def _ck_saver_loop():
    while True:
        time.sleep(3)
        if _CK_DIRTY.is_set():
            _CK_DIRTY.clear()
            try:
                _save_jobs()
            except Exception:
                pass


def _load_jobs():
    try:
        with open(JOBS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except Exception:
        return []
    revive = []
    with _job_lock:
        for d in data if isinstance(data, list) else []:
            try:
                j = UploadJob.from_store(d)
            except Exception:
                continue
            if j.state in ACTIVE_STATES:
                # 上次没传完就被关掉/重启：带断点重新排队。resume 里存着
                # 目标盘的分片会话与已传分片，驱动会接着传而不是从 0 开始。
                had_ck = bool(j.resume and int(j.resume.get("sent") or 0) > 0)
                j.state = "failed"
                j.message = ("应用重启，任务已中断（已保留断点 %s，稍后续传）"
                             % _fmt_size(j.resume.get("sent") or 0)
                             if had_ck else "应用重启，任务已中断")
                j.finished_at = j.started_at
                if j.kind == "transfer" and j.src_fid and j.src_cloud and j.tgt_cloud:
                    revive.append(j)
            _upload_jobs[j.id] = j
    store.log(f"恢复了 {len(_upload_jobs)} 条历史传输任务", "info")
    return revive


def _revive_jobs(revive):
    """把上次中断的搬运任务重新排队（最多 20 个）。

    有断点的任务带 resume 一起提交：驱动按分片会话接着传，进度条从断点起，
    不会让几十 G 的任务重启一次就归零。
    """
    if not revive:
        return
    ok = resumed = 0
    for old in revive[:20]:
        with _job_lock:
            _upload_jobs.pop(old.id, None)
        ck = old.resume if isinstance(old.resume, dict) else None
        try:
            submit_transfer_job(src_cloud=old.src_cloud, fid=old.src_fid,
                                name=old.name, size=old.size,
                                tgt_cloud=old.tgt_cloud,
                                target=old.target_id or "",
                                delete_after=getattr(old, "delete_after", True),
                                rel_dir=getattr(old, "rel_dir", "") or "",
                                resume=ck,
                                share=getattr(old, "share", None))
            ok += 1
            if ck and int(ck.get("sent") or 0) > 0:
                resumed += 1
        except Exception as e:
            store.log(f"自动续传失败 {old.name}：{e}", "warning")
    if ok:
        if resumed:
            store.log(f"已自动重新排队 {ok} 个中断任务，其中 {resumed} 个"
                      "带断点续传（跳过已传分片）", "info")
        else:
            store.log(f"已自动重新排队 {ok} 个上次中断的搬运任务", "info")
        _save_jobs()


def _prune_jobs():
    with _job_lock:
        done = [(k, v) for k, v in _upload_jobs.items() if v.finished_at]
        if len(done) <= 300:
            return
        done.sort(key=lambda kv: kv[1].started_at, reverse=True)
        for k, _ in done[300:]:
            _upload_jobs.pop(k, None)


# ---------------------------------------------------------------------------
# 分享直传：源云盘分享链接 → 目标云盘（不经过源盘中转）
#
# 原理：分享链接里的文件不用先转存到自己网盘，直接拿分享凭证
# （pwd_id / stoken / share_fid_token）向源盘换下载直链，边下边传到
# 目标盘，数据只过内存。这样源盘空间再小也不卡脖子（用户夸克只有 10GB，
# 4K 剧一部 150GB+，先转存根本存不下）。
#
# 支持情况（2026-12-08）：
#   quark  ✅ 已实现（免转存取链，见 QuarkClient.share_download_url；
#          个别分享服务端仍强制先转存，会明确报错，不静默转存）
#   aliyun ✅ 已实现（匿名换 token + 递归列文件；匿名取链实测被拦
#          HTTP 410，失败时回退登录态取链——登录态回退未实测）
#   pan115 ✅ 已实现（snap 递归列文件 + proapi share downurl m115
#          取链；根列表示通，深层子目录曾列出为空、downurl 未实测）
#   pan123 ✅ 已实现（网页分享 get 接口 + 列表 DownloadUrl 取链；
#          未实测）
#   baidu  ✅ 已实现（verify 取 randsk + BDCLND 列文件 + download
#          取 dlink；verify 实测通，list/download 未实测——手头旧
#          链接全死）
#   mobile139 ✅ 已实现（getOutLinkInfoV6 登录态列文件 + coLst 自带
#          downloadURL 取链；未实测）
#   其余盘（tianyi189）❌ 未实现：客户端里根本没有分享接口，每盘的
#   分享协议都要单独调研 + 真机验证，不能凭空编一个。
# ---------------------------------------------------------------------------
SHARE_URL_DOMAINS = {
    "quark": ("pan.quark.cn", "drive.quark.cn"),
    "baidu": ("pan.baidu.com",),
    "aliyun": ("aliyundrive.com", "alipan.com", "www.alipan.com"),
    "pan115": ("115.com", "web.115.com"),
    "pan123": ("123pan.com", "123pan.cn", "www.123pan.com"),
    "tianyi189": ("cloud.189.cn",),
    "mobile139": ("yun.139.com", "139.com"),
}
# 已实现分享直传的源盘（其余的 detect 得出来，但提交时会明确拒绝）
SHARE_SUPPORTED = ("quark", "aliyun", "pan115", "pan123", "baidu",
                   "mobile139")
SHARE_UNSUPPORTED_REASON = {
    "tianyi189": "189 分享直传未实现：客户端没有分享接口（无分享 token/列表/取链方法），需单独调研 189 分享协议并真机验证",
}


def detect_share_cloud(share_url):
    """从分享链接域名识别源云盘。识别不出返回 None。"""
    low = (share_url or "").lower()
    for cloud, domains in SHARE_URL_DOMAINS.items():
        for d in domains:
            if d in low:
                return cloud
    return None


# ---------------------------------------------------------------------------
# 通用搬运任务：任意源云盘 → 任意目标云盘
# ---------------------------------------------------------------------------
def transfer_active_keys() -> set:
    """进行中任务的 (源云, 源文件 id, 目标云, 目标目录 id) 集合，供调度器跳过。"""
    out = set()
    with _job_lock:
        for j in _upload_jobs.values():
            if j.kind == "transfer" and j.state in ACTIVE_STATES and not j.cancelled:
                out.add((j.src_cloud, j.src_fid, j.tgt_cloud, j.target_id))
    return out


def _target_file_size(tgt_client, parent_id, fid, name):
    """目标盘里某文件的实际大小（字节）。

    先按上传返回的 fid 找，找不到再按文件名找。目标列表读不到时返回
    None（核对不通过、不定罪，上层按成功处理并记一条警告）。
    """
    try:
        items = tgt_client.list_all(parent_id) or []
    except Exception:
        return None
    for it in items:
        if str(it.get("id") or it.get("fid") or "") == str(fid):
            try:
                return int(it.get("size") or 0)
            except (TypeError, ValueError):
                return None
    for it in items:
        if (it.get("name") or "") == name and not it.get("is_dir"):
            try:
                return int(it.get("size") or 0)
            except (TypeError, ValueError):
                return None
    return None


def _delete_target_file(tgt_client, fid):
    """删目标盘上的文件（尽力而为：删不掉也不抛错，上层已按失败处理）。"""
    try:
        if hasattr(tgt_client, "delete_file"):
            tgt_client.delete_file(fid)
        elif hasattr(tgt_client, "delete"):
            tgt_client.delete(fid)
        elif hasattr(tgt_client, "delete_files"):
            tgt_client.delete_files(file_ids=[fid])
    except Exception:
        pass


def submit_transfer_job(src_cloud, fid, name, size, tgt_cloud, target="",
                        delete_after=True, rel_dir="", resume=None, share=None):
    """提交一个「源云盘文件 → 目标云盘」搬运任务。

    resume: 之前落盘的续传状态（重启/重试时带上），驱动据此跳过已传分片。
    share: 分享直传上下文 {pwd_id, passcode, stoken, fid_token, share_url}。
        有它时源是分享链接里的文件：源客户端换成 QuarkShareClient
        （免转存取链，不写源盘），强制不删源（分享里的东西删不掉也不该删）。
    """
    if src_cloud not in CLOUDS or tgt_cloud not in CLOUDS:
        raise ValueError(f"不支持的云盘组合：{src_cloud} → {tgt_cloud}")
    if src_cloud == tgt_cloud:
        raise ValueError("源和目标不能是同一个云盘")
    size = int(size)
    share = dict(share) if isinstance(share, dict) and share else None
    if share:
        if src_cloud not in SHARE_SUPPORTED:
            raise ValueError(SHARE_UNSUPPORTED_REASON.get(
                src_cloud, f"该网盘暂不支持分享直传：{src_cloud}"))
        # 分享直传强制不删源
        delete_after = False
        base_client = make_client(src_cloud, store)
        if src_cloud == "quark":
            src_client = QuarkShareClient(
                base_client, share.get("pwd_id") or "",
                share.get("stoken") or "",
                {str(fid): share.get("fid_token") or ""},
                passcode=share.get("passcode") or "")
        elif src_cloud == "aliyun":
            from .cloud.aliyun import AliyunShareClient
            src_client = AliyunShareClient(
                base_client, share.get("share_id") or "",
                share.get("share_token") or "",
                share.get("drive_ids") or {})
        elif src_cloud == "pan115":
            from .cloud.pan115 import Pan115ShareClient
            src_client = Pan115ShareClient(
                cookie=store.get_setting("pan115_cookie", "")
            ).set_share(share.get("share_code") or "",
                        share.get("receive_code") or "")
        elif src_cloud == "pan123":
            from .cloud.pan123 import Pan123ShareClient
            src_client = Pan123ShareClient(
                web_token=store.get_setting("pan123_web_token", "")
            ).set_share(share.get("share_key") or "",
                        share.get("share_pwd") or "")
        elif src_cloud == "baidu":
            from .cloud.baidu import BaiduShareClient
            src_client = BaiduShareClient().set_share(
                share.get("surl") or "", share.get("passcode") or "")
        elif src_cloud == "mobile139":
            from .cloud.mobile139 import Mobile139ShareClient
            src_client = Mobile139ShareClient(
                authorization=store.get_setting("mobile139_authorization", "")
            ).set_share(share.get("link_id") or "",
                        share.get("passcode") or "")
        else:  # pragma: no cover - SHARE_SUPPORTED 之外的盘前面已拦
            raise ValueError(f"该网盘暂不支持分享直传：{src_cloud}")
    else:
        src_client = make_client(src_cloud, store)
    tgt_client = make_client(tgt_cloud, store)
    with _job_lock:
        for j in _upload_jobs.values():
            if j.kind == "transfer" and j.src_cloud == src_cloud \
                    and j.src_fid == fid and j.tgt_cloud == tgt_cloud \
                    and j.target_id == (target or "") \
                    and j.state in ACTIVE_STATES and not j.cancelled:
                # 分享任务还要比对分享标识：不同分享里可能有同名同 fid 的文件
                if share:
                    old_share = getattr(j, "share", None) or {}
                    old_key = (old_share.get("share_key")
                               or old_share.get("pwd_id") or "")
                    new_key = (share.get("share_key")
                               or share.get("pwd_id") or "")
                    if old_key != new_key:
                        continue
                return j
    tgt_name = ""
    try:
        tgt_name = route_sync.config().get("target_name") or cloud_name(tgt_cloud)
    except Exception:
        tgt_name = cloud_name(tgt_cloud)
    job = UploadJob(name, size, tgt_name, kind="transfer",
                    src_cloud=src_cloud, tgt_cloud=tgt_cloud, src_fid=fid,
                    target_id=target or "", delete_after=delete_after,
                    rel_dir=rel_dir or "", share=share)
    if share:
        share_key = share.get("share_key") or share.get("pwd_id") or ""
        job.path = f"{src_cloud}_share:{share_key}:{fid}"
    else:
        job.path = f"{src_cloud}:{fid}"
    job.remote_folder = tgt_name
    if isinstance(resume, dict) and resume:
        job.resume = resume
        job.resumed_from = int(resume.get("sent") or 0)
        job.sent = job.resumed_from
        if job.resumed_from:
            job.message = f"断点续传：从已传 {_fmt_size(job.resumed_from)} 处接着传"
    with _job_lock:
        _upload_jobs[job.id] = job
    _save_jobs()
    threading.Thread(target=_run_transfer_job,
                     args=(job, src_client, tgt_client, fid, size,
                           target or "", bool(delete_after), rel_dir or ""),
                     daemon=True).start()
    return job


def _run_transfer_job(job, src_client, tgt_client, fid, size,
                      target, delete_after, rel_dir=""):
    """后台线程：源云盘文件 → 目标云盘（8MB 分片边下边传）→ 成功后删源。

    分片级断点：驱动每传完一片就调 checkpoint()，状态挂在 job.resume 上并
    由后台线程限流落盘。进程重启/任务失败后带这份状态重跑，已传分片跳过。
    """
    def progress(sent, total):
        job.update(sent, total, "upload")

    def on_stage(stage, message):
        if job.paused:
            return
        if stage == "hash":
            job.state = "hashing"
            job.message = message
        elif stage == "upload":
            job.state = "uploading"
            job.message = message

    def checkpoint(state, sent=None):
        """驱动回传断点：只更新内存快照 + 置脏标记，落盘交给后台线程。"""
        if not isinstance(state, dict) or job.cancelled:
            return
        snap = {}
        for k, v in state.items():
            if isinstance(v, list):
                snap[k] = list(v)
            elif isinstance(v, dict):
                snap[k] = dict(v)
            else:
                snap[k] = v
        if sent is not None:
            snap["sent"] = int(sent)
        job.resume = snap
        _ck_mark_dirty()

    def _should_stop():
        # 暂停：在分片边界阻塞当前传输线程，已传进度、分片会话都保留
        while job.paused and not job.cancelled:
            time.sleep(0.25)
        return job.cancelled

    src_name = cloud_name(job.src_cloud)
    tgt_name = cloud_name(job.tgt_cloud)
    sem = _acquire_upload_slot()
    source = None
    try:
        if job.cancelled:
            job.state = "cancelled"
            job.message = "已取消"
            return
        job.state = "hashing"
        if job.resume and job.resumed_from:
            job.message = (f"断点续传：{src_name}→{tgt_name}，从已传 "
                           f"{_fmt_size(job.resumed_from)} 处接着传")
        else:
            job.message = f"正在从{src_name}读取文件（不落硬盘）"

        upload_parent = target or root_id(job.tgt_cloud)
        if rel_dir:
            try:
                job.message = f"创建{tgt_name}目录 {rel_dir} …"
                upload_parent = tgt_client.ensure_dir(rel_dir, upload_parent) or upload_parent
            except Exception as e:
                job.state = "failed"
                job.message = f"创建{tgt_name}目录失败（{rel_dir}）：{e}"
                store.log(f"{src_name}→{tgt_name}失败 {job.name}：建目录 {rel_dir} 出错 {e}",
                          "error")
                _fire_done(job, False, job.message)
                return

        source = UrlStreamSource(src_client, fid, size, job.name)
        job.attempts = 1

        resume_state = job.resume
        try:
            result = tgt_client.upload_file(
                job.name, size, upload_parent, source,
                progress=progress, cancel=_should_stop,
                on_stage=on_stage,
                resume=resume_state, checkpoint=checkpoint)
        except ResumeExpired as e:
            # 上次的分片会话已过期（upload_id 失效/403）→ 清空断点整体重传一次
            if not resume_state:
                raise
            store.log(f"{src_name}→{tgt_name} {job.name}：续传会话失效"
                      f"（{e}），改为从头搬运", "warning")
            job.resume = None
            job.resumed_from = 0
            job.fell_back = True
            job.sent = 0
            job._samples.clear()
            job.message = f"续传会话已失效，改为从头搬运：{e}"
            source.close()
            source = UrlStreamSource(src_client, fid, size, job.name)
            result = tgt_client.upload_file(
                job.name, size, upload_parent, source,
                progress=progress, cancel=_should_stop,
                on_stage=on_stage,
                resume=None, checkpoint=checkpoint)

        # 分享直传安全校验（只对分享任务做，普通任务走老流程）：
        # 传完核对目标文件大小，必须与源一致。大小不符 = 传残了，删掉
        # 目标盘上的不完整文件再报失败，不让残文件冒充传完。
        # fast=True 是秒传命中（目标盘早有该文件），不校验。
        if job.share and not (result or {}).get("fast"):
            new_fid = str((result or {}).get("fid") or "")
            if new_fid:
                actual_size = _target_file_size(
                    tgt_client, upload_parent, new_fid, job.name)
                if actual_size is not None and actual_size != size:
                    _delete_target_file(tgt_client, new_fid)
                    raise ValueError(
                        f"大小不符，已删除不完整文件：目标 "
                        f"{_fmt_size(actual_size)}，源 {_fmt_size(size)}")
                if actual_size is None:
                    store.log(f"{src_name}→{tgt_name} {job.name}：传完未能核对"
                              "目标大小（目标列表读取失败），按成功处理", "warning")

        job.resume = None          # 传完就清断点，别让它跟着历史任务一直留着
        job.resumed_from = 0
        job.sent = size
        actual = (result or {}).get("name") or job.name
        if (result or {}).get("fast"):
            job.state = "fast"
            job.message = f"已搬运到{tgt_name}（秒传/已存在）"
        else:
            job.state = "done"
            job.message = f"已搬运到{tgt_name}"
        if actual != job.name:
            job.message += f"（实际文件名：{actual}）"
        if job.fell_back:
            job.message += "（续传会话曾失效，已从头重传）"

        if not job.share:
            # 分享直传不记 moved：分享里的文件没有“已搬走”这一说，
            # 记了反而会让调度器误判源文件状态
            store.cloud_mark_moved(job.src_cloud, fid, job.tgt_cloud,
                                   target, job.name, size, "done")
        if delete_after:
            ok, msg = route_sync.delete_source(
                job.src_cloud, fid, job.name, job.tgt_cloud, target,
                delete_after=True)
            job.message = (f"已搬运到{tgt_name}，{src_name}源文件已删除" if ok
                           else f"已搬运到{tgt_name}；删{src_name}源暂缓：{msg}")
        store.log(f"{src_name}→{tgt_name}完成：{job.name}", "info")
        _fire_done(job, True, job.message)
    except (StreamReadError, Exception) as e:
        if job.cancelled:
            job.state = "cancelled"
            job.message = "已取消"
        else:
            job.state = "failed"
            job.message = str(e)
            store.log(f"{src_name}→{tgt_name}失败 {job.name}：{e}", "error")
            route_sync.mark_failed(job.src_cloud, fid, job.tgt_cloud,
                                   job.message, target)
            _fire_done(job, False, job.message)
    finally:
        if source is not None:
            try:
                source.close()
            except Exception:
                pass
        job.finished_at = job.finished_at or int(time.time())
        sem.release()
        _save_jobs()


# ---------------------------------------------------------------------------
# 自动搬运路线 API
# ---------------------------------------------------------------------------
@app.route("/api/route/config", methods=["GET", "POST"])
def api_route_config():
    if request.method == "POST":
        d = request.get_json(silent=True) or {}
        return jsonify({"ok": True, "config": route_sync.save_config(d)})
    return jsonify({"ok": True, "config": route_sync.config()})


@app.route("/api/route/check", methods=["POST"])
def api_route_check():
    return jsonify(route_sync.self_check())


@app.route("/api/route/run", methods=["POST"])
def api_route_run():
    d = request.get_json(silent=True) or {}
    force = bool(d.get("force"))
    threading.Thread(target=route_sync.run_once,
                     args=(True, force), daemon=True).start()
    return jsonify({"ok": True, "message": "已开始在后台扫描并提交搬运"})


def _moved_items(limit):
    """已搬运记录：新表 cloud_moved + 旧表 wopan_moved/quark_moved（只读合并）。"""
    items = []
    for r in store.cloud_list_moved(limit):
        items.append({
            "src_cloud": r["src_cloud"], "fid": r["fid"],
            "tgt_cloud": r["tgt_cloud"], "target": r["target"],
            "name": r["name"], "size": r["size"], "state": r["state"],
            "moved_at": r["moved_at"], "error": r.get("error") or "",
            "src_cloud_name": cloud_name(r["src_cloud"]),
            "tgt_cloud_name": cloud_name(r["tgt_cloud"]),
        })
    if len(items) < limit:
        for r in store.wopan_list_moved(limit):
            items.append({
                "src_cloud": "quark", "fid": r["fid"],
                "tgt_cloud": "wopan", "target": r["target"],
                "name": r["name"], "size": r["size"], "state": r["state"],
                "moved_at": r["moved_at"], "error": r.get("error") or "",
                "src_cloud_name": "夸克网盘", "tgt_cloud_name": "联通云盘",
                "legacy": "wopan",
            })
    if len(items) < limit:
        for r in store.quark_list_moved(limit):
            items.append({
                "src_cloud": "quark", "fid": r["fid"],
                "tgt_cloud": "mobile139", "target": r["target"],
                "name": r["name"], "size": r["size"], "state": r["state"],
                "moved_at": r["moved_at"], "error": r.get("error") or "",
                "src_cloud_name": "夸克网盘", "tgt_cloud_name": "移动云盘 139",
                "legacy": "quark",
            })
    items.sort(key=lambda x: x["moved_at"], reverse=True)
    return items[:limit]


@app.route("/api/route/moved")
def api_route_moved():
    return jsonify({"ok": True, "items": _moved_items(
        int(request.args.get("limit") or 50))})


@app.route("/api/route/moved/delete", methods=["POST"])
def api_route_moved_delete():
    data = request.get_json(silent=True) or {}
    if data.get("all"):
        n = store.cloud_clear_moved()
        n += store.wopan_clear_moved()
        n += store.quark_clear_moved()
    else:
        keys = data.get("keys") or []
        new_keys, legacy_w, legacy_q = [], [], []
        for k in keys:
            if k.get("legacy") == "wopan":
                legacy_w.append(k)
            elif k.get("legacy") == "quark":
                legacy_q.append(k)
            else:
                new_keys.append(k)
        n = store.cloud_delete_moved(new_keys)
        n += store.wopan_delete_moved(legacy_w)
        n += store.quark_delete_moved(legacy_q)
    return jsonify({"ok": True, "deleted": int(n)})


# ---------------------------------------------------------------------------
# 传输列表 API
# ---------------------------------------------------------------------------
@app.route("/api/transfer/submit", methods=["POST"])
def api_transfer_submit():
    d = request.get_json(silent=True) or {}
    try:
        job = submit_transfer_job(
            src_cloud=d.get("src_cloud") or "quark",
            fid=str(d.get("fid") or ""),
            name=str(d.get("name") or ""),
            size=int(d.get("size") or 0),
            tgt_cloud=d.get("tgt_cloud") or "wopan",
            target=str(d.get("target") or ""),
            delete_after=d.get("delete_after", True),
            rel_dir=str(d.get("rel_dir") or ""))
        return jsonify({"ok": True, "job": job.to_dict()})
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})


@app.route("/api/transfer/share_submit", methods=["POST"])
def api_transfer_share_submit():
    """分享直传：分享链接 → 目标云盘（不经过源盘中转、不占源盘空间）。

    入参 {"share_url", "src_cloud"?（不填按链接域名识别）,
          "tgt_cloud", "target"?, "passcode"?}。
    delete_after 固定 False（分享里的文件删不掉也不该删），前端不用传。

    目前支持 quark / aliyun / pan115 / pan123 / baidu / mobile139；
    其他盘识别出来也会明确拒绝并说明原因。
    每个文件一个任务，进度/断点续传与普通搬运任务一致。
    """
    d = request.get_json(silent=True) or {}
    share_url = (d.get("share_url") or "").strip()
    tgt_cloud = d.get("tgt_cloud") or "wopan"
    target = str(d.get("target") or "")
    if not share_url:
        return jsonify({"ok": False, "message": "请粘贴分享链接"}), 400
    src_cloud = (d.get("src_cloud") or "").strip() or detect_share_cloud(share_url)
    if not src_cloud:
        return jsonify({"ok": False,
                        "message": "无法从链接识别是哪个网盘的分享："
                                   "请粘贴夸克/百度/阿里/115/123/139/189 的分享链接"}), 400
    if src_cloud not in SHARE_SUPPORTED:
        return jsonify({"ok": False, "message": SHARE_UNSUPPORTED_REASON.get(
            src_cloud, f"该网盘暂不支持分享直传：{src_cloud}")}), 400
    if tgt_cloud not in CLOUDS:
        return jsonify({"ok": False, "message": f"不支持的目标云盘：{tgt_cloud}"}), 400
    if src_cloud == tgt_cloud:
        return jsonify({"ok": False, "message": "源和目标不能是同一个云盘"}), 400
    try:
        handler = SHARE_HANDLERS.get(src_cloud)
        if handler is None:
            return jsonify({"ok": False,
                            "message": f"该网盘暂不支持分享直传：{src_cloud}"}), 400
        return jsonify(handler(share_url, tgt_cloud, target,
                               str(d.get("passcode") or "")))
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)})


def _share_submit_quark(share_url, tgt_cloud, target, passcode):
    """夸克分享直传：解析分享 → 递归列文件 → 每文件一个搬运任务。

    预检：先换 stoken 再列文件，分享已死在这里就直接报错、零个任务
    提交，不会建出空任务。列出的每个文件各一个任务：一集传坏了只影响
    它自己，其他集继续跑，坏的那集可单独重试。
    """
    client = make_client("quark", store)
    pwd_id, url_passcode = QuarkClient.parse_share_pwd_id(share_url)
    code = passcode or url_passcode
    try:
        stoken = client.share_token(pwd_id, code)
    except QuarkAuthExpired:
        raise
    except QuarkError as e:
        # 分享已取消/失效/提取码错误 → 预检失败，零任务提交
        raise ValueError(f"分享已取消或失效：{e}")
    files = client.share_detail_recursive(pwd_id, stoken)
    files = [f for f in files
             if int(f.get("size") or 0) > 0 and str(f.get("fid") or "")]
    if not files:
        raise ValueError("该夸克分享里没有找到文件（分享可能已失效或为空）")
    # 分享死了可续命：目标盘里已有同名且同大小的文件就跳过不重传。
    # （只认「名 + 大小」都对上：同名不同大小是不同版本，不能跳过。）
    # 分享传到一半死了，换个新分享链接重提时，已传好的集数直接跳过，
    # 只传剩下的。跳过检查失败也不拦提交：全量重传，顶多多传几集。
    skipped = []
    try:
        tgt_client = make_client(tgt_cloud, store)
        base = target or root_id(tgt_cloud)
        by_dir = {}
        for f in files:
            by_dir.setdefault(f.get("rel_dir") or "", []).append(f)
        present = {}
        for rel_dir in by_dir:
            try:
                parent = (tgt_client.ensure_dir(rel_dir, base)
                          if rel_dir else base)
                items = tgt_client.list_all(parent) or []
            except Exception:
                continue
            present[rel_dir] = {
                ((it.get("name") or ""), int(it.get("size") or 0))
                for it in items if not it.get("is_dir")}
        keep = []
        for f in files:
            key = (f.get("name") or "", int(f.get("size") or 0))
            if key in present.get(f.get("rel_dir") or "", set()):
                skipped.append({"name": f.get("name") or "",
                                "size": int(f.get("size") or 0)})
            else:
                keep.append(f)
        files = keep
    except Exception:
        skipped = []
    if not files:
        # 全跳过了：一个任务也不建，直接告诉用户
        return {"ok": True, "src_cloud": "quark", "count": 0, "jobs": [],
                "skipped": skipped, "skipped_count": len(skipped)}
    jobs = []
    for f in files:
        share = {"share_key": pwd_id, "pwd_id": pwd_id, "passcode": code,
                 "stoken": stoken,
                 "fid_token": f.get("share_fid_token") or "",
                 "share_url": share_url}
        job = submit_transfer_job(
            src_cloud="quark", fid=str(f.get("fid") or ""),
            name=f.get("name") or "", size=int(f.get("size") or 0),
            tgt_cloud=tgt_cloud, target=target,
            delete_after=False, rel_dir=f.get("rel_dir") or "",
            share=share)
        jobs.append(job.to_dict())
    return {"ok": True, "src_cloud": "quark", "count": len(jobs),
            "jobs": jobs,
            "skipped": skipped, "skipped_count": len(skipped)}


def _share_submit_files(src_cloud, tgt_cloud, target, files, share_of):
    """分享直传通用后半段：目标盘跳过检查 → 每文件一个搬运任务。

    files=[{fid, name, size, rel_dir}]；share_of(f) -> 该文件的 share
    上下文 dict（含 share_key）。返回与 _share_submit_quark 同形的
    dict（jobs 为 to_dict() 后的 dict 列表）。
    """
    files = [f for f in files
             if int(f.get("size") or 0) > 0 and str(f.get("fid") or "")]
    if not files:
        raise ValueError(f"该{cloud_name(src_cloud)}分享里没有找到文件"
                         "（分享可能已失效或为空）")
    skipped = []
    try:
        tgt_client = make_client(tgt_cloud, store)
        base = target or root_id(tgt_cloud)
        by_dir = {}
        for f in files:
            by_dir.setdefault(f.get("rel_dir") or "", []).append(f)
        present = {}
        for rel_dir in by_dir:
            try:
                parent = (tgt_client.ensure_dir(rel_dir, base)
                          if rel_dir else base)
                items = tgt_client.list_all(parent) or []
            except Exception:
                continue
            present[rel_dir] = {
                ((it.get("name") or ""), int(it.get("size") or 0))
                for it in items if not it.get("is_dir")}
        keep = []
        for f in files:
            key = (f.get("name") or "", int(f.get("size") or 0))
            if key in present.get(f.get("rel_dir") or "", set()):
                skipped.append({"name": f.get("name") or "",
                                "size": int(f.get("size") or 0),
                                "rel_dir": f.get("rel_dir") or ""})
            else:
                keep.append(f)
        files = keep
    except Exception:
        skipped = []
    if not files:
        return {"ok": True, "src_cloud": src_cloud, "count": 0, "jobs": [],
                "skipped": skipped, "skipped_count": len(skipped)}
    jobs = []
    for f in files:
        job = submit_transfer_job(
            src_cloud=src_cloud, fid=str(f.get("fid") or ""),
            name=f.get("name") or "", size=int(f.get("size") or 0),
            tgt_cloud=tgt_cloud, target=target,
            delete_after=False, rel_dir=f.get("rel_dir") or "",
            share=share_of(f))
        jobs.append(job.to_dict())
    return {"ok": True, "src_cloud": src_cloud, "count": len(jobs),
            "jobs": jobs, "skipped": skipped,
            "skipped_count": len(skipped)}


def _share_submit_aliyun(share_url, tgt_cloud, target, passcode):
    """阿里分享直传：解析分享 → 递归列文件 → 每文件一个搬运任务。

    预检：先换 share_token 再列文件，分享已死在这里就直接报错、零个
    任务提交。匿名取链实测被拦（HTTP 410），提交后取链时走登录态回退。
    """
    from .cloud.aliyun import AliyunClient, AliyunError
    client = make_client("aliyun", store)
    try:
        share_id, url_passcode, folder_id = AliyunClient.parse_share_id(
            share_url)
    except AliyunError as e:
        raise ValueError(f"无法解析阿里分享链接：{e}")
    code = passcode or url_passcode
    try:
        token = client.share_token(share_id, code)
        files = client.share_list_recursive(share_id, code, folder_id)
    except AliyunError as e:
        raise ValueError(f"分享已取消或失效：{e}")
    drive_ids = {str(f.get("fid") or ""): str(f.get("drive_id") or "")
                 for f in files if f.get("drive_id")}
    return _share_submit_files(
        "aliyun", tgt_cloud, target, files,
        lambda f: {"share_key": share_id, "share_id": share_id,
                   "share_token": token, "passcode": code,
                   "drive_ids": drive_ids, "share_url": share_url})


def _share_submit_pan115(share_url, tgt_cloud, target, passcode):
    """115 分享直传：解析分享 → snap 递归列文件 → 每文件一个搬运任务。

    预检即列文件：分享已死/提取码错在这里就直接报错、零个任务提交。
    注意：115 深层子目录在实测里曾列出为空（疑似需登录 Cookie），
    列出为空的子目录会记在 note 里提示，不静默丢文件——本次提交只
    含实际列到的文件。
    """
    from .cloud.pan115 import Pan115Client, Pan115Error, Pan115ShareClient
    try:
        share_code, url_code = Pan115Client.parse_share_code(share_url)
    except Pan115Error as e:
        raise ValueError(f"无法解析 115 分享链接：{e}")
    code = passcode or url_code
    client = Pan115ShareClient(
        cookie=store.get_setting("pan115_cookie", ""))
    try:
        files = client.share_list_recursive(share_code, code)
    except Pan115Error as e:
        raise ValueError(f"分享已取消或失效：{e}")
    out = _share_submit_files(
        "pan115", tgt_cloud, target, files,
        lambda f: {"share_key": share_code, "share_code": share_code,
                   "receive_code": code, "share_url": share_url})
    if client.empty_dirs:
        out["note"] = ("115 分享里 %d 个子目录列出为空（深层目录疑似需登录 "
                       "Cookie 才能列出）：%s；本次只提交了实际列到的文件"
                       % (len(client.empty_dirs),
                          "、".join(client.empty_dirs[:5])))
    return out


def _share_submit_pan123(share_url, tgt_cloud, target, passcode):
    """123 分享直传：解析分享 → 网页分享接口递归列文件 → 每文件一个任务。

    预检即列文件：分享已死/提取码错在这里就直接报错、零个任务提交。
    取链优先用列表里的 DownloadUrl。
    """
    from .cloud.pan123 import Pan123Client, Pan123Error, Pan123ShareClient
    try:
        share_key, url_pwd = Pan123Client.parse_share_key(share_url)
    except Pan123Error as e:
        raise ValueError(f"无法解析 123 分享链接：{e}")
    pwd = passcode or url_pwd
    client = Pan123ShareClient(
        web_token=store.get_setting("pan123_web_token", ""))
    try:
        files = client.share_list_recursive(share_key, pwd)
    except Pan123Error as e:
        raise ValueError(f"分享已取消或失效：{e}")
    return _share_submit_files(
        "pan123", tgt_cloud, target, files,
        lambda f: {"share_key": share_key, "share_pwd": pwd,
                   "share_url": share_url})


def _share_submit_baidu(share_url, tgt_cloud, target, passcode):
    """百度分享直传：解析分享 → verify + 列文件 → 每文件一个搬运任务。

    预检即列文件：分享已死/提取码错在这里就直接报错、零个任务提交。
    取链用的 sign/timestamp 随列目录缓存，提交后取链时过期会自动重列。
    """
    from .cloud.baidu import BaiduClient, BaiduError, BaiduShareClient
    try:
        surl, url_passcode = BaiduClient.parse_share_surl(share_url)
    except BaiduError as e:
        raise ValueError(f"无法解析百度分享链接：{e}")
    code = passcode or url_passcode
    client = BaiduShareClient().set_share(surl, code)
    try:
        files = client.share_list_recursive()
    except BaiduError as e:
        raise ValueError(f"分享已取消或失效：{e}")
    return _share_submit_files(
        "baidu", tgt_cloud, target, files,
        lambda f: {"share_key": surl, "surl": surl, "passcode": code,
                   "share_url": share_url})


def _share_submit_mobile139(share_url, tgt_cloud, target, passcode):
    """139 分享直传：解析分享 → 登录态列文件 → 每文件一个搬运任务。

    预检即列文件：分享已死/提取码错/未登录在这里就直接报错、零个任务
    提交。取链用列分享时 coLst 自带的 downloadURL；列表没给直链的
    文件提交后取链会失败（不在预检里拦，见驱动注释）。
    """
    from .cloud.mobile139 import (Mobile139Client, Mobile139Error,
                                  Mobile139ShareClient)
    try:
        link_id, url_passcode = Mobile139Client.parse_share_link_id(
            share_url)
    except Mobile139Error as e:
        raise ValueError(f"无法解析 139 分享链接：{e}")
    code = passcode or url_passcode
    client = Mobile139ShareClient(
        authorization=store.get_setting("mobile139_authorization", ""))
    try:
        files = client.share_list_recursive(link_id, code)
    except Mobile139Error as e:
        raise ValueError(f"分享已取消或失效：{e}")
    return _share_submit_files(
        "mobile139", tgt_cloud, target, files,
        lambda f: {"share_key": link_id, "link_id": link_id,
                   "passcode": code, "share_url": share_url})


SHARE_HANDLERS = {
    "quark": _share_submit_quark,
    "aliyun": _share_submit_aliyun,
    "pan115": _share_submit_pan115,
    "pan123": _share_submit_pan123,
    "baidu": _share_submit_baidu,
    "mobile139": _share_submit_mobile139,
}


@app.route("/api/transfer/list", methods=["GET"])
def api_transfer_list():
    _prune_jobs()
    with _job_lock:
        items = [v.to_dict() for v in _upload_jobs.values()]
    items.sort(key=lambda x: x["started_at"], reverse=True)
    active = sum(1 for i in items if i["state"] in ACTIVE_STATES)
    return jsonify({"ok": True, "jobs": items, "active": active})


@app.route("/api/transfer/pause", methods=["POST"])
def api_transfer_pause():
    data = request.get_json(force=True, silent=True) or {}
    jid = str(data.get("id") or "")
    with _job_lock:
        job = _upload_jobs.get(jid)
        ok = bool(job and job.pause())
    if not job:
        return jsonify({"ok": False, "message": "任务不存在"}), 404
    if ok:
        _save_jobs()
    return jsonify({"ok": True, "paused": ok})


@app.route("/api/transfer/resume", methods=["POST"])
def api_transfer_resume():
    data = request.get_json(force=True, silent=True) or {}
    jid = str(data.get("id") or "")
    with _job_lock:
        job = _upload_jobs.get(jid)
        ok = bool(job and job.unpause())
    if not job:
        return jsonify({"ok": False, "message": "任务不存在"}), 404
    if ok:
        _save_jobs()
    return jsonify({"ok": True, "resumed": ok})


@app.route("/api/transfer/cancel", methods=["POST"])
def api_transfer_cancel():
    data = request.get_json(force=True, silent=True) or {}
    jid = str(data.get("id") or "")
    with _job_lock:
        job = _upload_jobs.get(jid)
    if not job:
        return jsonify({"ok": False, "message": "任务不存在"}), 404
    if job.state in ACTIVE_STATES:
        job.cancelled = True
        job.state = "cancelled"
        job.message = "已取消"
        job.finished_at = int(time.time())
        _save_jobs()
    return jsonify({"ok": True})


@app.route("/api/transfer/cancel-batch", methods=["POST"])
def api_transfer_cancel_batch():
    data = request.get_json(force=True, silent=True) or {}
    ids = data.get("ids") or []
    if not isinstance(ids, list):
        return jsonify({"ok": False, "message": "参数错误"}), 400
    changed = 0
    with _job_lock:
        for jid in ids:
            job = _upload_jobs.get(str(jid))
            if job and job.state in ACTIVE_STATES:
                job.cancelled = True
                job.state = "cancelled"
                job.message = "已取消"
                job.finished_at = int(time.time())
                changed += 1
    if changed:
        _save_jobs()
    return jsonify({"ok": True, "cancelled": changed})


@app.route("/api/transfer/start-batch", methods=["POST"])
def api_transfer_start_batch():
    """批量开始选中的任务：已暂停的走继续（resume），失败/已取消的走
    重试（按原参数重提交），进行中的跳过。"""
    data = request.get_json(force=True, silent=True) or {}
    ids = data.get("ids") or []
    if not isinstance(ids, list):
        return jsonify({"ok": False, "message": "参数错误"}), 400
    started, failed = 0, []
    for jid in ids:
        jid = str(jid)
        with _job_lock:
            job = _upload_jobs.get(jid)
        if not job:
            failed.append(jid)
            continue
        if job.state == "paused":
            with _job_lock:
                ok = bool(job.unpause())
            if ok:
                _save_jobs()
                started += 1
            else:
                failed.append(job.name)
        elif job.state in ("failed", "cancelled"):
            if job.kind != "transfer":
                failed.append(job.name)
                continue
            fid = getattr(job, "src_fid", "") or ""
            if not fid or not job.src_cloud or not job.tgt_cloud:
                failed.append(job.name)
                continue
            route_sync.clear_cooled((job.src_cloud, fid, job.tgt_cloud,
                                     job.target_id or ""))
            with _job_lock:
                _upload_jobs.pop(jid, None)
            _save_jobs()
            try:
                submit_transfer_job(
                    src_cloud=job.src_cloud, fid=fid, name=job.name, size=job.size,
                    tgt_cloud=job.tgt_cloud, target=job.target_id or "",
                    delete_after=job.delete_after,
                    rel_dir=getattr(job, "rel_dir", ""),
                    # 重试也走断点：上次已传的分片不再重传
                    resume=getattr(job, "resume", None),
                    # 分享任务重试带上分享上下文（stoken 过期由
                    # QuarkShareClient 取链时自动重换）
                    share=getattr(job, "share", None))
                started += 1
            except Exception:
                failed.append(job.name)
        # 进行中 / 已完成：跳过
    return jsonify({"ok": True, "started": started, "failed": failed,
                    "message": f"已开始 {started} 个任务"
                               + (f"，{len(failed)} 个失败" if failed else "")})


@app.route("/api/transfer/pause-batch", methods=["POST"])
def api_transfer_pause_batch():
    """批量暂停选中的任务：只暂停进行中且未暂停的任务。"""
    data = request.get_json(force=True, silent=True) or {}
    ids = data.get("ids") or []
    if not isinstance(ids, list):
        return jsonify({"ok": False, "message": "参数错误"}), 400
    changed = 0
    with _job_lock:
        for jid in ids:
            job = _upload_jobs.get(str(jid))
            if job and job.state in ACTIVE_STATES and job.state != "paused":
                if job.pause():
                    changed += 1
    if changed:
        _save_jobs()
    return jsonify({"ok": True, "paused": changed})


@app.route("/api/transfer/retry", methods=["POST"])
def api_transfer_retry():
    data = request.get_json(force=True, silent=True) or {}
    jid = str(data.get("id") or "")
    with _job_lock:
        old = _upload_jobs.get(jid)
    if not old:
        return jsonify({"ok": False, "message": "任务不存在"}), 404
    if old.kind == "transfer":
        fid = getattr(old, "src_fid", "") or ""
        if not fid or not old.src_cloud or not old.tgt_cloud:
            return jsonify({"ok": False, "message": "任务缺少源文件标识，无法重试"}), 400
        route_sync.clear_cooled((old.src_cloud, fid, old.tgt_cloud,
                                 old.target_id or ""))
        with _job_lock:
            _upload_jobs.pop(jid, None)
        _save_jobs()
        try:
            job = submit_transfer_job(
                src_cloud=old.src_cloud, fid=fid, name=old.name, size=old.size,
                tgt_cloud=old.tgt_cloud, target=old.target_id or "",
                delete_after=old.delete_after,
                rel_dir=getattr(old, "rel_dir", ""),
                # 重试也走断点：上次已传的分片不再重传
                resume=getattr(old, "resume", None),
                # 分享任务重试带上分享上下文（stoken 过期由
                # QuarkShareClient 取链时自动重换）
                share=getattr(old, "share", None))
            return jsonify({"ok": True, "job": job.to_dict()})
        except Exception as e:
            return jsonify({"ok": False, "message": str(e)})
    return jsonify({"ok": False, "message": "该任务类型不支持重试"}), 400


@app.route("/api/transfer/retry-batch", methods=["POST"])
def api_transfer_retry_batch():
    """一键重试全部失败任务：只重试 state == "failed" 的 transfer 任务，
    已取消（cancelled）的不动（行内有单个“启动”按钮，不走批量）。
    每条按单条重试的同款逻辑重提交（清冷却、删旧记录、按原参数新提交）。"""
    with _job_lock:
        olds = [v for v in _upload_jobs.values() if v.state == "failed"]
    retried, failed = 0, []
    for old in olds:
        if old.kind != "transfer":
            failed.append(old.name)
            continue
        fid = getattr(old, "src_fid", "") or ""
        if not fid or not old.src_cloud or not old.tgt_cloud:
            failed.append(old.name)
            continue
        route_sync.clear_cooled((old.src_cloud, fid, old.tgt_cloud,
                                 old.target_id or ""))
        with _job_lock:
            _upload_jobs.pop(old.id, None)
        _save_jobs()
        try:
            submit_transfer_job(
                src_cloud=old.src_cloud, fid=fid, name=old.name, size=old.size,
                tgt_cloud=old.tgt_cloud, target=old.target_id or "",
                delete_after=old.delete_after,
                rel_dir=getattr(old, "rel_dir", ""),
                # 重试也走断点：上次已传的分片不再重传
                resume=getattr(old, "resume", None),
                # 分享任务重试带上分享上下文（stoken 过期由
                # QuarkShareClient 取链时自动重换）
                share=getattr(old, "share", None))
            retried += 1
        except Exception:
            failed.append(old.name)
    return jsonify({"ok": True, "retried": retried, "failed": failed,
                    "message": f"已重试 {retried} 个失败任务"
                               + (f"，{len(failed)} 个重试失败" if failed else "")})


@app.route("/api/transfer/delete", methods=["POST"])
def api_transfer_delete():
    """删除单条任务记录（进行中的会先叫停，避免后台线程继续跑）。"""
    data = request.get_json(force=True, silent=True) or {}
    jid = str(data.get("id") or "")
    with _job_lock:
        job = _upload_jobs.pop(jid, None)
    if not job:
        return jsonify({"ok": False, "message": "任务不存在"}), 404
    try:
        if job.state in ACTIVE_STATES:
            job.cancelled = True
            job.paused = False
    except Exception:
        pass
    _save_jobs()
    try:
        store.log(f"已删除任务记录 {job.name}", "info")
    except Exception:
        pass
    return jsonify({"ok": True})


@app.route("/api/transfer/delete-batch", methods=["POST"])
def api_transfer_delete_batch():
    data = request.get_json(force=True, silent=True) or {}
    ids = data.get("ids") or []
    n = 0
    with _job_lock:
        for jid in ids:
            job = _upload_jobs.pop(str(jid), None)
            if not job:
                continue
            if job.state in ACTIVE_STATES:
                job.cancelled = True
                job.paused = False
            n += 1
    _save_jobs()
    return jsonify({"ok": True, "deleted": n})


@app.route("/api/transfer/clear", methods=["POST"])
def api_transfer_clear():
    """清已结束的传输记录。不传 id 时清全部已结束（老行为）；传 id（或
    ids 列表）只删指定的那几条，且只允许删已结束状态（done / fast /
    failed / cancelled）的记录，进行中的任务绝不能经这条删掉。"""
    d = request.get_json(silent=True) or {}
    ids = d.get("ids")
    if ids is None and d.get("id"):
        ids = [d.get("id")]
    if isinstance(ids, str):
        ids = [ids]
    if ids is not None:
        ids = [str(x) for x in ids if str(x)]
        if not ids:
            return jsonify({"ok": False, "message": "没有要删除的记录"})
        with _job_lock:
            missing = [i for i in ids if i not in _upload_jobs]
            if missing:
                return jsonify({"ok": False,
                                "message": "任务不存在：" + "、".join(missing[:3])})
            busy = [_upload_jobs[i].name for i in ids
                    if _upload_jobs[i].state not in
                    ("done", "fast", "failed", "cancelled")]
            if busy:
                return jsonify({"ok": False,
                                "message": "只能删除已结束的任务，进行中的不能删："
                                           + "、".join(busy[:3])})
            for i in ids:
                _upload_jobs.pop(i, None)
        _save_jobs()
        return jsonify({"ok": True, "deleted": len(ids)})
    with _job_lock:
        for k in [k for k, v in _upload_jobs.items()
                  if v.state in ("done", "fast", "failed", "cancelled")]:
            _upload_jobs.pop(k, None)
    _save_jobs()
    return jsonify({"ok": True})


@app.route("/api/transfer/dedupe", methods=["POST"])
def api_transfer_dedupe():
    with _job_lock:
        seen, remove = set(), []
        for k, v in sorted(_upload_jobs.items(),
                           key=lambda kv: kv[1].started_at, reverse=True):
            key = (v.kind, v.src_cloud, getattr(v, "src_fid", "") or v.path,
                   v.tgt_cloud, v.name)
            if key in seen:
                remove.append(k)
            else:
                seen.add(key)
        for k in remove:
            _upload_jobs.pop(k, None)
        n = len(remove)
    _save_jobs()
    return jsonify({"ok": True, "message": f"已清理 {n} 条重复任务"})


# ---------------------------------------------------------------------------
# 日志 / 页面
# ---------------------------------------------------------------------------
@app.route("/api/logs", methods=["GET", "DELETE"])
def api_logs():
    if request.method == "DELETE":
        store.clear_logs()
        return jsonify({"ok": True})
    return jsonify(store.list_logs(limit=int(request.args.get("limit") or 200)))


@app.route("/api/app/quit", methods=["POST"])
def api_app_quit():
    """网页上点「退出程序」时用：静默结束整个服务进程（本版没有控制台可关）。"""
    def _bye():
        time.sleep(0.5)
        try:
            store.log("用户从网页退出程序", "info")
        except Exception:
            pass
        os._exit(0)
    threading.Thread(target=_bye, daemon=True).start()
    return jsonify({"ok": True})


@app.route("/")
def index():
    return render_template("index.html")


@app.errorhandler(404)
def _404(e):
    # 记下真实请求的 path/method，方便定位前端调错地址导致的 404
    #（手机端“接口不存在”但服务端接口实测正常时，直接看这条日志）。
    try:
        store.log(f"[404] {request.method} {request.path}"
                  f" query={dict(request.args)}", "warning")
    except Exception:
        pass
    return jsonify({"ok": False, "message": "接口不存在"}), 404


@app.after_request
def _no_cache_html(resp):
    # 首页 HTML 永不缓存：避免手机浏览器（尤其微信内置浏览器）缓存旧版
    # 前端，导致接口已修好、页面仍调旧地址。API 本身不受影响。
    try:
        if request.path == "/":
            resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            resp.headers["Pragma"] = "no-cache"
            resp.headers["Expires"] = "0"
    except Exception:
        pass
    return resp


from .core.route_sync import RouteSync

# owner 传主模块对象本身：以 `python -m app.main` 启动时模块名是 __main__，
# 调度器若只按 "app.main" 名字查会拿不到依赖。
route_sync = RouteSync(store, owner=sys.modules[__name__])
# 旧名兼容（老代码/外部引用）
wopan_sync = route_sync


def main():
    store.log(f"服务启动，端口 {PORT}", "info")
    threading.Thread(target=_ck_saver_loop, daemon=True).start()
    revive = _load_jobs()
    _revive_jobs(revive)
    route_sync.start()
    auto_refresh_start()
    from waitress import serve
    serve(app, host="0.0.0.0", port=PORT, threads=16)


if __name__ == "__main__":
    main()
