# -*- coding: utf-8 -*-
"""139 浏览器登录（Windows 版 pywebview）单元测试。

不启动真浏览器：用假 webview 模块（_FakeWebview/_FakeWindow）注入
sys.modules，再 import mobile139。mock 只覆盖 pywebview 的三个调用点：
create_window / evaluate_js / destroy，以及 webview.windows 列表。
凭据只用测试用的假 Authorization（base64("pc:13800000000:testtoken123")），
不含任何真实凭据。
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

FAKE_AUTH = base64.b64encode(b"pc:13800000000:testtoken123").decode()
FAKE_AUTH_JSON = json.dumps({"auth": FAKE_AUTH, "source": "localStorage",
                             "url": "https://yun.139.com"})
EMPTY_AUTH_JSON = json.dumps({"auth": "", "source": "",
                              "url": "https://yun.139.com/w/login"})


class _FakeWindow:
    def __init__(self, title, url):
        self.title = title
        self.url = url
        self.js_result = EMPTY_AUTH_JSON
        self.js_error = None
        self.destroyed = False

    def evaluate_js(self, js):
        if self.destroyed:
            raise RuntimeError("window destroyed")
        if self.js_error is not None:
            raise self.js_error
        return self.js_result

    def destroy(self):
        self.destroyed = True


class _FakeWebview:
    def __init__(self):
        self.windows = []
        self.create_error = None

    def create_window(self, title, url, width=None, height=None):
        if self.create_error is not None:
            raise self.create_error
        w = _FakeWindow(title, url)
        self.windows.append(w)
        return w


_FAKE = _FakeWebview()
sys.modules["webview"] = _FAKE

from app.cloud.mobile139 import (  # noqa: E402
    _BROWSER139_EXTRACT_JS,
    _browser139_is_pc_auth,
    poll_browser_login,
    start_browser_login,
    stop_browser_login,
)
from app.core.clouds import CLOUDS  # noqa: E402


class TestIsPcAuth(unittest.TestCase):
    def test_valid(self):
        self.assertTrue(_browser139_is_pc_auth(FAKE_AUTH))

    def test_not_base64(self):
        self.assertFalse(_browser139_is_pc_auth("not-base64!!!"))

    def test_base64_not_pc(self):
        self.assertFalse(_browser139_is_pc_auth(
            base64.b64encode(b"hello world").decode()))

    def test_pc_too_short(self):
        self.assertFalse(_browser139_is_pc_auth(
            base64.b64encode(b"pc:onlyone").decode()))

    def test_none(self):
        self.assertFalse(_browser139_is_pc_auth(None))
        self.assertFalse(_browser139_is_pc_auth(""))


class TestStart(unittest.TestCase):
    def setUp(self):
        _FAKE.windows.clear()
        _FAKE.create_error = None

    def test_opens_login_window(self):
        st = start_browser_login()
        self.assertEqual(len(_FAKE.windows), 1)
        win = _FAKE.windows[0]
        self.assertEqual(win.title, "139 登录")
        self.assertEqual(win.url, "https://yun.139.com")
        self.assertIs(st["window"], win)
        self.assertTrue(time.time() - st["created"] < 5)
        stop_browser_login(st)

    def test_create_window_error(self):
        _FAKE.create_error = RuntimeError("no gui")
        with self.assertRaises(RuntimeError):
            start_browser_login()

    def test_no_webview(self):
        saved = sys.modules.pop("webview", None)
        try:
            with self.assertRaises(RuntimeError) as cm:
                start_browser_login()
            self.assertIn("pywebview", str(cm.exception))
        finally:
            if saved is not None:
                sys.modules["webview"] = saved


class TestPoll(unittest.TestCase):
    def setUp(self):
        _FAKE.windows.clear()
        _FAKE.create_error = None

    def _state(self, js_result=EMPTY_AUTH_JSON, js_error=None):
        st = start_browser_login()
        st["window"].js_result = js_result
        st["window"].js_error = js_error
        return st

    def _stop(self, st):
        try:
            stop_browser_login(st)
        except Exception:
            pass

    def test_no_state(self):
        self.assertEqual(poll_browser_login(None)["status"], "failed")
        self.assertEqual(poll_browser_login({})["status"], "failed")

    def test_expired(self):
        st = self._state()
        st["created"] = time.time() - 400
        self.assertEqual(poll_browser_login(st)["status"], "expired")
        self._stop(st)

    def test_waiting_empty_auth(self):
        st = self._state(EMPTY_AUTH_JSON)
        r = poll_browser_login(st)
        self.assertEqual(r["status"], "waiting")
        self._stop(st)

    def test_confirmed(self):
        st = self._state(FAKE_AUTH_JSON)
        r = poll_browser_login(st)
        self.assertEqual(r["status"], "confirmed")
        self.assertEqual(r["credentials"]["mobile139_authorization"],
                         FAKE_AUTH)
        self._stop(st)

    def test_waiting_bad_json(self):
        st = self._state("not json at all")
        self.assertEqual(poll_browser_login(st)["status"], "waiting")
        self._stop(st)

    def test_waiting_js_none(self):
        st = self._state(None)
        self.assertEqual(poll_browser_login(st)["status"], "waiting")
        self._stop(st)

    def test_js_error_window_closed(self):
        st = self._state(js_error=RuntimeError("closed"))
        _FAKE.windows.remove(st["window"])
        r = poll_browser_login(st)
        self.assertEqual(r["status"], "failed")
        self._stop(st)

    def test_js_error_window_alive(self):
        st = self._state(js_error=RuntimeError("transient"))
        r = poll_browser_login(st)
        self.assertEqual(r["status"], "waiting")
        self._stop(st)

    def test_non_pc_auth_is_waiting(self):
        bad = json.dumps({"auth": base64.b64encode(b"hello").decode(),
                          "source": "localStorage", "url": ""})
        st = self._state(bad)
        self.assertEqual(poll_browser_login(st)["status"], "waiting")
        self._stop(st)


class TestStop(unittest.TestCase):
    def test_destroy_called(self):
        st = start_browser_login()
        win = st["window"]
        stop_browser_login(st)
        self.assertTrue(win.destroyed)
        self.assertNotIn("window", st)

    def test_stop_none_ok(self):
        stop_browser_login(None)
        stop_browser_login({})


class TestExtractJs(unittest.TestCase):
    def test_extract_js_covers_sources(self):
        js = _BROWSER139_EXTRACT_JS
        self.assertIn("localStorage", js)
        self.assertIn("sessionStorage", js)
        self.assertIn("document.cookie", js)
        self.assertIn("pc:", js)
        self.assertIn("account", js)
        self.assertIn("JSON.stringify", js)

    def test_extract_js_covers_real_139_locations(self):
        # 2026-12-08 晚按 139 官方 JS 核实的真实存储位置（见 mobile139.py
        # 里 _BROWSER139_EXTRACT_JS 上面的注释）。
        js = _BROWSER139_EXTRACT_JS
        self.assertIn("MCloudVM", js)
        self.assertIn("auth_token", js)
        self.assertIn("authorization", js)
        self.assertIn("ORCHES-I-ACCOUNT-ENCRYPT", js)
        self.assertIn("qLInfo", js)
        self.assertIn("Basic", js)


# ---- 用 Node 真跑取凭据 JS（mock 浏览器全局变量）----
# 场景值全是假数据：手机号 13800000000，原始令牌 T1|T2|T3|<过期毫秒戳>。

_NODE = shutil.which("node")
_FAKE_PHONE = "13800000000"
_FAKE_RAW_TOKEN = "T1|T2|T3|1796000000000"
_FAKE_AUTH = base64.b64encode(
    ("pc:%s:%s" % (_FAKE_PHONE, _FAKE_RAW_TOKEN)).encode()).decode()
_FAKE_ENC_ACCOUNT = base64.b64encode(_FAKE_PHONE.encode()).decode()

_RUNNER_PREFIX = """
"use strict";
function makeStorage(entries) {
  var keys = Object.keys(entries);
  return {
    length: keys.length,
    key: function(i) { return keys[i]; },
    getItem: function(k) {
      return Object.prototype.hasOwnProperty.call(entries, k) ? entries[k] : null;
    },
    setItem: function(k, v) { entries[k] = String(v); }
  };
}
var SCENARIO = __SCENARIO_JSON__;
global.window = {
  MCloudVM: SCENARIO.mcloudvm || undefined,
  localStorage: makeStorage(SCENARIO.localStorage || {}),
  sessionStorage: makeStorage(SCENARIO.sessionStorage || {})
};
global.document = { cookie: SCENARIO.cookie || "" };
global.location = { href: "https://yun.139.com/w/" };
global.btoa = function(s) { return Buffer.from(s, "binary").toString("base64"); };
global.atob = function(s) { return Buffer.from(s, "base64").toString("binary"); };
var result = __EXTRACT_JS__;
console.log(result);
"""


@unittest.skipUnless(_NODE, "node 不可用，跳过取凭据 JS 实跑用例")
class TestExtractJsRuntime(unittest.TestCase):
    """在 Node 里真跑 _BROWSER139_EXTRACT_JS，mock 各登录方式的存储状态。"""

    def _run(self, scenario):
        runner = _RUNNER_PREFIX.replace(
            "__SCENARIO_JSON__", json.dumps(scenario)).replace(
            "__EXTRACT_JS__", _BROWSER139_EXTRACT_JS)
        fd, path = tempfile.mkstemp(suffix=".js")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(runner)
            proc = subprocess.run([_NODE, path], capture_output=True,
                                  text=True, timeout=30)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout.strip())

    def test_mcloudvm_store(self):
        # 短信/扫码登录后 Vue store 里有 authToken + accountPhone。
        r = self._run({"mcloudvm": {"$store": {"state": {"auth": {
            "authToken": _FAKE_RAW_TOKEN,
            "accountPhone": _FAKE_PHONE}}}}})
        self.assertEqual(r["auth"], _FAKE_AUTH)
        self.assertEqual(r["source"], "MCloudVM")

    def test_mcloudvm_phone_from_localstorage(self):
        # store 里只有 token，手机号从 localStorage encryptAccount 补。
        r = self._run({
            "mcloudvm": {"$store": {"state": {"auth": {
                "authToken": _FAKE_RAW_TOKEN, "accountPhone": ""}}}},
            "localStorage": {"encryptAccount": _FAKE_ENC_ACCOUNT}})
        self.assertEqual(r["auth"], _FAKE_AUTH)
        self.assertEqual(r["source"], "MCloudVM")

    def test_authorization_cookie(self):
        # 拦截器写的 authorization Cookie 就是要的 Authorization 本身。
        import urllib.parse
        cookie = ("authorization=Basic%%20%s; path=/"
                  % urllib.parse.quote(_FAKE_AUTH, safe=""))
        r = self._run({"cookie": cookie})
        self.assertEqual(r["auth"], _FAKE_AUTH)
        self.assertEqual(r["source"], "cookie:authorization")

    def test_authorization_cookie_lowercase_basic(self):
        import urllib.parse
        cookie = ("authorization=basic%%20%s; path=/"
                  % urllib.parse.quote(_FAKE_AUTH, safe=""))
        r = self._run({"cookie": cookie})
        self.assertEqual(r["auth"], _FAKE_AUTH)
        self.assertEqual(r["source"], "cookie:authorization")

    def test_auth_token_cookie(self):
        # auth_token Cookie（原始令牌）+ 手机号 Cookie 拼装。
        r = self._run({"cookie":
                       "auth_token=%s; ORCHES-I-ACCOUNT-ENCRYPT=%s; path=/"
                       % (_FAKE_RAW_TOKEN, _FAKE_ENC_ACCOUNT)})
        self.assertEqual(r["auth"], _FAKE_AUTH)
        self.assertEqual(r["source"], "cookie:auth_token")

    def test_auth_token_cookie_phone_from_localstorage(self):
        r = self._run({
            "cookie": "auth_token=%s; path=/" % _FAKE_RAW_TOKEN,
            "localStorage": {"encryptAccount": _FAKE_ENC_ACCOUNT}})
        self.assertEqual(r["auth"], _FAKE_AUTH)
        self.assertEqual(r["source"], "cookie:auth_token")

    def test_qlinfo_cookie(self):
        # QQBrowser 下的 qLInfo Cookie（JSON，含 authToken）。
        import urllib.parse
        q = json.dumps({"simplifyAccount": "138****0000",
                        "encryptAccount": _FAKE_ENC_ACCOUNT,
                        "authToken": _FAKE_RAW_TOKEN,
                        "expireTime": 2592000000})
        r = self._run({"cookie": "qLInfo=%s; path=/"
                       % urllib.parse.quote(q, safe="")})
        self.assertEqual(r["auth"], _FAKE_AUTH)
        self.assertEqual(r["source"], "cookie:qLInfo")

    def test_not_logged_in(self):
        r = self._run({"mcloudvm": {"$store": {"state": {"auth": {
            "authToken": "", "accountPhone": ""}}}}})
        self.assertEqual(r["auth"], "")
        self.assertEqual(r["source"], "")

    def test_httponly_only_is_waiting(self):
        # 只有与登录无关的 Cookie、读不到任何凭据时继续等，不误报。
        r = self._run({"cookie": "foo=bar; baz=qux; path=/"})
        self.assertEqual(r["auth"], "")

    def test_legacy_localstorage_pc(self):
        # 旧形态：localStorage 里已有 base64("pc:...")，仍能抓到（回归）。
        r = self._run({"localStorage": {"someKey": _FAKE_AUTH}})
        self.assertEqual(r["auth"], _FAKE_AUTH)
        self.assertEqual(r["source"], "localStorage")

    def test_auth_token_bad_shape_is_waiting(self):
        # auth_token 不是竖线分隔的令牌形态时不误认。
        r = self._run({"cookie": "auth_token=garbage; path=/"})
        self.assertEqual(r["auth"], "")


class TestQrRemoved(unittest.TestCase):
    def test_no_qr_funcs(self):
        import app.cloud.mobile139 as m
        for name in ("start_qr_login", "poll_qr_login", "_qr_get_secret_key"):
            self.assertFalse(hasattr(m, name), name)

    def test_login_flags(self):
        lg = CLOUDS["mobile139"]["login"]
        self.assertFalse(lg["qr"])
        self.assertTrue(lg["browser"])
        self.assertFalse(lg["sms"])


if __name__ == "__main__":
    unittest.main()
