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
import sys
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
        from app.cloud.mobile139 import _BROWSER139_EXTRACT_JS
        js = _BROWSER139_EXTRACT_JS
        self.assertIn("localStorage", js)
        self.assertIn("sessionStorage", js)
        self.assertIn("document.cookie", js)
        self.assertIn("pc:", js)
        self.assertIn("account", js)
        self.assertIn("JSON.stringify", js)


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
