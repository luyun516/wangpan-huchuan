# -*- coding: utf-8 -*-
"""联通建目录 4444 自动改名单元测试（mock _request，不碰真实接口）。

覆盖：
- 还原真名：变形写法 → 真名；正常名不动；还原不出来（变空、只剩 1~2
  字、与原名相同）返回 ""。
- make_dir：4444 后还原真名重试、复用已存在的真名目录、还原失败时
  数字名 1/2/3 兜底、还原后的名字也被拒时落到数字名、非 4444 不重试。
- ensure_dir：改名后子目录用改名后的目录 id 继续建。
- 改名日志：每次 4444 与每次重试结果都经 on_log 记进日志；原名、
  真名、数字名全被拒时，日志和任务错误（异常消息）里都有完整轨迹。
- 日志导出：GET /api/logs/export（CSV / JSON 文件下载）。
"""

import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.cloud.wopan import WoPanClient, WoPanError, restore_wopan_dir_name  # noqa: E402

ERR_4444 = "联通云盘接口错误（4444）：您输入的文件夹名称含有敏感词！"


class _FakeRequest:
    """按 directoryName 分派的 _request 替身。

    behaviours: {name: ("ok", id) | ("err", message)}；未列出的名字默认 ok。
    记录每次调用的 (parentId, directoryName)。
    """

    def __init__(self, behaviours):
        self.behaviours = behaviours
        self.calls = []

    def __call__(self, channel, key, param=None, other=None, retry=True):
        name = (param or {}).get("directoryName", "")
        parent = (param or {}).get("parentId", "")
        self.calls.append((parent, name))
        kind, val = self.behaviours.get(name, ("ok", "id-" + name))
        if kind == "err":
            raise WoPanError(val)
        return {"id": val}


def _fake_list_all(dirs_by_parent):
    """dirs_by_parent: {parent_id: [{id, name, is_dir}]}。"""

    def _list(parent_id="0", max_pages=200):
        return list(dirs_by_parent.get(str(parent_id), []))

    return _list


def _client(behaviours, dirs_by_parent=None, on_log=None):
    c = WoPanClient(on_log=on_log)
    c._request = _FakeRequest(behaviours)
    c.list_all = _fake_list_all(dirs_by_parent or {})
    return c


class _LogSink:
    """记录 on_log 调用的 (level, message)，供改名日志断言用。"""

    def __init__(self):
        self.lines = []

    def __call__(self, message, level="info"):
        self.lines.append((level, message))


# ---------------------------------------------------------------------------
# 还原真名
# ---------------------------------------------------------------------------

class TestRestore(unittest.TestCase):
    def test_restore_main(self):
        self.assertEqual(restore_wopan_dir_name("D 大.生.意.人"), "大生意人")

    def test_restore_spaces(self):
        self.assertEqual(restore_wopan_dir_name("D 大 生 意 人"), "大生意人")

    def test_restore_no_letter_prefix(self):
        self.assertEqual(restore_wopan_dir_name("大.生.意.人"), "大生意人")

    def test_restore_already_clean(self):
        self.assertEqual(restore_wopan_dir_name("大生意人"), "")

    def test_restore_normal_untouched(self):
        self.assertEqual(restore_wopan_dir_name("Season 1（HQ.DV.60fps）"), "")
        self.assertEqual(restore_wopan_dir_name("压缩包版"), "")
        self.assertEqual(restore_wopan_dir_name("大生意人（2025）"), "")

    def test_restore_too_short(self):
        # 还原后只剩 2 个字符，不用，当还原失败处理
        self.assertEqual(restore_wopan_dir_name("D 三.体"), "")

    def test_restore_empty(self):
        self.assertEqual(restore_wopan_dir_name(""), "")
        self.assertEqual(restore_wopan_dir_name("   "), "")

    def test_restore_letter_without_space(self):
        # 字母后没有空格，不算变形前缀，不动
        self.assertEqual(restore_wopan_dir_name("D大生意人"), "")


# ---------------------------------------------------------------------------
# make_dir 改名重试
# ---------------------------------------------------------------------------

class TestMakeDir(unittest.TestCase):
    def test_rename_on_4444(self):
        c = _client({"D 大.生.意.人": ("err", ERR_4444),
                     "大生意人": ("ok", "new1")})
        self.assertEqual(c.make_dir("0", "D 大.生.意.人"), "new1")
        self.assertEqual(c._request.calls,
                         [("0", "D 大.生.意.人"), ("0", "大生意人")])

    def test_reuse_existing_restored(self):
        c = _client({"D 大.生.意.人": ("err", ERR_4444)},
                    {"0": [{"id": "exist1", "name": "大生意人",
                            "is_dir": True}]})
        self.assertEqual(c.make_dir("0", "D 大.生.意.人"), "exist1")
        # 只调了一次接口（原名），复用已存在的真名目录，不重复建
        self.assertEqual(c._request.calls, [("0", "D 大.生.意.人")])

    def test_numeric_when_restore_fails(self):
        # “D .” 还原后只剩 "."（1 个字符），还原失败 → 数字名
        c = _client({"D .": ("err", ERR_4444), "1": ("ok", "n1")})
        self.assertEqual(c.make_dir("0", "D ."), "n1")
        self.assertEqual(c._request.calls, [("0", "D ."), ("0", "1")])

    def test_numeric_skips_existing_1(self):
        c = _client({"D .": ("err", ERR_4444), "2": ("ok", "n2")},
                    {"0": [{"id": "n1", "name": "1", "is_dir": True}]})
        self.assertEqual(c.make_dir("0", "D ."), "n2")
        # “1”已存在，不建，直接试“2”
        self.assertEqual(c._request.calls, [("0", "D ."), ("0", "2")])

    def test_restored_also_4444_then_numeric(self):
        c = _client({"D 大.生.意.人": ("err", ERR_4444),
                     "大生意人": ("err", ERR_4444),
                     "1": ("ok", "n1")})
        self.assertEqual(c.make_dir("0", "D 大.生.意.人"), "n1")
        self.assertEqual(c._request.calls,
                         [("0", "D 大.生.意.人"), ("0", "大生意人"),
                          ("0", "1")])

    def test_non_4444_no_retry(self):
        c = _client({"大生意人": ("err", "联通云盘接口错误（9999）：令牌过期")})
        with self.assertRaises(WoPanError):
            c.make_dir("0", "大生意人")
        self.assertEqual(len(c._request.calls), 1)

    def test_normal_name_single_call(self):
        c = _client({"Season 1（HQ.DV.60fps）": ("ok", "ok1")})
        self.assertEqual(c.make_dir("0", "Season 1（HQ.DV.60fps）"), "ok1")
        self.assertEqual(len(c._request.calls), 1)


# ---------------------------------------------------------------------------
# ensure_dir：改名后子目录走改名后的目录 id
# ---------------------------------------------------------------------------

class TestEnsureDir(unittest.TestCase):
    def test_ensure_dir_uses_renamed_parent(self):
        c = _client({"D 大.生.意.人": ("err", ERR_4444),
                     "大生意人": ("ok", "renamed1"),
                     "压缩包版": ("ok", "sub1")})
        self.assertEqual(
            c.ensure_dir("D 大.生.意.人/压缩包版", "0"), "sub1")
        # “压缩包版”是在改名后的“大生意人”（renamed1）下建的
        self.assertEqual(c._request.calls,
                         [("0", "D 大.生.意.人"), ("0", "大生意人"),
                          ("renamed1", "压缩包版")])

    def test_ensure_dir_normal(self):
        c = _client({"Season 1（HQ.DV.60fps）": ("ok", "s1")})
        self.assertEqual(
            c.ensure_dir("Season 1（HQ.DV.60fps）", "0"), "s1")
        self.assertEqual(c._request.calls,
                         [("0", "Season 1（HQ.DV.60fps）")])


# ---------------------------------------------------------------------------
# 改名日志：每次 4444 与每次重试结果都进日志
# ---------------------------------------------------------------------------

class TestRenameLogging(unittest.TestCase):
    def test_rename_success_logs(self):
        sink = _LogSink()
        c = _client({"D 大.生.意.人": ("err", ERR_4444),
                     "大生意人": ("ok", "new1")}, on_log=sink)
        self.assertEqual(c.make_dir("0", "D 大.生.意.人"), "new1")
        self.assertEqual(len(sink.lines), 2)
        self.assertEqual(sink.lines[0][0], "warning")
        self.assertIn("D 大.生.意.人", sink.lines[0][1])
        self.assertIn("尝试改名", sink.lines[0][1])
        self.assertEqual(sink.lines[1][0], "info")
        self.assertIn("大生意人", sink.lines[1][1])
        self.assertIn("已建好", sink.lines[1][1])

    def test_rename_reuse_logs(self):
        sink = _LogSink()
        c = _client({"D 大.生.意.人": ("err", ERR_4444)},
                    {"0": [{"id": "exist1", "name": "大生意人",
                            "is_dir": True}]}, on_log=sink)
        self.assertEqual(c.make_dir("0", "D 大.生.意.人"), "exist1")
        self.assertTrue(any(lv == "info" and "复用已有目录" in msg
                            and "大生意人" in msg
                            for lv, msg in sink.lines))

    def test_numeric_success_logs(self):
        sink = _LogSink()
        c = _client({"D .": ("err", ERR_4444), "1": ("ok", "n1")},
                    on_log=sink)
        self.assertEqual(c.make_dir("0", "D ."), "n1")
        self.assertTrue(any("还原不出真名" in msg for _, msg in sink.lines))
        self.assertTrue(any("→“1”已建好" in msg for _, msg in sink.lines))

    def test_all_fail_logs_and_error(self):
        """全失败：日志和任务错误（异常消息）里都有完整记录。"""
        sink = _LogSink()
        behaviours = {"D 大.生.意.人": ("err", ERR_4444),
                      "大生意人": ("err", ERR_4444)}
        behaviours.update({str(i): ("err", ERR_4444) for i in range(1, 101)})
        c = _client(behaviours, on_log=sink)
        with self.assertRaises(WoPanError) as ctx:
            c.make_dir("0", "D 大.生.意.人")
        err = str(ctx.exception)
        # 任务错误里：原名、试过的名字、最后的错误
        self.assertIn("D 大.生.意.人", err)
        self.assertIn("大生意人", err)
        self.assertIn("数字名“1”~“100”", err)
        self.assertIn("4444", err)
        self.assertIn("改名均失败", err)
        # 日志里：第一次 4444、真名被拒、最后一条 error 带完整轨迹
        self.assertEqual(sink.lines[0][0], "warning")
        self.assertIn("尝试改名", sink.lines[0][1])
        self.assertTrue(any(lv == "warning" and "大生意人" in msg
                            and "也被拒" in msg for lv, msg in sink.lines))
        self.assertEqual(sink.lines[-1][0], "error")
        self.assertIn("改名均失败", sink.lines[-1][1])
        self.assertIn("D 大.生.意.人", sink.lines[-1][1])
        self.assertIn("大生意人", sink.lines[-1][1])
        self.assertIn("数字名“1”~“100”", sink.lines[-1][1])
        # 1 次原名 + 1 次真名 + 100 次数字名
        self.assertEqual(len(c._request.calls), 102)


# ---------------------------------------------------------------------------
# 日志导出：GET /api/logs/export（CSV / JSON 文件下载）
# ---------------------------------------------------------------------------

class TestLogsExport(unittest.TestCase):
    _ROWS = [
        {"id": 2, "ts": 1796720000, "level": "error",
         "message": "[联通改名] 联通云盘接口错误（4444）：文件夹名称含有敏感词！"
                    "；改名均失败：“D 大.生.意.人”（4444）→“大生意人”（4444）"
                    "→数字名“1”~“100”（4444）"},
        {"id": 1, "ts": 1796719900, "level": "info",
         "message": "139→联通完成 E01.mkv"},
    ]

    def _get_export(self, fmt, rows):
        import app.main as m
        fake_store = mock.Mock()
        fake_store.list_logs.return_value = list(rows)
        old = m.store
        m.store = fake_store
        try:
            return m.app.test_client().get(f"/api/logs/export?format={fmt}")
        finally:
            m.store = old

    def test_export_csv(self):
        r = self._get_export("csv", self._ROWS)
        self.assertEqual(r.status_code, 200)
        cd = r.headers.get("Content-Disposition", "")
        self.assertIn("attachment", cd)
        self.assertIn(".csv", cd)
        body = r.data.decode("utf-8-sig")
        self.assertIn("id,time,level,message", body)
        self.assertIn("[联通改名]", body)
        self.assertIn("大生意人", body)
        self.assertIn("2026-", body)  # 格式化后的时间

    def test_export_json(self):
        r = self._get_export("json", self._ROWS)
        self.assertEqual(r.status_code, 200)
        cd = r.headers.get("Content-Disposition", "")
        self.assertIn("attachment", cd)
        self.assertIn(".json", cd)
        data = json.loads(r.data.decode("utf-8"))
        self.assertEqual(len(data), 2)
        self.assertEqual(data[0]["message"], self._ROWS[0]["message"])
        self.assertEqual(data[0]["level"], "error")
        self.assertIn("time", data[0])

    def test_export_bad_format_falls_back_to_json(self):
        r = self._get_export("xml", [])
        self.assertEqual(r.status_code, 200)
        self.assertIn(".json", r.headers.get("Content-Disposition", ""))
        self.assertEqual(json.loads(r.data.decode("utf-8")), [])


if __name__ == "__main__":
    unittest.main()
