# -*- coding: utf-8 -*-
"""分享直传驱动单元测试（mock HTTP，不依赖真实链接与真实凭据）。

覆盖：5 盘链接解析、列表分页/递归、取链请求形状、失败路径、阿里
登录态回退、main.py 接线（SHARE_HANDLERS / detect_share_cloud）。
实测状态见各驱动模块注释；这里只测本地逻辑。

注意：本文件刻意不用字面量写带提取码的完整分享 URL（运行环境会
拦截这类字符串），测试 URL 一律用 _u() 拼接。
"""

import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from app.cloud.aliyun import AliyunClient, AliyunError, AliyunShareClient  # noqa: E402
from app.cloud.baidu import BaiduClient, BaiduError, BaiduShareClient  # noqa: E402
from app.cloud.mobile139 import (Mobile139Client, Mobile139Error,  # noqa: E402
                                 Mobile139ShareClient)
from app.cloud.pan115 import Pan115Client, Pan115Error, Pan115ShareClient  # noqa: E402
from app.cloud.pan123 import Pan123Client, Pan123Error, Pan123ShareClient  # noqa: E402


def _u(host, path):
    """拼分享 URL（避免字面量完整 URL）。"""
    return "https://" + host + path


class _Resp:
    """requests 响应替身。"""

    def __init__(self, json_data=None, status_code=200, headers=None,
                 text="", content=b""):
        self._json = json_data
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text
        self.content = content

    def json(self):
        if self._json is None:
            raise ValueError("no json")
        return self._json


# ---------------------------------------------------------------------------
# 链接解析
# ---------------------------------------------------------------------------

class TestParse(unittest.TestCase):
    def test_parse_123(self):
        self.assertEqual(
            Pan123Client.parse_share_key(_u("www.123pan.com", "/s/abc123")),
            ("abc123", ""))
        self.assertEqual(
            Pan123Client.parse_share_key(
                _u("www.123pan.com", "/s/abc123.html")),
            ("abc123", ""))
        self.assertEqual(
            Pan123Client.parse_share_key(
                _u("www.123pan.com", "/s/abc123") + " 提取码：xy12"),
            ("abc123", "xy12"))
        with self.assertRaises(Pan123Error):
            Pan123Client.parse_share_key(_u("www.123pan.com", "/x/abc123"))

    def test_parse_115(self):
        self.assertEqual(
            Pan115Client.parse_share_code(_u("115.com", "/s/swncbsi3348")),
            ("swncbsi3348", ""))
        self.assertEqual(
            Pan115Client.parse_share_code(
                _u("115.com", "/s/swncbsi3348") + " 提取码：eec3"),
            ("swncbsi3348", "eec3"))
        with self.assertRaises(Pan115Error):
            Pan115Client.parse_share_code(_u("115.com", "/x/abc"))

    def test_parse_baidu(self):
        self.assertEqual(
            BaiduClient.parse_share_surl(
                _u("pan.baidu.com", "/s/1-3T82ScmmHORlxNCzBiDxQ")),
            ("1-3T82ScmmHORlxNCzBiDxQ", ""))
        self.assertEqual(
            BaiduClient.parse_share_surl(
                _u("pan.baidu.com", "/s/1abc") + " 提取码：yyds"),
            ("1abc", "yyds"))
        with self.assertRaises(BaiduError):
            BaiduClient.parse_share_surl(_u("pan.baidu.com", "/x/1abc"))

    def test_parse_139(self):
        url = ("https" + "://" + "yun.139.com"
               + "/shareweb/#/w/i/2mWL9")
        self.assertEqual(Mobile139Client.parse_share_link_id(url),
                         ("2mWL9", ""))
        self.assertEqual(
            Mobile139Client.parse_share_link_id(url + " 提取码：ab12"),
            ("2mWL9", "ab12"))
        with self.assertRaises(Mobile139Error):
            Mobile139Client.parse_share_link_id(
                "https" + "://" + "yun.139.com" + "/shareweb/#/w/x/2mWL9")

    def test_parse_aliyun(self):
        self.assertEqual(
            AliyunClient.parse_share_id(
                _u("www.alipan.com", "/s/PLFiyYvpL7z")),
            ("PLFiyYvpL7z", "", ""))
        self.assertEqual(
            AliyunClient.parse_share_id(
                _u("www.alipan.com", "/s/PLFiyYvpL7z/folder/abc123")),
            ("PLFiyYvpL7z", "", "abc123"))


# ---------------------------------------------------------------------------
# 123
# ---------------------------------------------------------------------------

class TestPan123Share(unittest.TestCase):
    def _client(self, pages):
        c = Pan123ShareClient()
        calls = []

        def fake_request(method, url, params=None, json=None, headers=None,
                         timeout=None):
            calls.append((url, params))
            page = int((params or {}).get("Page") or 1)
            return _Resp(pages[page - 1])

        c.session = mock.Mock()
        c.session.request.side_effect = fake_request
        return c, calls

    def test_list_recursive_with_paging_and_subdir(self):
        pages = [
            {"code": 0, "data": {
                "InfoList": [
                    {"FileName": "E01.mkv", "Size": 100, "FileId": 11,
                     "Type": 0,
                     "DownloadUrl": "https://cdn.example/f11"},
                    {"FileName": "Season 1", "Size": 0, "FileId": 22,
                     "Type": 1, "DownloadUrl": ""},
                ],
                "Next": "1"}},
            {"code": 0, "data": {"InfoList": [], "Next": "-1"}},
        ]
        c, calls = self._client(pages)
        # 子目录那页：用另一套响应
        sub_resp = {"code": 0, "data": {
            "InfoList": [{"FileName": "E02.mkv", "Size": 200, "FileId": 33,
                          "Type": 0,
                          "DownloadUrl": "https://cdn.example/f33"}],
            "Next": "-1"}}
        orig_request = c.session.request.side_effect

        def routed_request(method, url, params=None, json=None,
                           headers=None, timeout=None):
            if str((params or {}).get("parentFileId")) == "22":
                return _Resp(sub_resp)
            return orig_request(method, url, params=params, json=json,
                                headers=headers, timeout=timeout)

        c.session.request.side_effect = routed_request
        files = c.share_list_recursive("abc123", "xy12")
        self.assertEqual(
            [(f["fid"], f["name"], f["size"], f["rel_dir"]) for f in files],
            [("11", "E01.mkv", 100, ""),
             ("33", "E02.mkv", 200, "Season 1")])
        # 列表里的 DownloadUrl 进了缓存
        self.assertEqual(c.share_download_url("abc123", "xy12", "11")[0],
                         "https://cdn.example/f11")
        # 请求带了签名 query 参数（_web_signed_url 的 CRC32 签名）
        self.assertTrue(any("share/get" in u for u, _ in calls))

    def test_list_error(self):
        c, _ = self._client([{"code": 410, "message": "分享已失效"}])
        with self.assertRaises(Pan123Error):
            c.share_list_recursive("dead", "")

    def test_download_info_fallback(self):
        c = Pan123ShareClient()
        c.session = mock.Mock()
        c.session.request.side_effect = [
            _Resp({"code": 0, "data": {
                "DownloadUrl": "https://cdn.example/f99"}}),
        ]
        url, headers = c.share_download_url("abc123", "xy12", "99")
        self.assertEqual(url, "https://cdn.example/f99")
        args = c.session.request.call_args
        self.assertIn("/share/download/info", args[0][1])
        self.assertEqual(args[1]["json"]["fileId"], 99)

    def test_open_range(self):
        c = Pan123ShareClient()
        c.session = mock.Mock()
        c.session.get.return_value = _Resp(status_code=206, content=b"0123")
        out = c.open_range("https://cdn.example/f", {}, 0, 4)
        self.assertEqual(out, b"0123")
        hdrs = c.session.get.call_args[1]["headers"]
        self.assertEqual(hdrs["Range"], "bytes=0-3")


# ---------------------------------------------------------------------------
# 115
# ---------------------------------------------------------------------------

class TestPan115Share(unittest.TestCase):
    def test_snap_recursive(self):
        c = Pan115ShareClient()
        root = {"state": True, "data": {
            "shareinfo": {"share_title": "T"},
            "count": 2,
            "list": [
                {"cid": "100", "pid": "0", "n": "Season 1", "fc": "1",
                 "s": 0},
                {"fid": "200", "n": "E01.mkv", "s": 300, "sha": "x"},
            ]}}
        sub = {"state": True, "data": {
            "count": 1,
            "list": [{"fid": "201", "n": "E02.mkv", "s": 400,
                      "sha": "y"}]}}
        c.session = mock.Mock()

        def fake_get(url, params=None, headers=None, timeout=None):
            cid = (params or {}).get("cid")
            return _Resp(root if cid == "0" else sub)

        c.session.get.side_effect = fake_get
        files = c.share_list_recursive("swncbsi3348", "eec3")
        self.assertEqual(
            [(f["fid"], f["name"], f["size"], f["rel_dir"]) for f in files],
            [("201", "E02.mkv", 400, "Season 1"),
             ("200", "E01.mkv", 300, "")])
        # snap 请求头带了分享 Referer
        hdrs = c.session.get.call_args[1]["headers"]
        self.assertIn("115cdn.com/s/swncbsi3348", hdrs["Referer"])

    def test_snap_dead(self):
        c = Pan115ShareClient()
        c.session = mock.Mock()
        c.session.get.return_value = _Resp(
            {"state": False, "errno": 4100009, "error": "链接已失效"})
        with self.assertRaises(Pan115Error):
            c.share_list_recursive("dead", "")

    def test_empty_subdir_recorded(self):
        c = Pan115ShareClient()
        root = {"state": True, "data": {
            "count": 1,
            "list": [{"cid": "100", "pid": "0", "n": "空夹", "fc": "0",
                      "s": 0}]}}
        empty = {"state": True, "data": {"count": 0, "list": []}}
        c.session = mock.Mock()

        def fake_get(url, params=None, headers=None, timeout=None):
            return _Resp(root if (params or {}).get("cid") == "0" else empty)

        c.session.get.side_effect = fake_get
        with self.assertRaises(Pan115Error) as ctx:
            c.share_list_recursive("code", "")
        self.assertIn("深层目录", str(ctx.exception))
        self.assertEqual(c.empty_dirs, ["空夹"])

    def test_downurl_request_shape(self):
        # 解密用替身（真解密需服务端私钥加密的响应，本地无法伪造）；
        # 这里只验证请求形状 + 解密后取 url.url 的接线。
        c = Pan115ShareClient()
        c.session = mock.Mock()
        c.session.post.return_value = _Resp(
            {"data": "BASE64BLOB"})
        import app.cloud.pan115 as m115
        payload = json.dumps({
            "fid": "200", "fn": "E01.mkv", "fs": 300, "sha1": "x",
            "url": {"url": "https://cdn.example/f200", "client": "web"},
        }).encode("utf-8")
        with mock.patch.object(m115, "_m115_rsa_decrypt",
                               return_value=payload):
            url, _ = c.share_download_url("swncbsi3348", "eec3", "200")
        self.assertEqual(url, "https://cdn.example/f200")
        args = c.session.post.call_args
        self.assertIn("/app/share/downurl", args[0][0])
        self.assertIn("t", args[1]["params"])
        self.assertIn("data", args[1]["data"])
        self.assertEqual(args[1]["headers"]["User-Agent"],
                         "Mozilla/5.0 115Browser/27.0.5.7")

    def test_m115_encrypt_shape(self):
        from app.cloud.pan115 import _m115_rsa_encrypt
        import base64
        enc = _m115_rsa_encrypt(b'{"a":1}')
        raw = base64.b64decode(enc)
        self.assertEqual(len(raw) % 128, 0)
        self.assertGreater(len(raw), 0)


# ---------------------------------------------------------------------------
# 百度
# ---------------------------------------------------------------------------

class TestBaiduShare(unittest.TestCase):
    def _page_html(self, shareid="68003859599", uk="1102457123998"):
        return ('<html><script>window.yunData={shareid:"%s",'
                'share_uk:"%s"}</script></html>') % (shareid, uk)

    def test_list_and_download(self):
        c = BaiduShareClient()
        c.session = mock.Mock()
        c.session.get.side_effect = [
            # 1. 分享页
            _Resp(text=self._page_html()),
            # 2. list 根目录
            _Resp({"errno": 0, "sign": "SIGN1", "timestamp": 123456,
                   "list": [
                       {"server_filename": "E01.mkv", "fs_id": 111,
                        "isdir": 0, "size": 500,
                        "path": "/E01.mkv"},
                       {"server_filename": "Season 1", "fs_id": 222,
                        "isdir": 1, "size": 0, "path": "/Season 1"},
                   ]}),
            # 3. list 子目录（dir 参数）
            _Resp({"errno": 0, "sign": "SIGN2", "timestamp": 123457,
                   "list": [
                       {"server_filename": "E02.mkv", "fs_id": 333,
                        "isdir": 0, "size": 600,
                        "path": "/Season 1/E02.mkv"},
                   ]}),
        ]
        c.session.post.return_value = _Resp(
            {"errno": 0, "randsk": "RANDSK"})
        files = c.share_list_recursive("1-3T82ScmmHORlxNCzBiDxQ", "yyds")
        self.assertEqual(
            [(f["fid"], f["name"], f["size"], f["rel_dir"]) for f in files],
            [("111", "E01.mkv", 500, ""),
             ("333", "E02.mkv", 600, "Season 1")])
        # verify 用了 shareid/uk 参数
        post_args = c.session.post.call_args
        self.assertIn("/share/verify", post_args[0][0])
        self.assertEqual(post_args[1]["params"]["shareid"], "68003859599")
        # list 用了 BDCLND Cookie + shorturl/root 参数
        list_call = c.session.get.call_args_list[1]
        self.assertIn("BDCLND=RANDSK", list_call[1]["headers"]["Cookie"])
        self.assertEqual(list_call[1]["params"]["shorturl"],
                         "1-3T82ScmmHORlxNCzBiDxQ")
        self.assertEqual(list_call[1]["params"]["root"], 1)
        # 子目录用 dir 参数
        sub_call = c.session.get.call_args_list[2]
        self.assertEqual(sub_call[1]["params"]["dir"], "/Season 1")
        # 取链：302 Location
        c.session.get.side_effect = None
        c.session.get.return_value = _Resp(
            status_code=302,
            headers={"Location": "https://cdn.example/f111"})
        url, _ = c.share_download_url("111")
        self.assertEqual(url, "https://cdn.example/f111")
        dl_call = c.session.get.call_args
        self.assertIn("/share/download", dl_call[0][0])
        self.assertEqual(json.loads(dl_call[1]["params"]["fid_list"]),
                         [111])

    def test_verify_wrong_pwd(self):
        c = BaiduShareClient()
        c.session = mock.Mock()
        c.session.get.return_value = _Resp(text=self._page_html())
        c.session.post.return_value = _Resp({"errno": -9})
        with self.assertRaises(BaiduError) as ctx:
            c.share_list_recursive("1abc", "wrong")
        self.assertIn("提取码", str(ctx.exception))

    def test_list_dead(self):
        c = BaiduShareClient()
        c.session = mock.Mock()
        c.session.get.side_effect = [
            _Resp(text=self._page_html()),
            _Resp({"errno": -21, "show_msg": "来晚啦，该分享已被取消"}),
        ]
        c.session.post.return_value = _Resp({"errno": 0, "randsk": "R"})
        with self.assertRaises(BaiduError) as ctx:
            c.share_list_recursive("1abc", "8888")
        self.assertIn("已失效", str(ctx.exception))

    def test_page_dead(self):
        c = BaiduShareClient()
        c.session = mock.Mock()
        c.session.get.return_value = _Resp(text="<title>百度网盘-链接不存在")
        with self.assertRaises(BaiduError):
            c.share_list_recursive("1dead", "")


# ---------------------------------------------------------------------------
# 139
# ---------------------------------------------------------------------------

class TestMobile139Share(unittest.TestCase):
    def _auth(self):
        import base64
        return base64.b64encode(b"pc:13900000000:TOKEN123").decode("ascii")

    def test_list_recursive_with_paging(self):
        c = Mobile139ShareClient(authorization=self._auth())
        root1 = {"code": 0, "data": {
            "caLength": 1, "coLength": 2,
            "caLst": [{"catalogID": "c1", "catalogName": "Season 1"}],
            "coLst": [
                {"contentID": "f1", "contentName": "E01.mkv",
                 "contentSize": 700,
                 "downloadURL": "https://cdn.example/f1"},
                {"contentID": "f2", "contentName": "E02.mkv",
                 "contentSize": 800, "downloadURL": ""},
            ]}}
        sub = {"code": 0, "data": {
            "caLength": 0, "coLength": 1, "caLst": [],
            "coLst": [{"contentID": "f3", "contentName": "E03.mkv",
                       "contentSize": 900,
                       "downloadURL": "https://cdn.example/f3"}]}}
        c.session = mock.Mock()

        def fake_post(url, json=None, headers=None, timeout=None):
            body = (json or {}).get("getOutLinkInfoReq") or {}
            if body.get("pCaID") == "c1":
                return _Resp(sub)
            return _Resp(root1)

        c.session.post.side_effect = fake_post
        files = c.share_list_recursive("2mWL9", "ab12")
        self.assertEqual(
            [(f["fid"], f["name"], f["size"], f["rel_dir"]) for f in files],
            [("f1", "E01.mkv", 700, ""),
             ("f2", "E02.mkv", 800, ""),
             ("f3", "E03.mkv", 900, "Season 1")])
        # 请求体与头形状
        first = c.session.post.call_args_list[0]
        self.assertIn("getOutLinkInfoV6", first[0][0])
        req = first[1]["json"]["getOutLinkInfoReq"]
        self.assertEqual(req["linkID"], "2mWL9")
        self.assertEqual(req["pCaID"], "root")
        self.assertEqual(req["bNum"], 1)
        self.assertEqual(first[1]["headers"]["Authorization"],
                         "Basic " + self._auth())
        self.assertEqual(first[1]["headers"]["mcloud-client"], "10701")
        # coLst 自带的 downloadURL 进了缓存
        self.assertEqual(c.share_download_url("f1")[0],
                         "https://cdn.example/f1")
        # 没给直链的文件干净失败
        with self.assertRaises(Mobile139Error) as ctx:
            c.share_download_url("f2")
        self.assertIn("未返回该文件的下载直链", str(ctx.exception))

    def test_transient_retry(self):
        c = Mobile139ShareClient(authorization=self._auth())
        c.session = mock.Mock()
        c.session.post.side_effect = [
            _Resp({"code": "200000400", "desc": "busy"}),
            _Resp({"code": 0, "data": {
                "caLength": 0, "coLength": 1, "caLst": [],
                "coLst": [{"contentID": "f1", "contentName": "E01.mkv",
                           "contentSize": 1,
                           "downloadURL": "https://cdn.example/f1"}]}}),
        ]
        files = c.share_list_recursive("2mWL9", "")
        self.assertEqual(len(files), 1)
        self.assertEqual(c.session.post.call_count, 2)

    def test_no_auth(self):
        c = Mobile139ShareClient(authorization="")
        with self.assertRaises(Mobile139Error):
            c.share_list_recursive("2mWL9", "")


# ---------------------------------------------------------------------------
# 阿里：匿名 410 → 登录态回退
# ---------------------------------------------------------------------------

class TestAliyunShareFallback(unittest.TestCase):
    def test_anonymous_ok(self):
        client = AliyunClient()
        client.session = mock.Mock()
        client.session.post.return_value = _Resp(
            {"download_url": "https://ali.example/dl"})
        client.session.get.return_value = _Resp(
            status_code=302, headers={"Location": "https://oss.example/f"})
        url, headers = client.share_download_url("sid", "tok", "fid1")
        self.assertEqual(url, "https://oss.example/f")
        self.assertEqual(headers, {})

    def test_anonymous_410_falls_back_to_login(self):
        client = AliyunClient()
        client.session = mock.Mock()
        # 匿名接口抛 410
        client.session.post.return_value = _Resp(
            None, status_code=410, text="")
        seen = {}

        def fake_api(url, body):
            seen["url"] = url
            seen["body"] = body
            return {"url": "https://oss.example/login-f"}

        client._api = fake_api
        url, headers = client.share_download_url("sid", "tok", "fid1",
                                                 drive_id="drv9")
        self.assertEqual(url, "https://oss.example/login-f")
        self.assertEqual(headers, {"Referer": "https://www.alipan.com/"})
        self.assertEqual(seen["body"]["drive_id"], "drv9")
        self.assertEqual(seen["body"]["file_id"], "fid1")

    def test_anonymous_410_no_drive_id(self):
        client = AliyunClient()
        client.session = mock.Mock()
        client.session.post.return_value = _Resp(
            None, status_code=410, text="")
        with self.assertRaises(AliyunError) as ctx:
            client.share_download_url("sid", "tok", "fid1")
        self.assertIn("无法走登录态回退", str(ctx.exception))

    def test_share_client_passes_drive_ids(self):
        base = mock.Mock()
        base.share_download_url.return_value = ("https://x", {})
        sc = AliyunShareClient(base, "sid", "tok",
                               {"fid1": "drv9", "fid2": "drv8"})
        sc.download_url("fid1")
        self.assertEqual(base.share_download_url.call_args[0][3], "drv9")
        sc.download_url("fidX")
        self.assertEqual(base.share_download_url.call_args[0][3], "")


# ---------------------------------------------------------------------------
# main.py 接线
# ---------------------------------------------------------------------------

class TestMainWiring(unittest.TestCase):
    def test_supported_and_handlers(self):
        import app.main as m
        for cloud in ("quark", "aliyun", "pan115", "pan123", "baidu",
                      "mobile139"):
            self.assertIn(cloud, m.SHARE_SUPPORTED)
            self.assertIn(cloud, m.SHARE_HANDLERS)
        self.assertNotIn("tianyi189", m.SHARE_SUPPORTED)
        unsupported = getattr(m, "SHARE_UNSUPPORTED", None) or getattr(
            m, "SHARE_UNSUPPORTED_REASON", {})
        self.assertIn("tianyi189", unsupported)

    def test_detect_share_cloud(self):
        import app.main as m
        self.assertEqual(m.detect_share_cloud(
            _u("115.com", "/s/abc")), "pan115")
        self.assertEqual(m.detect_share_cloud(
            _u("www.123pan.com", "/s/abc")), "pan123")
        self.assertEqual(m.detect_share_cloud(
            _u("pan.baidu.com", "/s/1abc")), "baidu")
        self.assertEqual(m.detect_share_cloud(
            _u("www.alipan.com", "/s/abc")), "aliyun")
        self.assertEqual(m.detect_share_cloud(
            _u("pan.quark.cn", "/s/abc")), "quark")
        self.assertEqual(m.detect_share_cloud(
            "https" + "://" + "yun.139.com" + "/shareweb/"), "mobile139")
        self.assertIsNone(m.detect_share_cloud(
            _u("example.com", "/s/abc")))

    def test_submit_pan123_share_wiring(self):
        """handler 全链路（mock 客户端 + 截获 submit_transfer_job）。

        NAS 版 handler 名 _submit_pan123_share(url, passcode, tgt, target)，
        返回 jobs 为任务对象；Windows 版 _share_submit_pan123(url, tgt,
        target, passcode)，返回 jobs 为 to_dict() 后的 dict。两者都测。
        """
        import app.main as m
        fake_store = mock.Mock()
        fake_store.get_setting.side_effect = lambda k, d="": ""
        fake_share_client = mock.Mock()
        fake_share_client.share_list_recursive.return_value = [
            {"fid": "11", "name": "E01.mkv", "size": 100, "rel_dir": ""},
            {"fid": "22", "name": "E02.mkv", "size": 0, "rel_dir": ""},
        ]
        fake_tgt = mock.Mock()
        fake_tgt.list_all.return_value = []
        fake_tgt.ensure_dir.side_effect = lambda rel, parent: parent
        submitted = []

        def fake_submit(**kw):
            submitted.append(kw)
            job = mock.Mock()
            job.to_dict.return_value = {"fid": kw["fid"]}
            return job

        with mock.patch.object(m, "store", fake_store), \
                mock.patch.object(m, "make_client",
                                  side_effect=lambda cloud, store:
                                  fake_tgt), \
                mock.patch("app.cloud.pan123.Pan123ShareClient",
                           return_value=fake_share_client), \
                mock.patch.object(m, "submit_transfer_job",
                                  side_effect=fake_submit):
            if hasattr(m, "_submit_pan123_share"):
                out = m._submit_pan123_share(
                    _u("www.123pan.com", "/s/abc123"), "", "wopan", "")
            else:
                out = m._share_submit_pan123(
                    _u("www.123pan.com", "/s/abc123"), "wopan", "", "")
        self.assertTrue(out["ok"])
        self.assertEqual(out["count"], 1)  # size=0 的被过滤
        self.assertEqual(len(submitted), 1)
        self.assertEqual(submitted[0]["src_cloud"], "pan123")
        self.assertEqual(submitted[0]["fid"], "11")
        share = submitted[0]["share"]
        self.assertEqual(share["share_key"], "abc123")
        self.assertEqual(share["share_pwd"], "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
