"""中国联通云盘（WoPan / pan.wo.cn）客户端。

协议照 Alist 的 wopan 驱动 + wopan-sdk-go 移植，登录方式与 Alist 一致：
  * refresh_token（刷新令牌）+ access_token（访问令牌）双令牌
  * access_token 前 16 位作为 AES 密钥，CBC 模式，固定 IV
  * 请求参数加密、响应 data 解密

上传走 Upload2C —— 即 PC 端 / 网页端用的分片上传通道（不是老的单请求
PUT）。文件按 8MB 切成一个个分片逐片 POST，理论上文件大小无上限，
100G 也能传。配合 core.stream_source.QuarkStreamSource，可为任意大文件
提供「按 offset 读字节」的数据源，全程不落本地硬盘、内存恒定。

依赖：只用到 requests + 标准库。AES 为纯 Python 实现（vendor 里没有
cryptography，且安装脚本不执行 pip install，绝不能依赖外部加密库）。
"""

import base64
import hashlib
import json
import random
import re
import time

import requests

try:
    from ..core.stream_source import StreamReadError, http_range_get
except Exception:  # pragma: no cover
    class StreamReadError(Exception):
        pass

    http_range_get = None


class WoPanError(Exception):
    """联通云盘接口错误（已转中文）。"""


class WoPanAuthExpired(WoPanError):
    """令牌失效 / 需要重新授权。"""


# ---------------- 常量（对齐 wopan-sdk-go consts.go） ----------------
CLIENT_ID = "1001000021"
CLIENT_SECRET = "XFmi9GS2hzk98jGX"
APP_ID = "10000001"
BASE_URL = "https://panservice.mail.wo.cn"
DEFAULT_ZONE_URL = "https://tjupload.pan.wo.cn"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36 Edg/114.0.1823.37")
PART_SIZE = 8 * 1024 * 1024          # Upload2C 每片 8MB
IV = b"wNSOYIB1k1DjY5lA"            # 固定 IV（SDK crypto.go）

CH_USER = "api-user"                 # 登录/刷令牌通道
CH_HOME = "wohome"                   # 文件列表/目录通道
CH_CLOUD = "wocloud"                 # 上传通道

SPACE_PERSONAL = "0"                 # 个人云
SPACE_FAMILY = "1"                   # 家庭云

M_APP_QUERY_USER = "AppQueryUser"
M_APP_REFRESH_TOKEN = "AppRefreshToken"
M_QUERY_ALL_FILES = "QueryAllFiles"
M_GET_DOWNLOAD_URL_V2 = "GetDownloadUrlV2"  # 取下载直链（alist drivers/wopan Link）
M_CREATE_DIRECTORY = "CreateDirectory"
M_GET_ZONE_INFO = "GetZoneInfo"
M_CLASSIFY_RULE = "ClassifyRule"
M_FAMILY_CURRENT = "FamilyUserCurrentEncode"
M_UPLOAD2C = "upload2C"


# ---------------- 纯 Python AES-128-CBC（零依赖） ----------------
# AES S-box
_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]


def _xtime(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else (a << 1) & 0xff


def _mul(a, b):
    r = 0
    for _ in range(8):
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _key_expand(key):
    """AES-128 密钥扩展：返回 11 个 16 字节轮密钥。"""
    w = [list(key[i*4:(i+1)*4]) for i in range(4)]
    for i in range(4, 44):
        t = list(w[i-1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[x] for x in t]
            t[0] ^= _RCON[i // 4 - 1]
        w.append([w[i-4][j] ^ t[j] for j in range(4)])
    keys = []
    for r in range(11):
        keys.append([w[r*4+c][j] for c in range(4) for j in range(4)])
    return keys


def _encrypt_block(block, keys):
    s = list(block)
    _add_key(s, keys[0])
    for rnd in range(1, 10):
        s = [_SBOX[x] for x in s]
        s = _shift_rows(s)
        s = _mix_columns(s)
        _add_key(s, keys[rnd])
    s = [_SBOX[x] for x in s]
    s = _shift_rows(s)
    _add_key(s, keys[10])
    return bytes(s)


def _decrypt_block(block, keys):
    s = list(block)
    _add_key(s, keys[10])
    for rnd in range(9, 0, -1):
        s = _inv_shift_rows(s)
        s = [_INV_SBOX[x] for x in s]
        _add_key(s, keys[rnd])
        s = _inv_mix_columns(s)
    s = _inv_shift_rows(s)
    s = [_INV_SBOX[x] for x in s]
    _add_key(s, keys[0])
    return bytes(s)


def _add_key(s, k):
    for i in range(16):
        s[i] ^= k[i]


def _shift_rows(s):
    # state 按列存：s[r + 4c]
    return [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]


def _inv_shift_rows(s):
    return [
        s[0], s[13], s[10], s[7],
        s[4], s[1], s[14], s[11],
        s[8], s[5], s[2], s[15],
        s[12], s[9], s[6], s[3],
    ]


def _mix_columns(s):
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4*c:4*c+4]
        out[4*c]   = _mul(a0,2) ^ _mul(a1,3) ^ a2 ^ a3
        out[4*c+1] = a0 ^ _mul(a1,2) ^ _mul(a2,3) ^ a3
        out[4*c+2] = a0 ^ a1 ^ _mul(a2,2) ^ _mul(a3,3)
        out[4*c+3] = _mul(a0,3) ^ a1 ^ a2 ^ _mul(a3,2)
    return out


def _inv_mix_columns(s):
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4*c:4*c+4]
        out[4*c]   = _mul(a0,14) ^ _mul(a1,11) ^ _mul(a2,13) ^ _mul(a3,9)
        out[4*c+1] = _mul(a0,9) ^ _mul(a1,14) ^ _mul(a2,11) ^ _mul(a3,13)
        out[4*c+2] = _mul(a0,13) ^ _mul(a1,9) ^ _mul(a2,14) ^ _mul(a3,11)
        out[4*c+3] = _mul(a0,11) ^ _mul(a1,13) ^ _mul(a2,9) ^ _mul(a3,14)
    return out


def aes_cbc_encrypt(data, key, iv=IV):
    """AES-128-CBC 加密 + PKCS7 padding，返回密文字节。"""
    if isinstance(data, str):
        data = data.encode("utf-8")
    pad = 16 - (len(data) % 16)
    data = data + bytes([pad]) * pad
    keys = _key_expand(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i+16], prev))
        enc = _encrypt_block(blk, keys)
        out.extend(enc)
        prev = enc
    return bytes(out)


def aes_cbc_decrypt(data, key, iv=IV):
    """AES-128-CBC 解密 + 去 PKCS7 padding，返回明文字节。"""
    keys = _key_expand(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i+16]
        dec = _decrypt_block(blk, keys)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = blk
    pad = out[-1]
    if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
        out = out[:-pad]
    return bytes(out)


# ---------------- 客户端 ----------------

# ---------------- 联通 4444 改名：变形写法还原成真名 ----------------
_CJK = r"\u4e00-\u9fff"


def restore_wopan_dir_name(name):
    """把联通建目录时被 4444 拦下的变形写法还原成真名。

    只做三件事：去掉开头的单个拉丁字母+空格、去掉中文之间的点、去掉
    中文之间的空格。还原后为空、只剩 1~2 个字符、或与原名相同 → 还原
    失败，返回 ""（调用方改用数字名兜底，不要瞎猜名字）。
    正常名字（如“Season 1（HQ.DV.60fps）”）不受影响，返回 ""。
    """
    s = (name or "").strip()
    if not s:
        return ""
    s = re.sub(r"^[A-Za-z]\s+", "", s)
    s = re.sub(r"(?<=[%s])\.(?=[%s])" % (_CJK, _CJK), "", s)
    s = re.sub(r"(?<=[%s])\s+(?=[%s])" % (_CJK, _CJK), "", s)
    s = s.strip()
    if not s or len(s) < 3 or s == (name or "").strip():
        return ""
    return s


class WoPanClient:
    def __init__(self, refresh_token="", access_token="", family_id="",
                 on_token=None, timeout=60, on_log=None):
        self.refresh_token = (refresh_token or "").strip()
        self.access_token = (access_token or "").strip()
        self.family_id = (family_id or "").strip()
        self.on_token = on_token          # 回调(new_access, new_refresh) 供持久化
        self.on_log = on_log              # 回调(message, level)，改名事件记进控制台日志
        self.timeout = timeout
        self._zone_url = ""
        self._classify = None
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": UA})

    # ---------- 令牌 ----------
    @property
    def _key(self):
        """AES 密钥 = access_token 前 16 字节；不足则用固定填充补齐。"""
        k = self.access_token.encode("utf-8")[:16]
        if len(k) < 16:
            k = k + b"\x00" * (16 - len(k))
        return k

    def _enc(self, obj, channel):
        """加密请求参数 → base64 字符串。api-user 通道用固定 clientSecret。"""
        if obj is None:
            return ""
        raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        key = CLIENT_SECRET.encode("utf-8") if channel == CH_USER else self._key
        return base64.b64encode(aes_cbc_encrypt(raw, key)).decode("ascii")

    def _dec(self, text, channel):
        """解密响应 data（base64 字符串）→ 字符串。"""
        key = CLIENT_SECRET.encode("utf-8") if channel == CH_USER else self._key
        raw = aes_cbc_decrypt(base64.b64decode(text), key)
        return raw.decode("utf-8", "ignore")

    def has_login(self):
        return bool(self.access_token or self.refresh_token)

    def _header(self, key, channel):
        res_time = int(time.time() * 1000)
        req_seq = random.randint(100000, 108998)
        version = ""
        sign = hashlib.md5(
            f"{key}{res_time}{req_seq}{channel}{version}".encode("utf-8")
        ).hexdigest()
        return {"key": key, "resTime": res_time, "reqSeq": req_seq,
                "channel": channel, "sign": sign, "version": version}

    def _request(self, channel, key, param=None, other=None, retry=True):
        """发一次 dispatcher 请求，返回解密后的 data（dict/list）或 None。"""
        headers = {"Origin": "https://pan.wo.cn", "Referer": "https://pan.wo.cn/"}
        if self.access_token:
            headers["Accesstoken"] = self.access_token
        body = {}
        if other:
            body.update(other)
        if param is not None:
            body["param"] = self._enc(param, channel)
        payload = {"header": self._header(key, channel), "body": body}
        url = f"{BASE_URL}/{channel}/dispatcher"
        res = self._session.post(url, json=payload, headers=headers,
                                 timeout=self.timeout)
        if res.status_code != 200:
            raise WoPanError(f"联通云盘接口 HTTP {res.status_code}")
        try:
            j = res.json()
        except Exception:
            raise WoPanError("联通云盘返回的数据无法解析")
        if str(j.get("STATUS", "")) != "200":
            raise WoPanError(j.get("MSG") or "联通云盘接口返回异常")
        rsp = j.get("RSP") or {}
        code = str(rsp.get("RSP_CODE", ""))
        if code != "0000":
            # 9999 = 令牌过期，刷一次重试（api-user 通道不重试，避免递归）
            if code == "9999" and channel != CH_USER and retry:
                if self._do_refresh():
                    return self._request(channel, key, param, other, retry=False)
            desc = rsp.get("RSP_DESC") or "未知错误"
            if code in ("9999", "1006", "1007") or "登录" in desc or "token" in desc.lower():
                raise WoPanAuthExpired(f"联通云盘登录已失效（{code} {desc}），请重新获取令牌")
            raise WoPanError(f"联通云盘接口错误（{code}）：{desc}")
        data = rsp.get("DATA")
        if data in (None, ""):
            return None
        if isinstance(data, str):
            s = data.strip()
            if s.startswith('"') and s.endswith('"'):
                s = s[1:-1]
            # 先试明文 JSON
            try:
                return json.loads(s)
            except Exception:
                pass
            # DATA 常为裸 base64 密文（无引号包裹），主动解密
            try:
                dec = self._dec(s, channel)
                try:
                    return json.loads(dec)
                except Exception:
                    return dec
            except Exception:
                return s
        return data

    def _do_refresh(self):
        """用 refresh_token 换新的 access/refresh 令牌。返回 bool。"""
        if not self.refresh_token:
            return False
        try:
            data = self._request(CH_USER, M_APP_REFRESH_TOKEN, param={
                "refreshToken": self.refresh_token,
                "clientSecret": CLIENT_SECRET,
            }, other={"clientId": CLIENT_ID, "secret": True}, retry=False)
        except Exception:
            return False
        if not isinstance(data, dict):
            return False
        new_access = data.get("access_token") or data.get("accessToken") or ""
        new_refresh = data.get("refresh_token") or data.get("refreshToken") or self.refresh_token
        if not new_access or len(new_access) < 16:
            return False
        self.access_token = new_access
        self.refresh_token = new_refresh
        if self.on_token:
            try:
                self.on_token(new_access, new_refresh)
            except Exception:
                pass
        return True

    def refresh_credentials(self):
        """强制刷新一次令牌（自动刷新入口）。

        走已有 _do_refresh() 路径（refresh_token 换 access/refresh 令牌），
        换新后靠 on_token 回写保存。changed 表示令牌真的换新了。
        刷新未换新时再用 check_login() 校验现有令牌是否仍可用，如实上报。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self.refresh_token:
            return {"ok": False, "changed": False,
                    "message": "未配置联通 refresh_token，无法刷新"}
        old_access, old_refresh = self.access_token, self.refresh_token
        try:
            ok = self._do_refresh()
        except Exception as e:
            return {"ok": False, "changed": False,
                    "message": f"联通令牌刷新异常：{e}"}
        if ok:
            changed = (self.access_token != old_access
                       or self.refresh_token != old_refresh)
            return {"ok": True, "changed": changed,
                    "message": "联通令牌已自动刷新并保存" if changed
                               else "联通令牌刷新成功，令牌未变"}
        chk = self.check_login()
        if chk.get("ok"):
            return {"ok": True, "changed": False,
                    "message": "联通令牌仍有效，本次刷新未换新"}
        return {"ok": False, "changed": False,
                "message": chk.get("message") or "联通令牌刷新失败"}

    def check_login(self):
        """验证令牌可用性：能查到用户即视为登录成功。"""
        if not self.has_login():
            return {"ok": False, "message": "请先填写 refresh_token（刷新令牌）或 access_token（访问令牌）"}
        try:
            data = self._request(CH_USER, M_APP_QUERY_USER,
                                 param={"accessToken": self.access_token},
                                 other={"clientId": CLIENT_ID, "secret": True})
            uid = (data or {}).get("userId") if isinstance(data, dict) else None
            if uid:
                return {"ok": True, "message": f"联通云盘登录正常（用户 {uid})"}
            # 有些账号查询返回空体但不报错，视为可用
            return {"ok": True, "message": "联通云盘令牌有效"}
        except WoPanAuthExpired as e:
            return {"ok": False, "message": str(e)}
        except Exception as e:
            return {"ok": False, "message": f"联通云盘登录校验失败：{e}"}

    # ---------- 目录 ----------
    @property
    def space_type(self):
        return SPACE_FAMILY if self.family_id else SPACE_PERSONAL

    def _init_classify(self):
        if self._classify is not None:
            return
        try:
            data = self._request(CH_HOME, M_CLASSIFY_RULE, param={}, other={"key": True})
            self._classify = ((data or {}).get("fileTypes") or {}) if isinstance(data, dict) else {}
        except Exception:
            self._classify = {}

    def file_type(self, name):
        """按扩展名取 fileType，取不到返回 5（其它）。"""
        self._init_classify()
        ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
        info = (self._classify or {}).get(ext) or {}
        return str(info.get("type") or "5")

    def list_dir(self, dir_id="0", page=0, size=100):
        """列某目录，返回 (items, total)。item: {id,name,size,is_dir,fid}。"""
        param = {
            "spaceType": self.space_type,
            "directoryId": dir_id or "0",
            "pageNum": page,
            "pageSize": size,
            "sortRule": 1,
            "asc": 1,
            "clientId": CLIENT_ID,
        }
        if self.family_id:
            param["familyId"] = self.family_id
        data = self._request(CH_HOME, M_QUERY_ALL_FILES, param=param)
        if not isinstance(data, dict):
            return [], 0
        raw = data.get("files") or data.get("fileList") or []
        total = int(data.get("total") or data.get("totalCount") or len(raw) or 0)
        items = []
        for f in raw:
            if not isinstance(f, dict):
                continue
            # type==0 表示目录（见 alist types.go: file.Type == 0）。
            # 注意不能用 `f.get("type") or 1`——type=0 会被 or 吞成 1。
            tv = f.get("type")
            if tv is None:
                tv = f.get("fileType")
            is_dir = (tv is not None and int(tv or 0) == 0)
            # 兼容有的接口用 file 布尔字段：True=文件，False=目录
            if "file" in f and tv is None:
                is_dir = not bool(f.get("file"))
            items.append({
                "id": str(f.get("id") or f.get("fid") or ""),
                "fid": str(f.get("fid") or f.get("id") or ""),
                "name": str(f.get("name") or f.get("file_name") or ""),
                "size": int(f.get("size") or 0),
                "is_dir": is_dir,
            })
        return items, total

    def list_all(self, dir_id="0", max_pages=200):
        """分页拉完整个目录（只列当前层）。"""
        out, page = [], 0
        while page < max_pages:
            items, total = self.list_dir(dir_id, page, 100)
            out.extend(items)
            if len(items) < 100 or (total and len(out) >= total):
                break
            page += 1
        return out

    def list_dirs(self, dir_id="0"):
        """只返回子目录，供目标目录选择器用。"""
        return [x for x in self.list_all(dir_id) if x.get("is_dir")]

    def _find_dir_id(self, parent_id, name):
        """在 parent_id 下找同名子目录，找到返回 id，没找到返回 ""。"""
        try:
            for it in self.list_all(parent_id or "0"):
                if it.get("is_dir") and it.get("name") == name:
                    return str(it.get("id") or "")
        except Exception:
            pass
        return ""

    def _make_dir_once(self, parent_id, name):
        """调一次建目录接口，返回新建目录 id（不做任何改名重试）。"""
        param = {
            "spaceType": self.space_type,
            "parentId": parent_id or "0",
            "directoryName": name,
            "clientId": CLIENT_ID,
        }
        if self.family_id:
            param["familyId"] = self.family_id
        data = self._request(CH_HOME, M_CREATE_DIRECTORY, param=param)
        if isinstance(data, dict):
            return str(data.get("id") or data.get("directoryId") or "")
        return ""

    def _rename_log(self, message, level="info"):
        """改名事件记进控制台日志。on_log 未接时静默跳过；记日志绝不
        能影响传输。on_log 约定为 store.log(message, level)。"""
        fn = getattr(self, "on_log", None)
        if fn is None:
            return
        try:
            fn(message, level)
        except Exception:
            pass

    def make_dir(self, parent_id, name):
        """创建目录，返回新建目录 id。

        联通建目录报 4444（文件夹名含敏感词）时自动改名重试：先把变形
        写法还原成真名（如“D 大.生.意.人”→“大生意人”，已存在的真名
        目录直接复用）；还原不出来（变空、只剩 1~2 个字符、与原名相同）
        时改用数字名 1、2、3……（跳过已存在的）直到建成功为止；还原后
        的名字也被拒时同样落到数字名。非 4444 错误直接报出，不重试。
        返回的是实际建好（或复用）的目录 id，上层用这个 id 继续建子
        目录、传文件。

        每次 4444 和每次重试的结果都经 on_log 记进控制台日志；原名、
        真名、数字名全被拒时，异常消息里带完整改名轨迹（原名、试过的
        每个名字、最后的错误），上层任务错误和日志里都能看到。
        """
        try:
            return self._make_dir_once(parent_id, name)
        except WoPanError as e:
            if "4444" not in str(e):
                raise
            first_err = e
        # 4444：记下这次改名
        tried = [(name, "4444")]  # （名字，失败原因），供最终失败时对账
        self._rename_log(
            f"[联通改名] “{name}”建目录被拒（4444 敏感词），尝试改名",
            "warning")
        # 先还原真名
        restored = restore_wopan_dir_name(name)
        if restored:
            existing = self._find_dir_id(parent_id, restored)
            if existing:
                self._rename_log(
                    f"[联通改名] “{name}”→“{restored}”复用已有目录", "info")
                return existing
            try:
                nid = self._make_dir_once(parent_id, restored)
                self._rename_log(
                    f"[联通改名] “{name}”→“{restored}”已建好", "info")
                return nid
            except WoPanError as e:
                if "4444" not in str(e):
                    if "已存在" in str(e):
                        existing = self._find_dir_id(parent_id, restored)
                        if existing:
                            self._rename_log(
                                f"[联通改名] “{name}”→“{restored}”复用已有目录",
                                "info")
                            return existing
                    raise
                tried.append((restored, "4444"))
                self._rename_log(
                    f"[联通改名] “{restored}”也被拒（4444），改用数字名",
                    "warning")
                # 还原后的名字也被拒，落到数字名
        else:
            self._rename_log(
                f"[联通改名] “{name}”还原不出真名，改用数字名", "warning")
        # 数字名兜底：1、2、3……，跳过已存在的
        n = 1
        while n <= 100:
            num = str(n)
            if self._find_dir_id(parent_id, num):
                n += 1
                continue
            try:
                nid = self._make_dir_once(parent_id, num)
                self._rename_log(
                    f"[联通改名] “{name}”→“{num}”已建好", "info")
                return nid
            except WoPanError as e:
                if "4444" not in str(e):
                    if "已存在" in str(e):
                        n += 1
                        continue
                    raise
                tried.append((num, "4444"))
                self._rename_log(
                    f"[联通改名] 数字名“{num}”也被拒（4444）", "warning")
                n += 1
                continue
        # 全部失败：异常消息带完整轨迹（原名、试过的每个名字、最后的错误）
        parts = [f"“{nm}”（{rs}）" for nm, rs in tried if not nm.isdigit()]
        nums = [int(nm) for nm, _ in tried if nm.isdigit()]
        if nums:
            if len(nums) == 1:
                parts.append(f"“{nums[0]}”（4444）")
            elif nums == list(range(nums[0], nums[0] + len(nums))):
                parts.append(f"数字名“{nums[0]}”~“{nums[-1]}”（4444）")
            else:
                parts += [f"“{n}”（4444）" for n in nums]
        trail = "→".join(parts)
        msg = f"{first_err}；改名均失败：{trail}"
        self._rename_log(f"[联通改名] {msg}", "error")
        raise WoPanError(msg)

    def ensure_dir(self, rel_dir, parent_id="0"):
        """按相对路径逐级建目录，返回最末级 id。rel_dir 为空直接返回 parent_id。"""
        cur = parent_id or "0"
        if not rel_dir:
            return cur
        for seg in [s for s in str(rel_dir).split("/") if s]:
            # 先查是否已存在
            existing = None
            try:
                for it in self.list_all(cur):
                    if it.get("is_dir") and it["name"] == seg:
                        existing = it["id"]
                        break
            except Exception:
                existing = None
            if existing:
                cur = existing
            else:
                cur = self.make_dir(cur, seg) or cur
        return cur

    def _zone(self):
        if self._zone_url:
            return self._zone_url
        try:
            data = self._request(CH_HOME, M_GET_ZONE_INFO,
                                 param={"appId": APP_ID}, other={"key": True})
            self._zone_url = (data or {}).get("url") if isinstance(data, dict) else ""
        except Exception:
            self._zone_url = ""
        self._zone_url = self._zone_url or DEFAULT_ZONE_URL
        return self._zone_url

    # ---------- 下载直链（源） ----------
    def download_url(self, fid):
        """取文件下载直链。返回 (url, headers)。

        照 alist drivers/wopan Link + wopan-sdk-go GetDownloadUrlV2：
        wohome 通道 GetDownloadUrlV2，param {type:"1", fidList:[fid],
        clientId}，other {"secret": true}；返回 {list:[{fid, downloadUrl}]}。
        直链本身已带签名，Range 请求无需再带令牌。
        """
        data = self._request(
            CH_HOME, M_GET_DOWNLOAD_URL_V2,
            param={"type": "1", "fidList": [str(fid)], "clientId": CLIENT_ID},
            other={"secret": True})
        lst = []
        if isinstance(data, dict):
            lst = data.get("list") or []
        if not lst:
            raise WoPanError("联通云盘未返回下载直链（文件可能已被删除）")
        url = (lst[0] or {}).get("downloadUrl") or ""
        if not url:
            raise WoPanError("联通云盘返回的下载直链为空")
        return url, {}

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。"""
        if http_range_get is None:  # pragma: no cover
            raise WoPanError("流式读取模块未加载")
        return http_range_get(self._session, url, headers, offset, length,
                              timeout=timeout, err_cls=WoPanError)

    # ---------- 上传（Upload2C，8MB 分片，支持 100G，支持断点续传） ----------
    def upload_file(self, name, size, target_dir_id, source,
                    progress=None, content_type="", cancel=None, on_stage=None,
                    resume=None, on_resume_save=None):
        """把 source 的内容分片上传到联通云盘。

        source: 需提供 read_at(offset, length) -> bytes 的对象（UrlStreamSource），
                也可以是本地文件路径（此时内部按文件读）。
        progress: 回调 progress(sent, total)。
        cancel: 无参函数，返回 True 表示取消。
        on_stage: 回调 on_stage(stage, message) —— "upload"。
        resume: dict 或 None，上次失败留下的会话：
                {"unique_id","batch_no","part_size","total_parts",
                 "done_parts":[...],"target_dir_id","space_type","family_id",
                 "size","fid"}。Upload2C 没有查询已传分片的接口，续传靠复用
                服务端以 uniqueId 标识的上传会话、只补传缺的分片（uniqueId
                由客户端生成、同一会话内各分片共用；SDK 同款做法，失败分片
                用同一 uniqueId 重发即被服务端接受）。会话过期时补传完也拿
                不到 fid，此时静默丢弃、整文件从头重传，绝不因此报错。
                结构/大小/分片/目标位置/空间任一项对不上也直接丢弃重传。
                resume 里只有会话标识与分片进度，不含任何令牌/凭据。
        on_resume_save: 回调，每成功传完一片就调一次
                on_resume_save(更新后的 resume 字典)，供上层把进度写进
                数据库；为 None 时不调用。首次上传（resume=None）时也会调，
                这样中途失败后才有会话可续传。
        返回 {"fid": ..., "fast": False}。
        """
        if on_stage:
            on_stage("upload", "正在边下边传到联通云盘")
        size = int(size)
        target_dir_id = target_dir_id or "0"
        total_parts = max(1, (size + PART_SIZE - 1) // PART_SIZE)
        url = self._zone().rstrip("/") + "/openapi/client/" + M_UPLOAD2C

        def _part_size(idx):
            if idx < total_parts:
                return PART_SIZE
            return size - (total_parts - 1) * PART_SIZE

        # ---- 校验 resume：各项都对得上才能复用，否则静默丢弃、从头传 ----
        resume_ok = False
        resume_fid = ""
        resume_done = set()
        resume_unique_id = ""
        resume_batch_no = ""
        if isinstance(resume, dict):
            try:
                r_size = int(resume.get("size") or 0)
                r_part = int(resume.get("part_size") or 0)
                r_total = int(resume.get("total_parts") or 0)
                r_done = resume.get("done_parts") or []
                r_unique = str(resume.get("unique_id") or "")
                r_batch = str(resume.get("batch_no") or "")
                r_dir = str(resume.get("target_dir_id") or "0")
                r_space = str(resume.get("space_type") or "")
                r_family = str(resume.get("family_id") or "")
                if (r_size == size and r_part == PART_SIZE
                        and r_total == total_parts and r_unique and r_batch
                        and r_dir == target_dir_id
                        and r_space == self.space_type
                        and r_family == (self.family_id or "")
                        and isinstance(r_done, list)
                        and all(isinstance(i, int) and 1 <= i <= total_parts
                                for i in r_done)):
                    resume_ok = True
                    resume_done = set(r_done)
                    resume_unique_id = r_unique
                    resume_batch_no = r_batch
                    resume_fid = str(resume.get("fid") or "")
            except Exception:
                resume_ok = False
        # 全部片都已传完且上次已拿到 fid：上次其实已传完，直接返回，不再传。
        if resume_ok and resume_fid and len(resume_done) >= total_parts:
            if progress:
                progress(size, size)
            return {"fid": resume_fid, "fast": False}

        is_path = isinstance(source, str)
        f = open(source, "rb") if is_path else None
        finished = 0
        try:
            def _run(unique_id, batch_no, done):
                """传一轮：done 里的分片跳过，其余逐片 POST。
                返回服务端给的 fid（空表示本轮没组装出文件）。
                每片成功后调 on_resume_save 保存进度。"""
                nonlocal finished
                file_info = {
                    "spaceType": self.space_type,
                    "directoryId": target_dir_id,
                    "batchNo": batch_no,
                    "fileName": name,
                    "fileSize": size,
                    "fileType": self.file_type(name),
                }
                if self.family_id:
                    file_info["familyId"] = self.family_id
                file_info_enc = self._enc(file_info, CH_HOME)
                common = {
                    "uniqueId": unique_id,
                    "accessToken": self.access_token,
                    "fileName": name,
                    "psToken": "undefined",
                    "fileSize": str(size),
                    "totalPart": str(total_parts),
                    "channel": CH_CLOUD,
                    "directoryId": target_dir_id,
                    "fileInfo": file_info_enc,
                }
                done = set(done)
                finished = sum(_part_size(i) for i in done)
                fid = ""
                if progress and done:
                    progress(finished, size)
                for idx in range(1, total_parts + 1):
                    if cancel and cancel():
                        raise WoPanError("上传已取消")
                    if idx in done:
                        continue
                    offset = (idx - 1) * PART_SIZE
                    part_size = _part_size(idx)
                    if part_size <= 0:
                        break
                    if is_path:
                        f.seek(offset)
                        chunk = f.read(part_size)
                    else:
                        chunk = source.read_at(offset, part_size)
                    if not chunk:
                        raise WoPanError(f"读取分片 {idx} 得到空数据（源文件可能已失效）")
                    form = dict(common)
                    form["partSize"] = str(len(chunk))
                    form["partIndex"] = str(idx)
                    resp = self._session.post(
                        url, data=form,
                        files={"file": (name, chunk, content_type or "application/octet-stream")},
                        headers={"Origin": "https://pan.wo.cn",
                                 "Referer": "https://pan.wo.cn/", "User-Agent": UA},
                        timeout=self.timeout)
                    if resp.status_code != 200:
                        raise WoPanError(f"分片 {idx}/{total_parts} 上传失败：HTTP {resp.status_code}")
                    try:
                        j = resp.json()
                    except Exception:
                        raise WoPanError(f"分片 {idx}/{total_parts} 返回无法解析：{resp.text[:120]}")
                    if str(j.get("code", "")) != "0000":
                        msg = j.get("msg") or "未知错误"
                        if "token" in msg.lower() or "登录" in msg:
                            raise WoPanAuthExpired(f"联通云盘上传令牌失效：{msg}")
                        raise WoPanError(f"分片 {idx}/{total_parts} 上传失败：{msg}")
                    d = j.get("data") or {}
                    if isinstance(d, dict) and d.get("fid"):
                        fid = str(d["fid"])
                    done.add(idx)
                    finished += len(chunk)
                    if progress:
                        progress(finished, size)
                    if on_resume_save:
                        try:
                            on_resume_save({
                                "unique_id": unique_id,
                                "batch_no": batch_no,
                                "part_size": PART_SIZE,
                                "total_parts": total_parts,
                                "done_parts": sorted(done),
                                "target_dir_id": target_dir_id,
                                "space_type": self.space_type,
                                "family_id": self.family_id or "",
                                "size": size,
                                "fid": fid,
                            })
                        except Exception:
                            pass
                return fid

            if resume_ok:
                fid = _run(resume_unique_id, resume_batch_no, resume_done)
                if fid:
                    return {"fid": fid, "fast": False}
                # 补传完仍拿不到 fid：服务端会话已过期，静默丢弃、从头重传。
            unique_id = str(int(time.time() * 1000)) + "_" + "".join(
                random.choice("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
                for _ in range(6))
            batch_no = time.strftime("%Y%m%d%H%M%S")
            fid = _run(unique_id, batch_no, set())
            return {"fid": fid, "fast": False}
        except (StreamReadError, WoPanAuthExpired):
            raise
        except Exception as e:
            raise WoPanError(f"上传失败（已完成 {finished}/{size} 字节）：{e}")
        finally:
            if f is not None:
                try:
                    f.close()
                except Exception:
                    pass

    def delete_files(self, dir_ids=None, file_ids=None):
        """删除联通云盘文件/目录（用于删源，若源在联通）。一般不用。"""
        param = {
            "spaceType": self.space_type,
            "dirList": dir_ids or [],
            "fileList": file_ids or [],
            "clientId": CLIENT_ID,
        }
        if self.family_id:
            param["familyId"] = self.family_id
        return self._request(CH_HOME, "DeleteFile", param=param)

    def delete_file(self, file_id):
        """删除单个文件（供搬运成功后删源）。"""
        self.delete_files(file_ids=[file_id])
        return True
