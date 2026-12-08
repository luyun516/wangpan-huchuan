"""115 网盘客户端（Cookie 登录）。

登录方式（Cookie 粘贴，不做扫码）：
  用户在浏览器里登录 115.com 后，复制整段 Cookie，粘贴到配置里的
  pan115_cookie 框。驱动只取其中四个字段：
      UID（用户 id）、CID（凭证 id）、SEID（会话 id）、KID（密钥 id，有就一起取）
  也可以只贴 "UID=..; CID=..; SEID=..; KID=.." 这种键值串。
  缺哪个字段，check_login 会直接报出来。Cookie 失效只能重新登录再复制，
  115 没有刷新接口。
  扫码登录这次不做：115 扫码要走另一套接口（passport 二维码 + 轮询），
  与 Cookie 客户端不兼容，先只做 Cookie。

接口与参数来源（2026-12-03 调研，见 ~/workspace/pan115-research/）：
  * 115driver（sheltonzhu/115driver，Go）：列目录、取下载链接、上传、
    m115 加密（pkg/crypto/m115）、ECDH 上传加密（pkg/crypto/ec115）。
  * 115cli（0.3.3，Python）：CookieAuth、list/download/upload 的接口地址
    与参数、OSS 分片上传、sample 简易上传。
  * Alist drivers/115：接口地址交叉核对。
  * p115cipher（PyPI 0.0.6，纯 Python）：m115 / ECDH-AES 的参考实现，
    本模块的加密原语按它与 115driver 的公开算法重写（只用标准库），
    并用它作测试比对（不随工具发布、不依赖它）。

本模块的 id 模型：
  * 文件 id = fid（数字串），目录 id = cid（数字串），根目录 cid = "0"。
  * list_all 会把 pickcode（下载用）缓存在内存里；download_url 优先用缓存，
    缓存未命中且 id 不是 pickcode 时会明确报错（搬运流程总会先列目录，
    正常情况下不会走到这一步）。

已知限制：
  * 阿里云 WAF：115 接口偶尔返回 HTTP 405 + text/html（含 aliyun.com /
    alicdn.com），这是服务端风控拦截，不是 Cookie 问题；驱动会识别并报
    “触发 WAF，请稍后再试”，调用方可稍后重试。
  * 下载直链：取链和下载要用同一个 User-Agent（115driver 注释：CDN 直链
    可能与取链时用的 UA 绑定），本模块 download_url 返回的 headers 就是
    取链时用的那一套，open_range 必须原样带上。
  * 秒传：上传先调 initupload 做 SHA1 预检；文件已在 115 服务器上时直接
    命中（fast=True），不传数据。2MB 以下的文件不走秒传预检（115cli 的
    MIN_INSTANT_UPLOAD_SIZE），直接走简易上传。
  * 上传走阿里云 OSS（华南深圳 oss-cn-shenzhen）：先 initupload 拿
    bucket/object/callback，再拿 STS 令牌（gettoken.php）做 OSS v1 签名
    （HMAC-SHA1），16MB 一片分片上传，最后 Complete 时带回调确认。
    单文件上限 150GB；分片 16MB；超过 32MB 用分片上传（115cli 的阈值）。
  * 断点续传：分片上传就是标准 OSS multipart，续传是真的——保存
    upload_id / bucket / object / callback，重试时拿新 STS 令牌调
    OSS ListParts 验证会话、只传缺的分片；会话失效（404）时静默
    丢弃重走 initupload。STS 令牌每次重取，绝不进续传数据。
  * 上传加密：initupload 的表单用 AES-128-CBC 加密（ECDH 密钥协商）。
    客户端不做真正的 P-224 ECDH 运算——直接用 p115cipher / 115cli 里那套
    固定密钥对的派生值（AES_PUBKEY / AES_KEY / AES_IV，见下文常量注释）：
    固定公钥发给服务端，服务端用同一把固定私钥派生出相同的 AES 密钥/IV，
    两边加解密一致。这是 115cli 在用的做法；如果 115 轮换了服务端密钥对，
    这套固定值会失效，届时 initupload 解密失败，驱动会自动落到简易上传
    （16MB 以下）或明确报错（16MB 以上）。
  * m115（下载链接加解密）：RSA-1024 公钥 + XOR，纯标准库实现；加密时用
    固定 16 字节零密钥（与 p115cipher 默认一致），结果确定、可与参考实现
    逐字节比对。解密时密钥从密文前 16 字节读出（服务端用请求里带的密钥
    加密响应，见 115driver download.go）。
  * preID（前 128KB 的 SHA1）：115driver 的 UploadSHA1 要求传，但实际
    initupload 表单与 token 里都不用它（GenerateToken 的 MD5 输入里没有
    preID，p115cipher 的 make_upload_payload 同样没有），本模块只算整文件
    SHA1，不单独算 preID。
  * 未实测：没有真实 115 账号，以下均未发过真请求——登录校验、列目录、
    下载直链、上传（含秒传/分片/简易）全是按三方源码实现的；加密原语
    （AES/LZ4/m115/RSA/token）已用 p115cipher 作比对测试通过（见文末）。
    首次使用前务必先用小文件走一遍“登录自检 → 列目录 → 传一个小文件”，
    确认无误再搬大文件。
"""

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
import xml.etree.ElementTree as ET
from email.utils import formatdate
from urllib.parse import urlencode, urlsplit, urlunsplit

import requests

from ..core.cookie_util import merge_cookie_string, response_cookie_pairs

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

WEB_HOST = "https://115.com"
MY_HOST = "https://my.115.com"
WEBAPI_HOST = "https://webapi.115.com"
PROAPI_HOST = "https://proapi.115.com"
UPLB_HOST = "https://uplb.115.com"
OSS_ENDPOINT = "oss-cn-shenzhen"

# 115cli 的网页 UA（取下载链接与下载文件共用，见文末限制）与 App UA（上传用）。
WEB_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36")
APP_UA = ("Mozilla/5.0 115disk/99.99.99.99 115Browser/99.99.99.99 "
          "115wangpan_android/99.99.99.99")
APP_VERSION = "99.99.99.99"
REFERER = "https://115.com/"

MAX_ATTEMPTS = 3          # 网络异常 / 5xx 的重试次数（与 baidu.py 一致）
LIST_LIMIT = 1150         # 列目录单页上限（115 接口最大值）
HASH_STEP = 8 * 1024 * 1024   # 算 SHA1 / 读源文件的步长
PART_SIZE = 16 * 1024 * 1024  # OSS 分片大小（115cli MULTIPART_UPLOAD_PART_SIZE）
MULTIPART_THRESHOLD = 32 * 1024 * 1024  # 超过该大小用分片上传
INSTANT_MIN_SIZE = 2 * 1024 * 1024      # 低于该大小不做秒传预检
SIMPLE_UPLOAD_LIMIT = 16 * 1024 * 1024  # 简易上传只用于 16MB 以下
MAX_FILE_SIZE = 150 * 1024 * 1024 * 1024  # 115 单文件上限 150GB

# --- m115（下载链接加解密）的公开常量：115driver pkg/crypto/m115 ---
# RSA-1024 公钥（N、E=0x10001），与 p115cipher 的 RSA_PUBKEY_PAIR 一致。
_RSA_N = int(
    "8686980c0f5a24c4b9d43020cd2c22703ff3f450756529058b1cf88f09b86021"
    "36477198a6e2683149659bd122c33592fdb5ad47944ad1ea4d36c6b172aad633"
    "8c3bb6ac6227502d010993ac967d1aef00f0c8e038de2e4d3bc2ec368af2e9f1"
    "0a6f1eda4f7262f136420c07c331b871bf139f74f3010e3c4fe57df3afb71683", 16)
_RSA_E = 0x10001
# XOR 派生种子（144 字节，115driver xorKeySeed / p115cipher G_kts）。
_XOR_KEY_SEED = bytes.fromhex(
    "f0e569aebfdcbf8a1a45e8be7da673b8de8fe7c445da86c49b648b146ab4f1aa"
    "3801359e26692c86006b4fa5363462a62a966818f24afdbd6b978f4d8f8913b7"
    "6c8e93ed0e0d483ed72f88d8fefe7e8650954fd1eb832634db667b9c7e9d7a81"
    "32eab633de3aa95934663baaba816048b9d5819cf86c8477ff5478265fbee81e"
    "369f34805c452c9b76d51b8fccc3b8f5")
# m115 的客户端 XOR 密钥（12 字节，115driver xorClientKey / p115cipher G_key_l）。
_XOR_CLIENT_KEY = bytes.fromhex("7806ad4c33865d184c013f46")
# 默认随机密钥（16 字节全 0）派生出的 4 字节 XOR 密钥（p115cipher RSA_KEY）：
# rsa_gen_key(16 字节 0, 4) = 8d a5 a5 8d。加密默认用它，结果确定。
_RSA_KEY = bytes.fromhex("8da5a58d")

# --- 上传加密（ECDH-AES）的固定密钥对派生值：p115cipher / 115cli ---
# 115cli 不做真正的 P-224 ECDH：它用一把固定密钥对，公钥（压缩格式，30 字节）
# 放进 token 发给服务端，服务端用对应的固定私钥派生出相同的共享密钥；
# 共享密钥前 16 字节作 AES key、后 16 字节作 IV（与 115driver 的
# key=secret[:16]、iv=secret[len-16:] 一致，注意两者有 4 字节重叠）。
# 下面的 AES_KEY / AES_IV 就是那把固定密钥对派生出的值（p115cipher 常量）。
_AES_PUBKEY = bytes.fromhex(
    "1d030e80a178dceec" "ecda377de128d8e" "d9ddcf55ae61ed46" "ea121a1cfc81")
_AES_KEY = bytes.fromhex("fb1a19d652f5aaf7bc651d0f69bf422f")
_AES_IV = bytes.fromhex("69bf422f49960550a0ad44ec3446cb4c")
_CRC_SALT = b"^j>WD3Kr?J2gLFjD4W2y@"
_MD5_SALT = b"Qclm8MGWUv59TnrR0XPg"


class Pan115Error(Exception):
    """115 网盘接口错误（已转成人话）。"""


class _ResumeStale(Exception):
    """内部异常：保存的断点续传会话已失效（OSS UploadId 不存在/已过期），
    调用方应静默丢弃旧会话、重走 initupload 全新上传。只在续传路径内
    使用，不向外暴露。"""

# ---------------------------------------------------------------------------
# 加密原语（只用标准库；与 p115cipher / 115driver 的公开算法一致）
# ---------------------------------------------------------------------------

# --- GF(2^8) 与 AES-128（FIPS-197），S-box 在导入时由域运算生成 ---

def _gf_mul(a, b):
    """GF(2^8) 乘法，模多项式 x^8+x^4+x^3+x+1（0x11b）。"""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_pow(a, e):
    r = 1
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sbox():
    sbox = []
    inv_sbox = [0] * 256
    for i in range(256):
        inv = 0 if i == 0 else _gf_pow(i, 254)
        s = (inv ^ _rotl8(inv, 1) ^ _rotl8(inv, 2)
             ^ _rotl8(inv, 3) ^ _rotl8(inv, 4) ^ 0x63)
        sbox.append(s)
        inv_sbox[s] = i
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _build_sbox()
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _aes_expand_key(key):
    """AES-128 密钥扩展：返回 11 轮密钥，每轮 16 字节。"""
    w = [list(key[i * 4:(i + 1) * 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(w[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4 - 1],
                    _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        w.append([w[i - 4][j] ^ temp[j] for j in range(4)])
    round_keys = []
    for r in range(11):
        rk = bytearray(16)
        for c in range(4):
            for row in range(4):
                rk[4 * c + row] = w[4 * r + c][row]
        round_keys.append(bytes(rk))
    return round_keys


def _aes_encrypt_block(block, round_keys):
    """AES-128 单块加密（state 列优先：s[4*列+行]）。"""
    s = bytearray(block)

    def add_rk(r):
        rk = round_keys[r]
        for i in range(16):
            s[i] ^= rk[i]

    def sub():
        for i in range(16):
            s[i] = _SBOX[s[i]]

    def shift():
        t = bytes(s)
        for row in range(4):
            for c in range(4):
                s[4 * c + row] = t[4 * ((c + row) % 4) + row]

    def mix():
        for c in range(4):
            a = s[4 * c:4 * c + 4]
            s[4 * c + 0] = _gf_mul(a[0], 2) ^ _gf_mul(a[1], 3) ^ a[2] ^ a[3]
            s[4 * c + 1] = a[0] ^ _gf_mul(a[1], 2) ^ _gf_mul(a[2], 3) ^ a[3]
            s[4 * c + 2] = a[0] ^ a[1] ^ _gf_mul(a[2], 2) ^ _gf_mul(a[3], 3)
            s[4 * c + 3] = _gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ _gf_mul(a[3], 2)

    add_rk(0)
    for r in range(1, 10):
        sub()
        shift()
        mix()
        add_rk(r)
    sub()
    shift()
    add_rk(10)
    return bytes(s)


def _aes_decrypt_block(block, round_keys):
    """AES-128 单块解密。"""
    s = bytearray(block)

    def add_rk(r):
        rk = round_keys[r]
        for i in range(16):
            s[i] ^= rk[i]

    def inv_sub():
        for i in range(16):
            s[i] = _INV_SBOX[s[i]]

    def inv_shift():
        t = bytes(s)
        for row in range(4):
            for c in range(4):
                s[4 * c + row] = t[4 * ((c - row) % 4) + row]

    def inv_mix():
        for c in range(4):
            a = s[4 * c:4 * c + 4]
            s[4 * c + 0] = (_gf_mul(a[0], 14) ^ _gf_mul(a[1], 11)
                            ^ _gf_mul(a[2], 13) ^ _gf_mul(a[3], 9))
            s[4 * c + 1] = (_gf_mul(a[0], 9) ^ _gf_mul(a[1], 14)
                            ^ _gf_mul(a[2], 11) ^ _gf_mul(a[3], 13))
            s[4 * c + 2] = (_gf_mul(a[0], 13) ^ _gf_mul(a[1], 9)
                            ^ _gf_mul(a[2], 14) ^ _gf_mul(a[3], 11))
            s[4 * c + 3] = (_gf_mul(a[0], 11) ^ _gf_mul(a[1], 13)
                            ^ _gf_mul(a[2], 9) ^ _gf_mul(a[3], 14))

    add_rk(10)
    for r in range(9, 0, -1):
        inv_shift()
        inv_sub()
        add_rk(r)
        inv_mix()
    inv_shift()
    inv_sub()
    add_rk(0)
    return bytes(s)


def _pkcs7_pad(data):
    n = 16 - (len(data) % 16)
    return data + bytes([n]) * n


def _pkcs7_unpad(data):
    if not data:
        raise ValueError("AES 解密结果为空")
    n = data[-1]
    if n < 1 or n > 16 or data[-n:] != bytes([n]) * n:
        raise ValueError("AES 解密后填充校验失败（密钥可能已失效）")
    return data[:-n]


def _aes_cbc_encrypt(data, key, iv):
    """AES-128-CBC 加密（PKCS#7 填充）。"""
    rk = _aes_expand_key(key)
    data = _pkcs7_pad(data)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        enc = _aes_encrypt_block(blk, rk)
        out += enc
        prev = enc
    return bytes(out)


def _aes_cbc_decrypt(data, key, iv):
    """AES-128-CBC 解密（去 PKCS#7 填充）。"""
    if len(data) % 16:
        raise ValueError("AES 解密：密文长度不是 16 的倍数")
    rk = _aes_expand_key(key)
    out = bytearray()
    prev = iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        dec = _aes_decrypt_block(blk, rk)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = blk
    return _pkcs7_unpad(bytes(out))


# --- m115 的 XOR 派生与 RSA ---

def _xor_derive_key(seed, size):
    """115driver xorDeriveKey / p115cipher rsa_gen_key。"""
    key = bytearray(size)
    for i in range(size):
        x = (seed[i] + _XOR_KEY_SEED[size * i]) & 0xFF
        key[i] = _XOR_KEY_SEED[size * (size - i - 1)] ^ x
    return bytes(key)


def _xor_transform(data, key):
    """115driver xorTransform / p115cipher xor：前 len%4 字节用 key 开头，
    其余部分 key 从头循环。"""
    out = bytearray(data)
    n = len(out)
    klen = len(key)
    mod = n % 4
    for i in range(mod):
        out[i] ^= key[i % klen]
    for i in range(mod, n):
        out[i] ^= key[(i - mod) % klen]
    return bytes(out)


def _m115_rsa_encrypt(data, rand_key=None):
    """m115 加密：buf = rand_key(16) + input；XOR 派生密钥、反转、XOR 客户端
    密钥后 RSA-1024 公钥加密（117 字节一块，PKCS#1 v1.5 填充，填充字节固定
    用 0x02，与 p115cipher 一致——结果确定，可与参考实现逐字节比对）。
    默认 rand_key 为 16 字节 0（p115cipher 默认），如需随机密钥可传入。"""
    if rand_key is None:
        rand_key = b"\x00" * 16
    key = _xor_derive_key(rand_key, 4)
    tmp = _xor_transform(data, key)[::-1]
    buf = rand_key + _xor_transform(tmp, _XOR_CLIENT_KEY)
    out = bytearray()
    for i in range(0, len(buf), 117):
        chunk = buf[i:i + 117]
        padded = b"\x00" + b"\x02" * (128 - 2 - len(chunk)) + b"\x00" + chunk
        out += pow(int.from_bytes(padded, "big"), _RSA_E,
                   _RSA_N).to_bytes(128, "big")
    return base64.b64encode(bytes(out)).decode("ascii")


def _m115_rsa_decrypt(b64data):
    """m115 解密：RSA 公钥“解密”（与加密同用公钥指数 e），去填充后，
    密钥从密文前 16 字节读出（服务端用请求里带的密钥加密响应），
    再按加密的逆序还原。"""
    raw = base64.b64decode(b64data)
    out = bytearray()
    for i in range(0, len(raw), 128):
        block = raw[i:i + 128]
        m = pow(int.from_bytes(block, "big"), _RSA_E, _RSA_N)
        b = m.to_bytes((m.bit_length() + 7) // 8, "big")
        idx = b.find(b"\x00")
        out += b[idx + 1:] if idx >= 0 else b
    if len(out) < 16:
        raise ValueError("m115 解密结果过短")
    rand_key = bytes(out[:16])
    tmp = _xor_transform(bytes(out[16:]),
                         _xor_derive_key(rand_key, 12))[::-1]
    return _xor_transform(tmp, _xor_derive_key(rand_key, 4))


# --- LZ4 块解压（115 上传初始化响应的解密后是 LZ4 帧） ---

def _lz4_block_decompress(src, expected=-1):
    """解压一个 LZ4 块（不含帧头）。与 p115cipher 的纯 Python 版同语义；
    match 可与输出重叠，逐字节复制保证正确。"""
    src = memoryview(src)
    n = len(src)
    pos = 0
    out = bytearray()
    while pos < n:
        token = src[pos]
        pos += 1
        lit_len = token >> 4
        if lit_len == 15:
            while pos < n and src[pos] == 255:
                lit_len += 255
                pos += 1
            if pos < n:
                lit_len += src[pos]
                pos += 1
        if lit_len:
            out += src[pos:pos + lit_len]
            pos += lit_len
        if pos >= n:
            break
        offset = src[pos] | (src[pos + 1] << 8)
        pos += 2
        match_len = token & 0x0F
        if match_len == 15:
            while pos < n and src[pos] == 255:
                match_len += 255
                pos += 1
            if pos < n:
                match_len += src[pos]
                pos += 1
        match_len += 4
        if offset == 0 or offset > len(out):
            raise ValueError("LZ4 解压失败：偏移越界")
        start = len(out) - offset
        for _ in range(match_len):
            out.append(out[start])
            start += 1
    return bytes(out)


def _lz4_decompress_framed(data):
    """115 的 LZ4 帧：重复 [2 字节小端长度][LZ4 块]，每块最多解出 0x2000 字节。
    与 p115cipher lz4_decompress 同语义。"""
    out = bytearray()
    src = memoryview(data)
    while len(src) > 2:
        block_len = src[0] | (src[1] << 8)
        if block_len == 0:
            break
        out += _lz4_block_decompress(bytes(src[2:2 + block_len]), 0x2000)
        src = src[2 + block_len:]
    return bytes(out)


# --- 上传初始化的 ECDH token 与表单 ---

def _ecdh_encode_token(t_sec):
    """p115cipher ecdh_encode_token：48 字节 token（固定公钥 + 秒级时间戳
    + CRC32），base64 编码。r1/r2 取 0（不做 XOR 混淆，服务端照样认）。"""
    token = bytearray()
    token += _AES_PUBKEY[:15]
    token += b"\x00s\x00\x00\x00"
    token += int(t_sec).to_bytes(4, "little")
    token += _AES_PUBKEY[15:]
    token += b"\x00\x01\x00\x00\x00"
    token += (binascii.crc32(_CRC_SALT + bytes(token)) & 0xFFFFFFFF).to_bytes(
        4, "little")
    return base64.b64encode(bytes(token)).decode("ascii")


def _make_upload_payload(payload):
    """p115cipher make_upload_payload：算 sig 与 token，表单按 key 排序、
    去掉空值后 urlencode，再 AES-128-CBC 加密。
    返回 {"params": {"k_ec": token}, "data": <加密后的表单字节>}。
    注意：t 用秒（115cli），与 Go 版的毫秒不同，但 token 与表单用同一个 t，
    服务端两种都认。"""
    t = int(time.time())
    payload["t"] = t
    sig_h = hashlib.sha1(str(payload["userkey"]).encode("ascii"))
    inner = hashlib.sha1(
        "{userid}{fileid}{target}0".format_map(payload).encode("ascii"))
    sig_h.update(binascii.b2a_hex(inner.digest()))
    sig_h.update(b"000000")
    payload["sig"] = sig_h.hexdigest().upper()
    tok = hashlib.md5(_MD5_SALT)
    tok.update("{fileid}{filesize}{sign_key}{sign_val}{userid}{t}"
               .format_map(payload).encode("ascii"))
    tok.update(binascii.b2a_hex(
        hashlib.md5(str(payload["userid"]).encode("ascii")).digest()))
    tok.update(str(payload["appversion"]).encode("ascii"))
    payload["token"] = tok.hexdigest()
    form = urlencode(sorted(
        (k, v) for k, v in payload.items() if v)).encode("latin-1")
    return {"params": {"k_ec": _ecdh_encode_token(t)},
            "data": _aes_cbc_encrypt(form, _AES_KEY, _AES_IV)}

# ---------------------------------------------------------------------------
# Cookie 解析
# ---------------------------------------------------------------------------

_COOKIE_REQUIRED = ("UID", "CID", "SEID")
_COOKIE_OPTIONAL = ("KID",)


def _parse_cookie(raw):
    """解析用户粘贴的 Cookie：整段浏览器 Cookie 或 "UID=..; CID=..; …" 键值串。
    返回 (fields, missing)：fields 为 {UID, CID, SEID, KID?}，missing 为缺失
    的必填字段名列表。键名不区分大小写；值原样保留（含 "=" 的值按第一个
    "=" 切分，不会截断）。"""
    fields = {}
    for part in (raw or "").split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().upper()
        v = v.strip().strip('"')
        if k in _COOKIE_REQUIRED or k in _COOKIE_OPTIONAL:
            if v and k not in fields:
                fields[k] = v
    missing = [k for k in _COOKIE_REQUIRED if k not in fields]
    return fields, missing


# ---------------------------------------------------------------------------
# 客户端
# ---------------------------------------------------------------------------

class Pan115Client:
    """115 网盘客户端。cookie 为 115.com 登录后复制的整段 Cookie 字符串
    （须含 UID / CID / SEID，KID 有就一起取）。"""

    def __init__(self, cookie="", timeout=30, on_cookie=None):
        self.cookie_raw = (cookie or "").strip()
        self.timeout = timeout
        # on_cookie(new_cookie)：服务端下发新 Cookie 且合并后有变化时回调，
        # 调用方负责持久化（见 core/clouds.py 工厂）。
        self.on_cookie = on_cookie
        self.session = requests.Session()
        # pickcode / sha 缓存：list_all 时顺手记下，供 download_url / 上传后
        # 校验用（与 baidu.py 缓存 fs_id 的做法一致）。
        self._pickcode = {}
        self._sha = {}
        self._fields, self._missing = _parse_cookie(self.cookie_raw)
        # 重建 Cookie 头：只带 115 认的四个字段（115driver 也是这么拼的）。
        self._cookie_header = "; ".join(
            "%s=%s" % (k, self._fields[k])
            for k in ("UID", "CID", "SEID", "KID") if k in self._fields)

    # ---------- 基础请求 ----------

    def _require_cookie(self):
        if not self.cookie_raw:
            raise Pan115Error("尚未填写 115 网盘 Cookie：请先在 115.com 登录后，"
                              "复制整段 Cookie 粘贴过来")
        if self._missing:
            raise Pan115Error(
                "Cookie 里缺少 %s：请确认复制的是 115.com 登录后的完整 Cookie，"
                "而不是其它站点的（或只贴了其中一部分）"
                % "、".join(self._missing))

    def _headers(self, extra=None, ua=None):
        h = {
            "Cookie": self._cookie_header,
            "User-Agent": ua or WEB_UA,
            "Referer": REFERER,
            "Accept": "application/json, text/plain, */*",
        }
        if extra:
            h.update(extra)
        return h

    def _sync_cookie(self, pairs):
        """把服务端回传的 Cookie 合并进已存 CK，有变化时经 on_cookie 回写。

        只按名覆盖，不丢原串里服务端没回传的字段，空值不覆盖；合并后重算
        UID/CID/SEID/KID 四个字段与请求头。返回 True 表示 CK 变了（已回写）。
        """
        if not pairs:
            return False
        new_cookie, changed = merge_cookie_string(self.cookie_raw, pairs)
        if not changed:
            return False
        self.cookie_raw = new_cookie
        self._fields, self._missing = _parse_cookie(self.cookie_raw)
        self._cookie_header = "; ".join(
            "%s=%s" % (k, self._fields[k])
            for k in ("UID", "CID", "SEID", "KID") if k in self._fields)
        if callable(self.on_cookie):
            try:
                self.on_cookie(new_cookie)
            except Exception:
                pass
        return True

    def _is_waf(self, r):
        """115cli 的 WAF 判定：HTTP 405 + text/html 且正文含 aliyun/alicdn。"""
        if r.status_code != 405:
            return False
        ct = (r.headers.get("Content-Type") or "").lower()
        if "text/html" not in ct:
            return False
        body = (r.text or "").lower()
        return "aliyun.com" in body or "alicdn.com" in body

    def _request(self, method, url, params=None, data=None, timeout=None,
                 expect_json=True, ua=None):
        """统一请求：返回解析后的 JSON dict；失败抛 Pan115Error。

        规则（照 115cli APIClient.send / _check_response）：
          * 网络异常 / 5xx 重试 3 次（指数退避）；
          * 405 + text/html + aliyun/alicdn = 阿里云 WAF 拦截，明确报出来；
          * 401/403 = Cookie 失效；
          * JSON 里 "state" 为 False 且有 errno/code 时按接口错误报。
        """
        self._require_cookie()
        last_err = None
        for attempt in range(MAX_ATTEMPTS):
            try:
                r = self.session.request(
                    method, url, params=params, data=data,
                    headers=self._headers(ua=ua),
                    timeout=timeout or self.timeout,
                    allow_redirects=False)
            except requests.Timeout as e:
                last_err = Pan115Error(f"115 接口请求超时：{e}")
            except requests.RequestException as e:
                last_err = Pan115Error(f"无法连接 115 接口：{e}")
            else:
                if self._is_waf(r):
                    raise Pan115Error(
                        "115 返回了阿里云 WAF 拦截（HTTP 405）：服务端风控，"
                        "请稍后再试；不是 Cookie 的问题")
                if r.status_code in (401, 403):
                    raise Pan115Error(
                        "115 Cookie 已失效（HTTP %s）：请重新登录 115.com 后"
                        "复制整段 Cookie 粘贴过来" % r.status_code)
                # 自动刷新：服务端回传的新 Cookie 合并进已存 CK，有变化即回写保存
                self._sync_cookie(response_cookie_pairs(r))
                if r.status_code >= 500:
                    last_err = Pan115Error(
                        "115 服务器返回 HTTP %s，请稍后重试" % r.status_code)
                else:
                    if not expect_json:
                        return r
                    try:
                        j = r.json()
                    except Exception:
                        raise Pan115Error(
                            f"115 返回了非 JSON（HTTP {r.status_code}），"
                            "可能触发了风控")
                    if not isinstance(j, dict):
                        raise Pan115Error(
                            f"115 返回了意料之外的内容（HTTP {r.status_code}）")
                    state = j.get("state")
                    if state is False:
                        err = (j.get("error") or j.get("message") or
                               j.get("errno") or j.get("code") or "")
                        raise Pan115Error(
                            f"115 接口返回错误（{url}）：{err or 'state=false'}")
                    return j
            if attempt < MAX_ATTEMPTS - 1:
                time.sleep(1 * (attempt + 1))
        raise last_err or Pan115Error("115 接口请求失败")

    def _get(self, url, params=None, timeout=None, ua=None):
        return self._request("GET", url, params=params, timeout=timeout, ua=ua)

    def _post_form(self, url, form=None, timeout=None, ua=None):
        return self._request("POST", url, data=form, timeout=timeout, ua=ua)

    # ---------- 登录校验 ----------

    def check_login(self):
        """用 Cookie 调用户信息接口验证。不抛异常。

        先调不踢下线的 CookieCheck（my.115.com/?ct=guide&ac=status，
        state=true 即有效）；再调 GetUser（my.115.com/?ct=ajax&ac=nav）
        拿用户名回显。115driver 注释：passport 的 check/sso 接口可能把
        其它设备踢下线，这里不用它。"""
        if not self.cookie_raw:
            return {"ok": False, "message": "未填写 115 网盘 Cookie：请先在 "
                    "115.com 登录后复制整段 Cookie（含 UID / CID / SEID）粘贴过来"}
        if self._missing:
            return {"ok": False, "message":
                    "Cookie 里缺少 %s：请确认复制的是 115.com 登录后的完整 "
                    "Cookie（不是其它站点的）" % "、".join(self._missing)}
        try:
            j = self._get(MY_HOST + "/",
                          {"ct": "guide", "ac": "status",
                           "_": str(int(time.time() * 1000))}, timeout=15)
            if j.get("state") is True:
                return self._login_ok()
        except Pan115Error:
            pass  # 状态接口不通就落到用户信息接口再验一次
        except Exception as e:
            return {"ok": False, "message": f"115 登录校验失败：{e}"}
        try:
            j = self._get(MY_HOST + "/",
                          {"ct": "ajax", "ac": "nav",
                           "_": str(int(time.time()))}, timeout=15)
        except Pan115Error as e:
            return {"ok": False, "message": str(e)}
        except Exception as e:
            return {"ok": False, "message": f"115 登录校验失败：{e}"}
        data = j.get("data") or {}
        name = str(data.get("user_name") or data.get("user_id") or "")
        if not name and j.get("state") is not True:
            return {"ok": False, "message": "115 Cookie 已失效：请重新登录 "
                    "115.com 后复制整段 Cookie 粘贴过来"}
        return self._login_ok(name)

    def _login_ok(self, name=""):
        if not name:
            try:
                j = self._get(MY_HOST + "/",
                              {"ct": "ajax", "ac": "nav",
                               "_": str(int(time.time()))}, timeout=15)
                data = j.get("data") or {}
                name = str(data.get("user_name") or "")
            except Exception:
                name = ""
        return {"ok": True,
                "message": "115 登录正常" + ("（%s）" % name if name else "")}

    def refresh_credentials(self):
        """刷新凭据：调一次轻量保活（check_login），触发服务端轮换 Cookie。

        保活请求本身会走 _request()，响应里的 Set-Cookie 由 _sync_cookie
        合并进已存 CK 并回写保存。changed 表示本次 CK 真的换新了。
        服务端不下发新值时 changed=False（仍有效，不算失败）；CK 已失效
        时 ok=False，需重新登录。
        返回 {"ok", "changed", "message"}，绝不抛异常。
        """
        if not self.cookie_raw:
            return {"ok": False, "changed": False,
                    "message": "未配置 115 网盘 Cookie，无法刷新"}
        before = self.cookie_raw
        res = self.check_login()
        changed = self.cookie_raw != before
        if not res.get("ok"):
            return {"ok": False, "changed": changed,
                    "message": res.get("message") or "115 Cookie 校验失败"}
        if changed:
            return {"ok": True, "changed": True,
                    "message": "115 Cookie 已自动更新并保存"}
        return {"ok": True, "changed": False,
                "message": "115 Cookie 仍有效，本次服务端未下发新值"}

    # ---------- 列目录 ----------

    def list_all(self, parent_id):
        """列出某目录的直接子项（不递归）。

        GET webapi.115.com/files：aid=1、cid=<目录 id>、limit=1150 分页拉满。
        文件 id 取 fid，目录 id 取 cid；pickcode 与 sha 顺手缓存。
        根目录 cid="0"。"""
        parent_id = str(parent_id or "0")
        out = []
        offset = 0
        while True:
            j = self._get(WEBAPI_HOST + "/files", {
                "aid": "1",
                "cid": parent_id,
                "o": "user_ptime",
                "asc": "0",
                "offset": str(offset),
                "limit": str(LIST_LIMIT),
                "show_dir": "1",
                "snap": "0",
                "natsort": "0",
                "record_open_time": "1",
                "format": "json",
                "fc_mix": "0",
            })
            raw = j.get("data") or []
            if isinstance(raw, dict):
                raw = list(raw.values())
            if not raw:
                break
            for f in raw:
                if not isinstance(f, dict):
                    continue
                name = str(f.get("n") or "")
                if not name:
                    continue
                is_dir = "fid" not in f
                fid = str(f.get("fid") or f.get("cid") or "")
                if not fid:
                    continue
                try:
                    size = int(f.get("s") or 0)
                except (TypeError, ValueError):
                    size = 0
                pc = str(f.get("pc") or "")
                if pc and not is_dir:
                    self._pickcode[fid] = pc
                sha = str(f.get("sha") or "")
                if sha and not is_dir:
                    self._sha[fid] = sha
                out.append({
                    "id": fid,
                    "name": name,
                    "size": size,
                    "is_dir": is_dir,
                })
            if len(raw) < LIST_LIMIT:
                break
            offset += LIST_LIMIT
        return out

    def list_dirs(self, parent_id):
        """只返回子文件夹 [{id, name}]，供“选择目标目录”用。"""
        return [{"id": it["id"], "name": it["name"]}
                for it in self.list_all(parent_id) if it.get("is_dir")]

    def _list_raw(self, parent_id):
        """列目录并返回原始条目（含 sha / pc），供上传后校验用。"""
        parent_id = str(parent_id or "0")
        out = []
        offset = 0
        while True:
            j = self._get(WEBAPI_HOST + "/files", {
                "aid": "1",
                "cid": parent_id,
                "o": "user_ptime",
                "asc": "0",
                "offset": str(offset),
                "limit": str(LIST_LIMIT),
                "show_dir": "1",
                "snap": "0",
                "natsort": "0",
                "record_open_time": "1",
                "format": "json",
                "fc_mix": "0",
            })
            raw = j.get("data") or []
            if isinstance(raw, dict):
                raw = list(raw.values())
            if not raw:
                break
            out.extend([f for f in raw if isinstance(f, dict)])
            if len(raw) < LIST_LIMIT:
                break
            offset += LIST_LIMIT
        return out

    # ---------- 下载直链 ----------

    def _pickcode_for_fid(self, fid):
        """取某文件 fid 的 pickcode：先查 list 缓存；fid 本身已是 pickcode
        （非纯数字）时直接用；否则明确报错（搬运流程总会先列目录）。"""
        fid = str(fid)
        if fid in self._pickcode:
            return self._pickcode[fid]
        if fid and not fid.isdigit():
            return fid
        raise Pan115Error(
            "115 未找到该文件的 pickcode（%s）：请先在 115 网盘里列出它所在"
            "的目录再下载——本工具搬运时会自动先列目录" % fid)

    def download_url(self, file_id):
        """取文件下载直链。返回 (url, headers)。

        POST proapi.115.com/app/chrome/downurl?t=<秒>，表单 data 为 m115
        加密的 {"pickcode": pc}；响应 {"data": "<m115 加密>"}，解密后是
        {pickcode: {url: {url, client, oss_id}, file_name, file_size}}，
        取第一条的 url.url。直链与取链 UA 绑定：返回的 headers 就是取链
        时用的 WEB_UA，open_range 必须原样带上。"""
        pc = self._pickcode_for_fid(file_id)
        payload = json.dumps({"pickcode": pc}, separators=(",", ":"))
        enc = _m115_rsa_encrypt(payload.encode("utf-8"))
        # t=<秒> 放 query（115driver 做法），只发一次请求。
        url = (PROAPI_HOST + "/app/chrome/downurl?t=%d"
               % int(time.time()))
        j = self._post_form(url, form={"data": enc}, timeout=30)
        data = j.get("data")
        if isinstance(data, dict):
            info = data
        elif isinstance(data, str) and data:
            try:
                raw = _m115_rsa_decrypt(data)
            except Exception as e:
                raise Pan115Error(f"115 下载链接解密失败：{e}")
            try:
                info = json.loads(raw.decode("utf-8"))
            except Exception:
                raise Pan115Error("115 下载链接解密后不是 JSON")
        else:
            raise Pan115Error("115 未返回下载链接（downurl 无数据）")
        if not isinstance(info, dict) or not info:
            raise Pan115Error("115 未返回下载链接（downurl 数据为空）")
        for _pc, item in info.items():
            if not isinstance(item, dict):
                continue
            u = item.get("url") or {}
            link = str(u.get("url") or "") if isinstance(u, dict) else ""
            if link:
                return link, {
                    "User-Agent": WEB_UA,
                    "Referer": REFERER,
                }
        raise Pan115Error("115 未返回下载链接（downurl 里没有 url 字段）")

    def open_range(self, url, headers, offset, length, timeout=120):
        """用 HTTP Range 读取 [offset, offset+length) 的字节，不落盘。
        与 baidu.py / core/stream_source.py 的 http_range_get 同逻辑：
        返回 bytes（保证读满 length 或抛错）；stream=True 且最多只读
        length 字节；服务端忽略 Range 时直接报错而不是静默错位。"""
        h = dict(headers or {})
        h["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        try:
            r = self.session.get(url, headers=h, timeout=timeout, stream=True)
        except requests.Timeout:
            raise Pan115Error(f"读取 115 文件超时（偏移 {offset}）")
        except requests.RequestException as e:
            raise Pan115Error(f"读取 115 文件失败（偏移 {offset}）：{e}")
        try:
            if r.status_code not in (200, 206):
                raise Pan115Error(
                    f"115 下载直链返回 HTTP {r.status_code}（偏移 {offset}）："
                    "直链可能已过期，请重试或重新获取直链")
            if r.status_code == 200 and offset > 0:
                raise Pan115Error(
                    "115 下载直链不支持分段读取（Range），无法边下边传")
            try:
                total = int(r.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                total = 0
            if total and total > length + 1 and r.status_code == 200:
                raise Pan115Error(
                    "115 下载直链忽略了 Range（返回整个文件），无法边下边传，"
                    "已中止以免占满内存")
            buf = bytearray()
            last_t = time.monotonic()
            stall = 90
            for chunk in r.iter_content(min(1024 * 1024, max(4096, length))):
                now = time.monotonic()
                if now - last_t > stall:
                    raise Pan115Error(
                        f"115 下载在偏移 {offset} 处停滞超过 {stall}s"
                        "（限速或连接中断），请重试")
                last_t = now
                if not chunk:
                    continue
                need = length - len(buf)
                buf.extend(chunk[:need])
                if len(buf) >= length:
                    break
            if len(buf) < length:
                raise Pan115Error(
                    f"115 下载在偏移 {offset} 处提前结束"
                    f"（仅收到 {len(buf)}/{length} 字节）：直链可能已过期，请重试")
            return bytes(buf)
        finally:
            r.close()

    # ---------- 建目录 / 删除 ----------

    def ensure_dir(self, rel_dir, parent_id):
        """在 parent_id 下按 rel_dir 逐级建目录（不存在才建），返回最深一级 id。
        POST webapi.115.com/files/add，表单 {pid, cname}，返回 {cid}。
        rel_dir 为 "" 时原样返回 parent_id。"""
        parent_id = str(parent_id or "0")
        rel = (rel_dir or "").strip().strip("/")
        if not rel:
            return parent_id
        cur = parent_id
        for seg in [s for s in rel.split("/") if s and s != "."]:
            target = None
            try:
                for d in self.list_dirs(cur):
                    if d.get("name") == seg:
                        target = d["id"]
                        break
            except Pan115Error:
                pass  # 列目录失败不致命，直接尝试建，让服务端判重
            if target is None:
                try:
                    j = self._post_form(WEBAPI_HOST + "/files/add",
                                        form={"pid": cur, "cname": seg})
                    cid = str(j.get("cid") or (j.get("data") or {}).get("cid")
                              or "")
                    if cid:
                        target = cid
                except Pan115Error:
                    target = None
                if target is None:
                    # 可能并发/缓存导致已存在：重列一次确认
                    try:
                        for d in self.list_dirs(cur):
                            if d.get("name") == seg:
                                target = d["id"]
                                break
                    except Pan115Error:
                        pass
                    if target is None:
                        raise Pan115Error(
                            "115 建目录失败（%s）：请检查 Cookie 与目标目录权限"
                            % seg)
            cur = target
        return cur

    def delete_file(self, file_id):
        """删除一个文件：POST webapi.115.com/files/delete，表单 fid[0]。
        成功返回 True；失败返回 False（不抛），让上层决定是否重试/保留源文件。
        注意：本方法只删文件，不删目录。"""
        try:
            self._post_form(WEBAPI_HOST + "/files/delete",
                            form={"fid[0]": str(file_id)})
            return True
        except Exception:
            return False

    # ---------- 上传 ----------

    def _hash_file(self, source, size, cancel):
        """一次流读算整文件 SHA1（大写 hex）。按 HASH_STEP 步长调
        source.read_at(offset, length)，不把整文件读进内存。"""
        h = hashlib.sha1()
        offset = 0
        while offset < size:
            if cancel is not None and cancel():
                raise RuntimeError("已取消")
            ln = min(HASH_STEP, size - offset)
            chunk = source.read_at(offset, ln)
            if len(chunk) != ln:
                raise Pan115Error(
                    f"读取源文件失败（偏移 {offset}）：只读到 "
                    f"{len(chunk)}/{ln} 字节")
            h.update(chunk)
            offset += ln
        return h.hexdigest().upper()

    def _upload_info(self):
        """GET proapi.115.com/app/uploadinfo：{user_id, userkey, size_limit}。
        user_id / userkey 是 initupload 签名用的；size_limit 是单文件上限。"""
        j = self._get(PROAPI_HOST + "/app/uploadinfo", ua=APP_UA)
        user_id = j.get("user_id")
        userkey = str(j.get("userkey") or "")
        if user_id is None or not userkey:
            raise Pan115Error("115 未返回上传凭证（uploadinfo 缺 user_id/userkey）")
        try:
            size_limit = int(j.get("size_limit") or 0)
        except (TypeError, ValueError):
            size_limit = 0
        return user_id, userkey, size_limit

    def _post_upload_init(self, payload):
        """POST uplb.115.com/4.0/initupload.php?k_ec=<token>。

        表单体是 AES-128-CBC 加密后的字节（见 _make_upload_payload）；
        响应体同样是 AES 加密 + LZ4 帧，解密后是 JSON：
        status=2 秒传命中；1 需 OSS 上传（带 bucket/object/callback）；
        7 需签名校验（带 sign_key / sign_check）。"""
        built = _make_upload_payload(dict(payload))
        try:
            r = self.session.post(
                UPLB_HOST + "/4.0/initupload.php",
                params=built["params"],
                data=built["data"],
                headers=self._headers(
                    {"Content-Type": "application/x-www-form-urlencoded"},
                    ua=APP_UA),
                timeout=self.timeout)
        except requests.Timeout as e:
            raise Pan115Error(f"115 上传初始化超时：{e}")
        except requests.RequestException as e:
            raise Pan115Error(f"115 上传初始化失败：{e}")
        if self._is_waf(r):
            raise Pan115Error(
                "115 返回了阿里云 WAF 拦截（HTTP 405）：服务端风控，请稍后再试")
        if r.status_code in (401, 403):
            raise Pan115Error(
                "115 Cookie 已失效（HTTP %s）：请重新登录 115.com 后复制整段 "
                "Cookie 粘贴过来" % r.status_code)
        if r.status_code != 200:
            raise Pan115Error(
                "115 上传初始化返回 HTTP %s：%s"
                % (r.status_code, (r.text or "")[:200]))
        try:
            plain = _lz4_decompress_framed(
                _aes_cbc_decrypt(r.content, _AES_KEY, _AES_IV))
            j = json.loads(plain.decode("utf-8"))
        except Pan115Error:
            raise
        except Exception as e:
            raise Pan115Error(
                "115 上传初始化返回无法解析（解密失败，可能服务端密钥对已轮换）：%s"
                % e)
        if not isinstance(j, dict):
            raise Pan115Error("115 上传初始化返回了意料之外的内容")
        return j

    def _get_oss_token(self):
        """GET uplb.115.com/3.0/gettoken.php：STS 临时凭证
        {AccessKeyId, AccessKeySecret, SecurityToken, Expiration}。
        注意字段名是 AccessKeyId（阿里云 STS 的标准写法，小写 d）；
        115driver 的 Go 结构写的是 AccessKeyID，但 Go 的 JSON 匹配不区分
        大小写所以两边都通；这里两种写法都认，统一归一化成 AccessKeyId。"""
        j = self._get(UPLB_HOST + "/3.0/gettoken.php", ua=APP_UA)
        akid = str(j.get("AccessKeyId") or j.get("AccessKeyID") or "")
        aks = str(j.get("AccessKeySecret") or "")
        st = str(j.get("SecurityToken") or "")
        if not akid or not aks or not st:
            raise Pan115Error("115 未返回 OSS 上传凭证（gettoken 缺字段）")
        return {"AccessKeyId": akid, "AccessKeySecret": aks,
                "SecurityToken": st}

    def _oss_sign(self, url, method, token, extra_headers=None):
        """OSS v1 签名（115cli _oss_sign 原样）：Authorization 头方式。
        注意：content-md5 / content-type 为空时也参与签名串（空字符串）；
        canonical resource 含 query（uploads / partNumber / uploadId）。"""
        headers = {}
        if extra_headers:
            headers.update(extra_headers)
        headers["x-oss-security-token"] = token["SecurityToken"]
        headers.setdefault("content-md5", "")
        headers.setdefault("content-type", "")
        date = headers["date"] = formatdate(usegmt=True)
        urlp = urlsplit(url)
        bucket = urlp.hostname.partition(".")[0]
        headers["host"] = urlp.netloc
        oss_header_lines = "\n".join(
            "%s:%s" % (k, v) for k, v in sorted(headers.items())
            if k.startswith("x-oss-"))
        canonical_resource = "/%s%s" % (
            bucket, urlunsplit(urlp._replace(scheme="", netloc="")))
        string_to_sign = "%s\n%s\n%s\n%s\n%s\n%s" % (
            method.upper(), headers["content-md5"], headers["content-type"],
            date, oss_header_lines, canonical_resource)
        signature = base64.b64encode(hmac.new(
            str(token["AccessKeySecret"]).encode(),
            string_to_sign.encode(), hashlib.sha1).digest()).decode()
        headers["authorization"] = "OSS %s:%s" % (
            token["AccessKeyId"], signature)
        return headers

    def _oss_request(self, method, url, token, extra_headers=None, data=None):
        """一次 OSS 请求（带 v1 签名）。返回 requests Response；4xx/5xx 抛错。"""
        headers = self._oss_sign(url, method, token, extra_headers)
        try:
            r = self.session.request(method, url, headers=headers, data=data,
                                     timeout=self.timeout)
        except requests.Timeout as e:
            raise Pan115Error(f"115 OSS 上传超时（{method}）：{e}")
        except requests.RequestException as e:
            raise Pan115Error(f"115 OSS 上传失败（{method}）：{e}")
        if r.status_code >= 400:
            raise Pan115Error(
                "115 OSS 上传失败（HTTP %s）：%s"
                % (r.status_code, (r.text or "")[:300]))
        return r

    def _oss_multipart_init(self, url, token):
        """初始化 OSS 分片上传：POST {url}?sequential=1&uploads=1，取 UploadId。"""
        r = self._oss_request("POST", url + "?sequential=1&uploads=1", token)
        try:
            upload_id = ET.fromstring(r.content).findtext("UploadId")
        except Exception:
            upload_id = ""
        if not upload_id:
            raise Pan115Error(
                "115 OSS 分片上传初始化未返回 UploadId：%s" % (r.text[:200]))
        return upload_id

    def _oss_list_parts(self, url, upload_id, token):
        """OSS ListParts：列出某 UploadId 已上传的分片（断点续传的验证口）。

        GET {url}?uploadId=…（OSS 标准接口，v1 签名与分片初始化同款）。
        返回 [{"PartNumber": int, "ETag": str, "Size": int}, ...]，按
        PartNumber 升序；分片数超过单页 1000 时用 part-number-marker
        分页拉满。UploadId 不存在/已过期时 OSS 返回 404（NoSuchUpload），
        _oss_request 会抛 Pan115Error，调用方据此判定会话已失效。"""
        parts = []
        marker = 0
        while True:
            q = "?uploadId=%s" % upload_id
            if marker:
                q += "&part-number-marker=%d" % marker
            r = self._oss_request("GET", url + q, token)
            try:
                root = ET.fromstring(r.content)
            except Exception:
                raise Pan115Error(
                    "115 OSS 列分片返回无法解析：%s" % (r.text[:200]))
            for p in root.findall("Part"):
                try:
                    num = int(p.findtext("PartNumber") or 0)
                    sz = int(p.findtext("Size") or 0)
                except (TypeError, ValueError):
                    continue
                etag = (p.findtext("ETag") or "").strip()
                if num > 0 and etag:
                    parts.append({"PartNumber": num, "ETag": etag,
                                  "Size": sz})
            truncated = (root.findtext("IsTruncated") or "").strip().lower()
            if truncated != "true":
                break
            try:
                marker = int(root.findtext("NextPartNumberMarker") or 0)
            except (TypeError, ValueError):
                break
            if not marker:
                break
        parts.sort(key=lambda p: p["PartNumber"])
        return parts

    def _oss_upload_part(self, url, upload_id, part_number, data, token):
        """上传一个分片：PUT {url}?partNumber=N&uploadId=…。
        返回 (ETag, 服务端 Content-MD5)，ETag 原样带引号（Complete 要用）。"""
        part_url = "%s?partNumber=%d&uploadId=%s" % (
            url, part_number, upload_id)
        r = self._oss_request("PUT", part_url, token, data=data)
        etag = (r.headers.get("ETag") or "").strip()
        server_md5 = (r.headers.get("Content-MD5") or "").strip()
        if not etag:
            raise Pan115Error("115 分片 %d 上传后未返回 ETag" % part_number)
        return etag, server_md5

    def _oss_multipart_complete(self, url, upload_id, callback, parts, token):
        """完成分片上传：POST {url}?uploadId=…，XML 体 + 回调头。
        callback 是 initupload 响应的 callback 字典
        {callback, callback_var}。返回回调 JSON（上传结果）。"""
        complete_url = "%s?uploadId=%s" % (url, upload_id)
        xml_body = (
            b"<CompleteMultipartUpload>"
            + b"".join(
                ("<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>"
                 % (p["PartNumber"], p["ETag"])).encode()
                for p in parts)
            + b"</CompleteMultipartUpload>")
        extra = {
            "x-oss-callback": base64.b64encode(
                str(callback.get("callback") or "").encode()).decode(),
            "x-oss-callback-var": base64.b64encode(
                str(callback.get("callback_var") or "").encode()).decode(),
            "content-type": "text/xml",
        }
        r = self._oss_request("POST", complete_url, token,
                              extra_headers=extra, data=xml_body)
        try:
            j = json.loads(r.content.decode("utf-8"))
        except Exception:
            raise Pan115Error(
                "115 分片上传完成后的回调返回无法解析：%s" % (r.text[:200]))
        return j

    def _multipart_upload(self, source, size, bucket, object_key, callback,
                          progress, cancel, resume=None, on_resume_save=None):
        """OSS 分片上传（115cli multipart_upload 原样）：16MB 一片，逐片
        读源、PUT、验 MD5，最后 Complete 带回调。返回回调 JSON。

        断点续传（resume / on_resume_save）：
        115 的分片上传就是标准阿里云 OSS multipart：UploadId、bucket、
        object key、callback 由 initupload 发放，之后与 115 无关，续传
        只依赖 OSS 本身。resume 字典结构：
            {"upload_id", "bucket", "object_key", "callback",
             "part_size", "size", "done_parts", "etags"}，
        只含上传会话标识与分片进度，不含任何凭据——STS 令牌每次重取，
        绝不进 resume 数据。续传时：拿新 STS 令牌调 OSS ListParts 验证
        UploadId 是否还在、服务端已收了哪些分片（以服务端清单为准，
        本地 done_parts 只作参考），只传缺的分片；每传完一片调一次
        on_resume_save。UploadId 已失效（ListParts 报 404）时抛
        _ResumeStale，由 upload_file 丢弃旧会话、重走 initupload 全新
        上传。ListParts 遇上网络等临时错误时原样抛错（不丢会话，下次
        重试还能接着传）。resume 为 None 的全新上传同样每片调一次
        on_resume_save，这样中途失败后下次重试才能续传。"""
        url = "https://%s.%s.aliyuncs.com/%s" % (
            bucket, OSS_ENDPOINT, object_key)
        token = self._get_oss_token()
        parts = {}   # part_number -> ETag（服务端已确认收到的分片）
        upload_id = None
        total_parts = (size + PART_SIZE - 1) // PART_SIZE

        def _expected_len(part_number):
            return min(PART_SIZE, size - (part_number - 1) * PART_SIZE)

        def _save_resume():
            """把当前进度写回调用方（写库失败不影响上传本身）。"""
            if on_resume_save is None or not upload_id:
                return
            try:
                on_resume_save({
                    "upload_id": upload_id,
                    "bucket": bucket,
                    "object_key": object_key,
                    "callback": callback,
                    "part_size": PART_SIZE,
                    "size": size,
                    "done_parts": sorted(parts),
                    "etags": {str(n): parts[n] for n in sorted(parts)},
                })
            except Exception:
                pass

        # ---- 尝试复用保存的会话 ----
        resumed = False
        if isinstance(resume, dict):
            try:
                rid = str(resume.get("upload_id") or "")
                rsize = int(resume.get("size") or -1)
                rps = int(resume.get("part_size") or 0)
                usable = bool(
                    rid and rsize == size and rps == PART_SIZE
                    and resume.get("bucket") == bucket
                    and resume.get("object_key") == object_key
                    and isinstance(resume.get("callback"), dict))
            except (TypeError, ValueError):
                usable = False
            if usable:
                # 会话结构对得上：问 OSS 该 UploadId 是否还在。404
                # （NoSuchUpload）即会话已死，抛 _ResumeStale 让
                # upload_file 重走 initupload；此时还没传任何数据，
                # 回退是干净的。其它错误原样抛出，不丢会话。
                try:
                    listed = self._oss_list_parts(url, rid, token)
                except Pan115Error as e:
                    if "HTTP 404" in str(e):
                        raise _ResumeStale(
                            "115 续传会话已失效（OSS UploadId 不存在）")
                    raise
                upload_id = rid
                resumed = True
                for p in listed:
                    n = p["PartNumber"]
                    # 只认序号在范围内、大小与分片切分一致的分片；
                    # 大小对不上的当作没传过，重传该片。
                    if 1 <= n <= total_parts and \
                            p["Size"] == _expected_len(n):
                        parts[n] = p["ETag"]
        if upload_id is None:
            upload_id = self._oss_multipart_init(url, token)
            parts = {}
        done = sum(_expected_len(n) for n in parts)
        if resumed:
            _save_resume()  # 以服务端清单为准，纠正本地保存的进度
            if done > 0 and progress is not None:
                progress(done, size)
        part_number = 1
        offset = 0
        while offset < size:
            if cancel is not None and cancel():
                raise RuntimeError("已取消")
            ln = min(PART_SIZE, size - offset)
            if part_number in parts:
                # 服务端已收：跳过不重传，只推进偏移与进度。
                done += ln
                offset += ln
                part_number += 1
                if progress is not None:
                    progress(done, size)
                continue
            data = source.read_at(offset, ln)
            if len(data) != ln:
                raise Pan115Error(
                    f"读取源文件失败（偏移 {offset}）：只读到 "
                    f"{len(data)}/{ln} 字节")
            etag, server_md5 = self._oss_upload_part(
                url, upload_id, part_number, data, token)
            local_md5 = base64.b64encode(
                hashlib.md5(data).digest()).decode()
            if server_md5 and server_md5 != local_md5:
                raise Pan115Error(
                    "115 分片 %d 上传后 MD5 不一致（服务端 %s，本地 %s），"
                    "请重试" % (part_number, server_md5, local_md5))
            parts[part_number] = etag
            done += ln
            offset += ln
            part_number += 1
            _save_resume()
            if progress is not None:
                progress(done, size)
        part_list = [{"PartNumber": n, "ETag": parts[n]}
                     for n in sorted(parts)]
        return self._oss_multipart_complete(
            url, upload_id, callback, part_list, token)

    def _simple_upload(self, source, size, parent_id, name):
        """简易上传（115cli simple_upload 原样）：只用于 16MB 以下。
        POST /3.0/sampleinitupload.php 拿 OSS 表单凭证，再 multipart POST
        到 host（file 字段 + policy / signature / callback）。返回回调 JSON。"""
        j = self._post_form(
            UPLB_HOST + "/3.0/sampleinitupload.php",
            form={"filename": name, "target": "U_1_%s" % parent_id},
            ua=APP_UA)
        host = str(j.get("host") or "")
        fields = {
            "name": name,
            "key": str(j.get("object") or ""),
            "policy": str(j.get("policy") or ""),
            "OSSAccessKeyId": str(j.get("accessid") or ""),
            "success_action_status": "200",
            "callback": str(j.get("callback") or ""),
            "signature": str(j.get("signature") or ""),
        }
        if not host or not fields["key"]:
            raise Pan115Error("115 简易上传初始化未返回上传地址")
        data = source.read_at(0, size)
        if len(data) != size:
            raise Pan115Error(
                f"读取源文件失败（偏移 0）：只读到 {len(data)}/{size} 字节")
        try:
            r = self.session.post(
                host, data=fields, files={"file": (name, data)},
                timeout=self.timeout)
        except requests.Timeout as e:
            raise Pan115Error(f"115 简易上传超时：{e}")
        except requests.RequestException as e:
            raise Pan115Error(f"115 简易上传失败：{e}")
        if r.status_code >= 400:
            raise Pan115Error(
                "115 简易上传失败（HTTP %s）：%s"
                % (r.status_code, (r.text or "")[:300]))
        try:
            return json.loads(r.content.decode("utf-8"))
        except Exception:
            raise Pan115Error(
                "115 简易上传返回无法解析：%s" % (r.text[:200]))

    def _verify_in_dir(self, parent_id, name, size, sha1):
        """上传后校验：列目标目录，找同名文件；有 sha 时比 SHA1，否则比大小。
        找不到或不一致返回 False。"""
        try:
            for f in self._list_raw(parent_id):
                if str(f.get("n") or "") != name:
                    continue
                sha = str(f.get("sha") or "")
                if sha and sha1:
                    return sha.upper() == sha1.upper()
                try:
                    return int(f.get("s") or 0) == int(size)
                except (TypeError, ValueError):
                    return True
        except Exception:
            return False
        return False

    def _resume_session(self, resume, size):
        """校验保存的续传会话：结构不对（缺字段、part_size 对不上、
        size 对不上）返回 None，调用方静默丢弃、走全新流程；对得上
        返回归一化后的 {"upload_id", "bucket", "object_key", "callback"}。
        只做结构校验，会话在服务端是否还活着由 _multipart_upload
        的 ListParts 再验证。"""
        if not isinstance(resume, dict):
            return None
        try:
            upload_id = str(resume.get("upload_id") or "")
            bucket = str(resume.get("bucket") or "")
            object_key = str(resume.get("object_key") or "")
            callback = resume.get("callback") or {}
            part_size = int(resume.get("part_size") or 0)
            rsize = int(resume.get("size") or -1)
        except (TypeError, ValueError):
            return None
        if (not upload_id or not bucket or not object_key
                or not isinstance(callback, dict) or not callback
                or part_size != PART_SIZE or rsize != size):
            return None
        return {"upload_id": upload_id, "bucket": bucket,
                "object_key": object_key, "callback": callback}

    def upload_file(self, name, size, parent_id, source, progress=None,
                    cancel=None, on_stage=None, resume=None,
                    on_resume_save=None):
        """上传文件（照 115cli 的流程）：

        1. on_stage("hash")：流读一遍算整文件 SHA1（大写 hex）；
        2. uploadinfo 拿 user_id / userkey / size_limit，超限直接报错；
        3. ≥2MB：initupload 秒传预检——status=2 直接命中 fast=True；
           status=7 按 sign_check 读一段算 SHA1 再试一次；
           status=1 拿 bucket/object/callback 走 OSS 分片上传；
           其它状态 / 初始化失败 → ≤16MB 落到简易上传，>16MB 报错；
           <2MB：直接走简易上传；
        4. OSS / 简易上传完成后，用回调 JSON 或列目录校验确认文件已落盘。

        断点续传（resume / on_resume_save）：
        115 的分片上传就是标准阿里云 OSS multipart，续传是真的——
        保存的会话（upload_id / bucket / object_key / callback）来自
        上次 initupload，重试时跳过 initupload（重调会发新的 object
        key，旧 UploadId 就作废了），直接拿新 STS 令牌调 OSS ListParts
        验证 UploadId 是否还在、服务端已收了哪些分片，只传缺的分片，
        每传完一片调一次 on_resume_save。会话已失效时静默丢弃、重走
        initupload 全新上传，绝不因陈旧 resume 数据报错。resume 数据
        只含会话标识与分片进度，不含任何凭据（STS 令牌每次重取）。
        秒传命中（fast=True）时不保存任何 resume 数据。简易上传
        （≤16MB 单次 POST）没有分片可续，resume 参数在那条路会被忽略。

        source 须有 read_at(offset, length) -> bytes；size 以传入参数为准。
        返回 {"name": <实际文件名>, "fast": bool}（另附 "fid"：秒传/回调里
        的文件 id 或 pickcode，调用方不用可忽略）。"""
        self._require_cookie()
        size = int(size)
        if size > MAX_FILE_SIZE:
            raise Pan115Error("115 单文件上限 150GB，该文件 %s 超限" % size)
        parent_id = str(parent_id or "0")
        if cancel is not None and cancel():
            raise RuntimeError("已取消")

        if on_stage is not None:
            on_stage("hash")
        file_sha1 = self._hash_file(source, size, cancel)

        user_id, userkey, size_limit = self._upload_info()
        if size_limit and size > size_limit:
            raise Pan115Error(
                "115 单文件上限 %s 字节，该文件 %s 超限"
                % (size_limit, size))

        if on_stage is not None:
            on_stage("upload")

        # ---- ≥2MB：秒传预检（initupload）----
        if size >= INSTANT_MIN_SIZE:
            # 断点续传：上次 initupload 已确认不是秒传（否则不会有续传
            # 会话），且重调 initupload 会发新的 object key、作废旧
            # UploadId，所以有保存的会话时跳过秒传预检，直接用保存的
            # bucket/object/callback 去 OSS 续传。会话失效时
            # _multipart_upload 抛 _ResumeStale，落到下面的全新流程。
            saved = self._resume_session(resume, size)
            if saved is not None:
                try:
                    result = self._multipart_upload(
                        source, size, saved["bucket"],
                        saved["object_key"], saved["callback"],
                        progress, cancel, resume=resume,
                        on_resume_save=on_resume_save)
                    return self._upload_result(
                        name, size, parent_id, file_sha1, result)
                except _ResumeStale:
                    pass  # 会话已死，走下面全新流程
            payload = {
                "filename": name,
                "fileid": file_sha1,
                "filesize": size,
                "target": "U_1_%s" % parent_id,
                "appid": 0,
                "sign_key": "",
                "sign_val": "",
                "topupload": "true",
                "appversion": APP_VERSION,
                "userid": user_id,
                "userkey": userkey,
            }
            try:
                resp = self._post_upload_init(payload)
            except Pan115Error:
                resp = None
            if resp is not None:
                try:
                    status = int(resp.get("status") or 0)
                except (TypeError, ValueError):
                    status = 0
                if status == 7:
                    # 签名校验：读 sign_check 指定的范围算 SHA1 再试一次。
                    sign_check = str(resp.get("sign_check") or "")
                    m = re.match(r"^(\d+)-(\d+)$", sign_check)
                    if m:
                        a, b = int(m.group(1)), int(m.group(2))
                        if 0 <= a <= b < size:
                            rng = source.read_at(a, b - a + 1)
                            if len(rng) == b - a + 1:
                                payload["sign_key"] = str(
                                    resp.get("sign_key") or "")
                                payload["sign_val"] = hashlib.sha1(
                                    rng).hexdigest().upper()
                                try:
                                    resp = self._post_upload_init(payload)
                                    status = int(resp.get("status") or 0)
                                except Pan115Error:
                                    status = 0
                if status == 2:
                    return {"name": name, "fast": True,
                            "fid": str(resp.get("file_id") or
                                      resp.get("pick_code") or "")}
                if status == 1:
                    bucket = str(resp.get("bucket") or "")
                    object_key = str(resp.get("object") or "")
                    callback = resp.get("callback") or {}
                    if bucket and object_key and isinstance(callback, dict):
                        result = self._multipart_upload(
                            source, size, bucket, object_key, callback,
                            progress, cancel,
                            on_resume_save=on_resume_save)
                        return self._upload_result(
                            name, size, parent_id, file_sha1, result)
            # initupload 没命中且没走成 OSS：≤16MB 落到简易上传。
            if size <= SIMPLE_UPLOAD_LIMIT:
                result = self._simple_upload(source, size, parent_id, name)
                return self._upload_result(
                    name, size, parent_id, file_sha1, result)
            raise Pan115Error(
                "115 上传初始化失败且文件超过 16MB，无法用简易上传兜底："
                "请检查 Cookie / 网络后重试")

        # ---- <2MB：直接简易上传 ----
        result = self._simple_upload(source, size, parent_id, name)
        return self._upload_result(name, size, parent_id, file_sha1, result)

    def _upload_result(self, name, size, parent_id, file_sha1, result):
        """上传完成后的收尾：回调 JSON 里有文件信息即成功；否则列目录校验；
        都确认不了就报错（不谎报成功）。"""
        fid = ""
        if isinstance(result, dict):
            fid = str(result.get("file_id") or result.get("pick_code")
                      or result.get("fid") or "")
            if fid or result.get("file_name") or result.get("sha1"):
                return {"name": name, "fast": False, "fid": fid}
        if self._verify_in_dir(parent_id, name, size, file_sha1):
            return {"name": name, "fast": False, "fid": fid}
        raise Pan115Error(
            "115 上传后在目标目录里找不到该文件（%s），请检查是否真的传上去了"
            % name)


# ---------------------------------------------------------------------------
# 自测说明（无真实账号时只能做到这一步）
#   python3 -m py_compile app/cloud/pan115.py
#   加密原语比对（需 p115cipher，仅测试环境装，不随工具发布）：
#     python3 test_pan115_crypto.py   # 见 ~/workspace/pan115-crypto-test/
#   比对项：AES-128 加解密（FIPS-197 向量 + p115cipher）、LZ4 解压、
#   m115 加解密往返与 p115cipher 逐字节一致、token / sig / 上传表单
#   与 p115cipher make_upload_payload 逐字节一致、OSS v1 签名与 115cli
#   _oss_sign 同输入同输出。
# ---------------------------------------------------------------------------


# ---------------- 扫码登录 ----------------
# 115 扫码登录（三步；口径：py115 / Alist 115 驱动 / 115driver 三方一致）：
#   1. GET https://qrcodeapi.115.com/api/1.0/web/1.0/token/
#      -> data {uid, time, sign, qrcode}
#   2. GET https://qrcodeapi.115.com/get/status?uid&time&sign&_=ts
#      长轮询（服务端最长挂 35 秒）：data.status 0=待扫 1=已扫待确认 2=已确认，
#      -1=过期，-2=取消；错误码 40199002 = 二维码过期。
#      前端顺序轮询，一次只发一个，不并发。
#   3. POST https://passportapi.115.com/app/1.0/web/1.0/login/qrcode/
#      form account=<uid>&app=web -> data.cookie {UID, CID, SEID, KID?}
#   凭据即 pan115_cookie（与粘贴流同一份）。注意：以 web 身份登录会把
#   同一 app（web）的其它登录踢下线；桌面端 linux/mac/windows 已下架别用。

_QR_TOKEN_URL = "https://qrcodeapi.115.com/api/1.0/web/1.0/token"
_QR_STATUS_URL = "https://qrcodeapi.115.com/get/status"
_QR_LOGIN_URL = "https://passportapi.115.com/app/1.0/web/1.0/login/qrcode"
_QR_EXPIRES_IN = 300  # 二维码有效期约 5 分钟，过期后服务端报 40199002


def start_qr_login():
    """生成一个扫码登录会话。返回 session dict（只放内存，不进 store）。

    qr_kind="content"：qr_content 是 data.qrcode 字符串，前端走 qr_svg 渲染。
    失败抛 Pan115Error。
    """
    sess = requests.Session()
    sess.headers.update({"User-Agent": WEB_UA, "Accept": "application/json"})
    try:
        r = sess.get(_QR_TOKEN_URL, timeout=30)
    except requests.RequestException as e:
        raise Pan115Error(f"115 扫码登录：获取二维码失败（网络错误）：{e}")
    try:
        j = r.json()
    except Exception:
        raise Pan115Error("115 扫码登录：获取二维码失败（返回非 JSON）")
    if j.get("state") != 1:
        raise Pan115Error(
            "115 扫码登录：获取二维码失败（%s）"
            % (j.get("message") or j.get("code") or "未知错误"))
    data = j.get("data") or {}
    uid = str(data.get("uid") or "")
    qrcode = str(data.get("qrcode") or "")
    if not uid or not qrcode:
        raise Pan115Error("115 扫码登录：获取二维码失败（未返回 uid/qrcode）")
    return {"kind": "qr", "cloud": "pan115", "session": sess,
            "uid": uid, "time": data.get("time"), "sign": str(data.get("sign") or ""),
            "qr_kind": "content", "qr_content": qrcode,
            "expires_in": _QR_EXPIRES_IN, "created": time.time()}


def poll_qr_login(sess):
    """轮询一次扫码状态。返回 {"status", "message", "credentials"?}。

    成功时 credentials 里是 {"pan115_cookie": "UID=..; CID=..; SEID=..; KID=.."}，
    且已在函数内用 check_login() 验证通过；验证不过按 failed 处理、不存假凭据。
    单次只发一个长轮询（最长 35 秒，与 py115 的读超时一致），前端顺序重发。
    """
    if time.time() - sess.get("created", 0) > _QR_EXPIRES_IN:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    s = sess["session"]
    try:
        r = s.get(_QR_STATUS_URL,
                  params={"uid": sess["uid"], "time": sess["time"],
                          "sign": sess["sign"], "_": str(int(time.time()))},
                  timeout=35)
    except requests.RequestException as e:
        return {"status": "waiting", "message": f"轮询失败（网络错误），继续等待：{e}"}
    try:
        j = r.json()
    except Exception:
        return {"status": "waiting", "message": "轮询返回非 JSON，继续等待"}
    # 过期：服务端报 40199002（py115 口径）
    if j.get("code") == 40199002:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    if j.get("state") != 1:
        return {"status": "waiting",
                "message": "轮询异常（%s），继续等待"
                           % (j.get("message") or j.get("code") or "未知错误")}
    try:
        status = int((j.get("data") or {}).get("status"))
    except Exception:
        status = None
    if status == 0:
        return {"status": "waiting", "message": "等待扫码…"}
    if status == 1:
        return {"status": "scanned", "message": "已扫码，请在 115 App 里点确认"}
    if status == -1:
        return {"status": "expired", "message": "二维码已过期，请点刷新重新获取"}
    if status == -2:
        return {"status": "canceled", "message": "已在 115 App 里取消登录，请点刷新重新获取"}
    if status == 2:
        # 已确认：换登录 Cookie
        try:
            r2 = s.post(_QR_LOGIN_URL,
                        data={"account": sess["uid"], "app": "web"},
                        headers={"Content-Type":
                                 "application/x-www-form-urlencoded"},
                        timeout=30)
        except requests.RequestException as e:
            return {"status": "failed",
                    "message": f"扫码成功但换取登录失败（网络错误）：{e}"}
        try:
            j2 = r2.json()
        except Exception:
            return {"status": "failed", "message": "扫码成功但换取登录失败（返回非 JSON）"}
        if j2.get("state") != 1:
            return {"status": "failed",
                    "message": "扫码成功但换取登录失败（%s）"
                               % (j2.get("message") or j2.get("code") or "未知错误")}
        cookie = (j2.get("data") or {}).get("cookie") or {}
        fields = {k: str(v) for k, v in cookie.items() if v}
        if not all(k in fields for k in ("UID", "CID", "SEID")):
            return {"status": "failed",
                    "message": "扫码成功但未返回完整 Cookie（缺 UID/CID/SEID），请刷新重试"}
        cookie_str = "; ".join(
            f"{k}={fields[k]}" for k in ("UID", "CID", "SEID", "KID") if k in fields)
        check = Pan115Client(cookie_str).check_login()
        if not check.get("ok"):
            return {"status": "failed",
                    "message": "扫码成功但 Cookie 未通过自检（%s），请刷新重试"
                               % check.get("message", "")}
        return {"status": "confirmed", "message": "扫码登录成功",
                "credentials": {"pan115_cookie": cookie_str}}
    return {"status": "failed", "message": "二维码已失效（未知状态），请点刷新重新获取"}


# ---------------------------------------------------------------------------
# 分享直传（免转存）：115 分享解析与下载
# 口径：115driver（Go，pkg/driver/share.go）+ 115cli（Python，
#   cli115/client/general/share.py）
#   * 列文件：GET https://115cdn.com/webapi/share/snap（115cli 用
#     https://webapi.115.com/share/snap），query share_code、receive_code、
#     cid、limit、offset、asc=0、format=json；头 Referer
#     https://115cdn.com/s/<code>?password=<redacted>。响应 state bool，
#     data.shareinfo（share_title/share_state/receive_code 等）、
#     data.count、data.list[]；文件夹项无 fid，只有 cid（目录 id）、pid、
#     n（名）、fc、s；文件项有 fid、s（大小）、sha、n。根目录 cid="0"。
#     匿名可通；深层子目录在实测里曾返回空列表（原因未明，见下）。
#   * 取链：POST https://proapi.115.com/app/share/downurl?t=<unix 秒>，
#     表单 data 为 m115 加密的 JSON {"share_code","receive_code",
#     "file_id"}；头 Accept: application/json;charset=UTF-8、UA 必须
#     是 115 客户端 UA（"Mozilla/5.0 115Browser/27.0.5.7"，非 115 UA
#     会被服务端替换）；响应 {"data": "<m115 加密 base64>"}，用同一
#     密钥解密得 {"fid","fn","fs","sha1","url":{"url","client","oss_id",
#     "ooid"}}。旧的 https://115cdn.com/webapi/share/downurl 自
#     2026-09 起拒第三方（“当前版本过低”），不要用。
#   * m115 加解密复用本模块已有的 _m115_rsa_encrypt/_m115_rsa_decrypt
#     （RSA-1024 固定公钥 + XOR 派生）；注意 Decode 与 Encode 不是
#     互逆——两者都用公钥指数 E 做模幂，Decode 解的是服务端用私钥
#     “加密”的响应；本地 Encode→Decode 往返测试必然失败，不是 bug。
# 实测状态（2026-12-08，真实公开链接 https://115.com/s/swncbsi3348，
# 密码 eec3，DC 官方游戏 redump 全集）：
#   * 根列表示通：匿名 snap 返回 state=True, count=1，标题
#     DC官方游戏redump全集(1422个)(OldmanEmu.net)，顶层文件夹
#     cid 2340194712986492691；再列该夹得 15 个子夹。
#   * 子夹列表示异常：snap cid=2344616483378601537（0001-0100）在
#     115cdn.com 与 webapi.115.com 上都返回 state=True, count=0,
#     list=[]（两次确认），原因未明（可能是该分享需登录 Cookie 才
#     能看深层，也可能是分享侧 quirk）；未拿到任何文件 fid，所以
#     share downurl 全程未实测。
#   * 另一条公开链接 sw60iwx330g（pwd j8e9）已死（errno 4100009
#     “链接已失效”）；115 host 从 VM 极不稳定，多次 45–60 秒读超时。
#   * 115 登录 Cookie 是秘密，绝不能从 NAS 拉到 VM 来测——登录态
#     路径只能标未实测。本客户端支持传入 cookie（有则带、无则匿名）。
# ---------------------------------------------------------------------------

_SHARE_SNAP_HOST = "https://115cdn.com"
_SHARE_UA115 = "Mozilla/5.0 115Browser/27.0.5.7"
_SHARE_LIST_LIMIT = 1000
_SHARE_MAX_DEPTH = 10


def parse_share_code(url):
    """从 115 分享链接解析出 (share_code, receive_code)。

    支持 https://115.com/s/<code>；提取码取 ?password=/?pwd= 参数或
    「提取码：xxxx」文案。
    """
    raw = (url or "").strip()
    if not raw:
        raise Pan115Error("分享链接不能为空")
    code = ""
    m = re.search(r"[?&](?:password|pwd|passcode|code)=([0-9A-Za-z]{1,8})",
                  raw, re.I)
    if m:
        code = m.group(1)
    else:
        m = re.search(r"(?:提取码|提取密码|访问码|口令|密码)[：:\s]*([0-9A-Za-z]{4,8})",
                      raw)
        if m:
            code = m.group(1)
    m = re.search(r"/s/([A-Za-z0-9]+)(?:[?#/ ]|$)", raw)
    if not m:
        raise Pan115Error("无法从链接解析 115 分享 code（应为 /s/<code> 形式）")
    return m.group(1), code


# 为保持与阿里驱动的命名习惯一致，也提供类方法入口。
Pan115Client.parse_share_code = staticmethod(parse_share_code)


class Pan115ShareClient:
    """115 分享源适配器：匿名（可带登录 Cookie）列分享、取直链。

    UrlStreamSource 只要求 download_url(fid) 与 open_range(...)。
    """

    def __init__(self, cookie="", timeout=60):
        self.cookie = (cookie or "").strip()
        self.timeout = timeout
        self.session = requests.Session()
        self._share_code = ""
        self._receive_code = ""
        # 递归中列出为空的子目录（115 深层目录疑似需登录的已知现象）。
        self.empty_dirs = []

    def set_share(self, share_code, receive_code=""):
        """绑定本次要取链的分享（download_url(fid) 时用）。"""
        self._share_code = share_code
        self._receive_code = receive_code or ""
        return self

    def _snap_headers(self, share_code, receive_code):
        h = {
            "User-Agent": WEB_UA,
            "Referer": "https://115cdn.com/s/%s?password=%s"
                       % (share_code, receive_code or ""),
        }
        if self.cookie:
            h["Cookie"] = self.cookie
        return h

    def _snap(self, share_code, receive_code, cid, offset=0):
        """snap 一页。返回 (items, total)。items 为 [{id, name, size, is_dir}]，
        文件 id 为 fid，目录 id 为 cid。"""
        params = {
            "share_code": share_code,
            "receive_code": receive_code or "",
            "cid": str(cid or "0"),
            "limit": str(_SHARE_LIST_LIMIT),
            "offset": str(offset),
            "asc": "0",
            "format": "json",
        }
        last_err = None
        for attempt in range(MAX_ATTEMPTS + 1):
            try:
                r = self.session.get(
                    _SHARE_SNAP_HOST + "/webapi/share/snap", params=params,
                    headers=self._snap_headers(share_code, receive_code),
                    timeout=self.timeout)
            except requests.Timeout as e:
                last_err = Pan115Error(f"115 分享接口请求超时：{e}")
            except requests.RequestException as e:
                last_err = Pan115Error(f"115 分享接口连接失败：{e}")
            else:
                try:
                    j = r.json()
                except Exception:
                    raise Pan115Error(
                        "115 分享接口返回非 JSON（HTTP %s）" % r.status_code)
                if not isinstance(j, dict):
                    raise Pan115Error("115 分享接口返回意料之外的内容")
                if j.get("state") is not True:
                    err = (j.get("error") or j.get("message") or
                           j.get("errno") or j.get("code") or "")
                    raise Pan115Error(
                        f"115 分享接口返回错误：{err or 'state=false'}")
                data = j.get("data") or {}
                total = int(data.get("count") or 0)
                items = []
                for f in data.get("list") or []:
                    if not isinstance(f, dict):
                        continue
                    name = str(f.get("n") or "")
                    if not name:
                        continue
                    try:
                        size = int(f.get("s") or 0)
                    except (TypeError, ValueError):
                        size = 0
                    fid = f.get("fid")
                    cid2 = f.get("cid")
                    if fid:
                        items.append({"id": str(fid), "name": name,
                                      "size": size, "is_dir": False})
                    elif cid2:
                        items.append({"id": str(cid2), "name": name,
                                      "size": size, "is_dir": True})
                return items, total
            if attempt < MAX_ATTEMPTS:
                time.sleep(1 * (attempt + 1))
        raise last_err or Pan115Error("115 分享接口请求失败")

    def _share_list_into(self, share_code, receive_code, cid, rel_dir, out,
                         depth):
        if depth > _SHARE_MAX_DEPTH:
            return
        offset = 0
        while True:
            items, total = self._snap(share_code, receive_code, cid, offset)
            if not items and total == 0 and depth > 0:
                # 深层子目录列出为空：115 已知现象（疑似需登录），记下来
                # 供上层提示，不直接当整个分享失效。
                self.empty_dirs.append(rel_dir or "/")
            for it in items:
                if it["is_dir"]:
                    sub = ((rel_dir + "/" + it["name"]) if rel_dir
                           else it["name"])
                    self._share_list_into(share_code, receive_code,
                                          it["id"], sub, out, depth + 1)
                else:
                    out.append({"fid": it["id"], "name": it["name"],
                                "size": it["size"], "rel_dir": rel_dir})
            offset += len(items)
            if not items or offset >= total:
                break

    def share_list_recursive(self, share_code, receive_code=""):
        """递归列出分享内全部文件。返回 [{fid, name, size, rel_dir}]。"""
        self.empty_dirs = []
        out = []
        self._share_list_into(share_code, receive_code, "0", "", out, 0)
        if not out:
            hint = ""
            if self.empty_dirs:
                hint = ("；其中 %d 个子目录列出为空（115 深层目录疑似需登录 "
                        "Cookie 才能列出，见模块注释）" % len(self.empty_dirs))
            raise Pan115Error(
                "115 分享里没有找到文件（分享可能已失效、提取码错误或为空"
                "%s）" % hint)
        return out

    def share_download_url(self, share_code, receive_code, file_id):
        """取分享文件直链。返回 (url, headers)。

        POST proapi.115.com/app/share/downurl，表单 data 为 m115 加密的
        JSON；响应 data 同样 m115 加密，解密后取 url.url。
        未实测（实测时未拿到文件 fid）。
        """
        payload = json.dumps({
            "share_code": share_code,
            "receive_code": receive_code or "",
            "file_id": str(file_id),
        }, separators=(",", ":")).encode("utf-8")
        enc = _m115_rsa_encrypt(payload)
        headers = {
            "Accept": "application/json;charset=UTF-8",
            "User-Agent": _SHARE_UA115,
            "Referer": REFERER,
        }
        if self.cookie:
            headers["Cookie"] = self.cookie
        try:
            r = self.session.post(
                PROAPI_HOST + "/app/share/downurl",
                params={"t": str(int(time.time()))},
                data={"data": enc}, headers=headers, timeout=self.timeout)
        except requests.RequestException as e:
            raise Pan115Error(f"115 分享取直链失败：{e}")
        try:
            j = r.json()
        except Exception:
            raise Pan115Error(
                "115 分享取直链返回非 JSON（HTTP %s）" % r.status_code)
        if not isinstance(j, dict) or not j.get("data"):
            raise Pan115Error(
                "115 分享取直链失败：%s" % (j.get("error") or j.get("message")
                                          or "未返回 data"))
        try:
            dec = _m115_rsa_decrypt(str(j["data"]))
            info = json.loads(dec.decode("utf-8"))
        except Exception as e:
            raise Pan115Error(f"115 分享取直链解密失败：{e}")
        url = str(((info.get("url") or {}).get("url")) or "")
        if not url:
            raise Pan115Error("115 分享未返回下载直链（分享可能已失效）")
        return url, {}

    def download_url(self, fid, name=None, size=None):
        if not self._share_code:
            raise Pan115Error("115 分享客户端未绑定分享（请先调 set_share）")
        return self.share_download_url(self._share_code, self._receive_code,
                                       str(fid))

    def open_range(self, url, headers, offset, length, timeout=120):
        """按 Range 取一段字节；失败抛 Pan115Error。"""
        h = dict(headers or {})
        h["Range"] = "bytes=%d-%d" % (offset, offset + length - 1)
        try:
            r = self.session.get(url, headers=h, timeout=timeout)
        except requests.RequestException as e:
            raise Pan115Error(f"115 分享下载失败：{e}")
        if r.status_code not in (200, 206):
            raise Pan115Error(f"115 分享下载失败：HTTP {r.status_code}")
        if r.status_code == 200 and offset > 0:
            raise Pan115Error("115 分享直链不支持分段读取（Range）")
        return r.content
