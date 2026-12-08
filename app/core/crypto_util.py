"""纯标准库密码学小工具：扫码 / 短信登录专用。

- AES-128-ECB 解密：139 扫码登录的 thirdlogin 响应可能是 AES-128-ECB
  十六进制密文（密钥 b"qPqDw263XgFgL3u8"）。纯 Python 实现移植自
  ~/workspace/qr139_login.py（2026-11-06 实测可用），不调 openssl。
- RSA PKCS#1 v1.5 加密：天翼 189 登录页的手机号 / 短信码用页面公钥
  RSA 加密，线上传 "{RSA}" + hex(ciphertext)。纯标准库实现
  （pow(m, e, n) + 最小 DER 解析），不依赖 PyPI rsa 包。
  加密格式与 cloud189 c189_utils.rsa_encode 逐字一致。
"""

import base64
import hashlib
import secrets


# ---------------------------------------------------------------------------
# AES-128-ECB 解密（纯 Python，移植自 qr139_login.py）
# ---------------------------------------------------------------------------

_AES_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16]
_AES_INV_SBOX = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d]
_AES_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


def _gf_mult(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1b
        b >>= 1
    return p


def _aes_key_expand(key):
    """AES 密钥扩展：16/24/32 字节密钥 -> 轮密钥列表（每轮 16 字节）。
    16B -> 11 轮密钥（AES-128），24B -> 13（AES-192），32B -> 15（AES-256）。
    16B 输入下与原实现输出一致。"""
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_AES_SBOX[b] for b in t]
            t[0] ^= _AES_RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            t = [_AES_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    rks = []
    for r in range(nr + 1):
        rk = []
        for c in range(4):
            rk.extend(w[r * 4 + c])
        rks.append(rk)
    return rks


def _add_round_key(state, rk):
    return [s ^ k for s, k in zip(state, rk)]


def _inv_shift_rows(s):
    # state is 16 bytes, column-major: s[4*c + r]
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[4 * c + r] = s[4 * ((c - r) % 4) + r]
    return out


def _inv_sub_bytes(s):
    return [_AES_INV_SBOX[b] for b in s]


def _inv_mix_columns(s):
    out = [0] * 16
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        out[4 * c + 0] = _gf_mult(col[0], 14) ^ _gf_mult(col[1], 11) ^ _gf_mult(col[2], 13) ^ _gf_mult(col[3], 9)
        out[4 * c + 1] = _gf_mult(col[0], 9) ^ _gf_mult(col[1], 14) ^ _gf_mult(col[2], 11) ^ _gf_mult(col[3], 13)
        out[4 * c + 2] = _gf_mult(col[0], 13) ^ _gf_mult(col[1], 9) ^ _gf_mult(col[2], 14) ^ _gf_mult(col[3], 11)
        out[4 * c + 3] = _gf_mult(col[0], 11) ^ _gf_mult(col[1], 13) ^ _gf_mult(col[2], 9) ^ _gf_mult(col[3], 14)
    return out


def aes_decrypt_block_pure(key, block):
    rks = _aes_key_expand(key)
    nr = len(rks) - 1
    s = _add_round_key(list(block), rks[nr])
    for rnd in range(nr - 1, 0, -1):
        s = _inv_shift_rows(s)
        s = _inv_sub_bytes(s)
        s = _add_round_key(s, rks[rnd])
        s = _inv_mix_columns(s)
    s = _inv_shift_rows(s)
    s = _inv_sub_bytes(s)
    s = _add_round_key(s, rks[0])
    return bytes(s)


def _shift_rows(s):
    # 正向 ShiftRows：s[4*c + r] 取自 s[4*((c+r)%4) + r]
    out = [0] * 16
    for r in range(4):
        for c in range(4):
            out[4 * c + r] = s[4 * ((c + r) % 4) + r]
    return out


def _sub_bytes(s):
    return [_AES_SBOX[b] for b in s]


def _mix_columns(s):
    out = [0] * 16
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        out[4 * c + 0] = _gf_mult(col[0], 2) ^ _gf_mult(col[1], 3) ^ col[2] ^ col[3]
        out[4 * c + 1] = col[0] ^ _gf_mult(col[1], 2) ^ _gf_mult(col[2], 3) ^ col[3]
        out[4 * c + 2] = col[0] ^ col[1] ^ _gf_mult(col[2], 2) ^ _gf_mult(col[3], 3)
        out[4 * c + 3] = _gf_mult(col[0], 3) ^ col[1] ^ col[2] ^ _gf_mult(col[3], 2)
    return out


def aes_encrypt_block_pure(key, block):
    """AES 正向加密一个 16 字节块（密钥 16/24/32 字节）。"""
    rks = _aes_key_expand(key)
    nr = len(rks) - 1
    s = _add_round_key(list(block), rks[0])
    for rnd in range(1, nr):
        s = _sub_bytes(s)
        s = _shift_rows(s)
        s = _mix_columns(s)
        s = _add_round_key(s, rks[rnd])
    s = _sub_bytes(s)
    s = _shift_rows(s)
    s = _add_round_key(s, rks[nr])
    return bytes(s)


def aes_decrypt_ecb_pure(key, cipher_bytes):
    """AES-128-ECB 解密，自动去 PKCS7 填充。"""
    if len(cipher_bytes) % 16 != 0:
        raise ValueError("ciphertext length not multiple of 16")
    out = b""
    for i in range(0, len(cipher_bytes), 16):
        out += aes_decrypt_block_pure(key, cipher_bytes[i:i + 16])
    if out:
        pad = out[-1]
        if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
            out = out[:-pad]
    return out


def aes_decrypt_hex(key, hex_str):
    """解密十六进制 AES-128-ECB 密文，返回明文字节串。"""
    return aes_decrypt_ecb_pure(key, bytes.fromhex(hex_str.strip()))


# ---------------------------------------------------------------------------
# AES-CBC / PKCS7（139 新扫码登录协议用；纯标准库）
# 与 139cas yun139/crypto.py 对齐：外层 AES-CBC(KEY_HEX_1)，
# 内层 AES-ECB(KEY_HEX_2)。139cas 用 PyCryptodome，这里纯 Python 实现，
# 不新增依赖。
# ---------------------------------------------------------------------------

def pkcs7_pad(data, block_size=16):
    padding = block_size - len(data) % block_size
    return data + bytes([padding]) * padding


def pkcs7_unpad(data):
    if not data:
        raise ValueError("pkcs7: data is empty")
    unpadding = data[-1]
    if unpadding == 0 or unpadding > 16 or unpadding > len(data):
        raise ValueError("pkcs7: invalid padding")
    if data[-unpadding:] != bytes([unpadding]) * unpadding:
        raise ValueError("pkcs7: invalid padding")
    return data[:-unpadding]


def aes_encrypt_ecb_pure(key, plaintext):
    """AES-ECB 加密（PKCS7 填充）。"""
    data = pkcs7_pad(plaintext, 16)
    out = b""
    for i in range(0, len(data), 16):
        out += aes_encrypt_block_pure(key, data[i:i + 16])
    return out


def aes_cbc_encrypt_pure(key, iv, plaintext):
    """AES-CBC 加密（PKCS7 填充），返回密文。"""
    if len(iv) != 16:
        raise ValueError("iv must be 16 bytes")
    data = pkcs7_pad(plaintext, 16)
    out = b""
    prev = iv
    for i in range(0, len(data), 16):
        block = bytes(a ^ b for a, b in zip(data[i:i + 16], prev))
        enc = aes_encrypt_block_pure(key, block)
        out += enc
        prev = enc
    return out


def aes_cbc_decrypt_pure(key, iv, ciphertext):
    """AES-CBC 解密并去 PKCS7 填充。"""
    if len(iv) != 16:
        raise ValueError("iv must be 16 bytes")
    if len(ciphertext) % 16 != 0:
        raise ValueError("ciphertext length not multiple of 16")
    out = b""
    prev = iv
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i:i + 16]
        dec = aes_decrypt_block_pure(key, block)
        out += bytes(a ^ b for a, b in zip(dec, prev))
        prev = block
    return pkcs7_unpad(out)


# ---------------------------------------------------------------------------
# RSA PKCS#1 v1.5 加密（纯标准库，天翼 189 登录用）
# ---------------------------------------------------------------------------

_B64MAP = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_BI_RM = list("0123456789abcdefghijklmnopqrstuvwxyz")


def b64tohex(a):
    """cloud189 c189_utils.b64tohex 逐字移植：base64 文本 -> hex 文本。

    注意 b64tohex(b64encode(x)) == x.hex()，只是换进制；这里保留原实现，
    与 c189_utils.rsa_encode 的调用链逐字一致，便于核对。
    """
    d = ""
    e = 0
    for i in range(len(a)):
        if list(a)[i] != "=":
            v = _B64MAP.index(list(a)[i])
            if 0 == e:
                e = 1
                d += _BI_RM[v >> 2]
                c = 3 & v
            elif 1 == e:
                e = 2
                d += _BI_RM[c << 2 | v >> 4]
                c = 15 & v
            elif 2 == e:
                e = 3
                d += _BI_RM[c]
                d += _BI_RM[v >> 2]
                c = 3 & v
            else:
                e = 0
                d += _BI_RM[c << 2 | v >> 4]
                d += _BI_RM[15 & v]
    if e == 1:
        d += _BI_RM[c << 2]
    return d


def _der_read_tlv(data, i):
    """读一个 DER TLV：返回 (tag, value_bytes, next_offset)。"""
    tag = data[i]
    i += 1
    ln = data[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + ln], i + ln


def parse_rsa_public_key_spki(pem_or_b64):
    """解析 RSA 公钥（PEM 或裸 base64 DER 体）-> (n, e)。

    接受两种形态：
      * "-----BEGIN PUBLIC KEY-----\\nMIGf...\\n-----END PUBLIC KEY-----"
      * 裸 base64 DER 体（如天翼登录页的 j_rsaKey / encryptConf 的 pubKey）
    返回模数 n 与指数 e（整数）。
    """
    s = (pem_or_b64 or "").strip()
    if "-----BEGIN" in s:
        b64 = "".join(ln.strip() for ln in s.splitlines()
                      if "-----" not in ln)
    else:
        b64 = "".join(s.split())
    der = base64.b64decode(b64)
    tag, outer, _ = _der_read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("公钥不是 DER SEQUENCE")
    # outer = SEQUENCE { algId SEQUENCE, BIT STRING { RSAPublicKey SEQUENCE } }
    _t, _alg, p = _der_read_tlv(outer, 0)
    _t, bitstr, _ = _der_read_tlv(outer, p)
    if bitstr and bitstr[0] == 0:
        bitstr = bitstr[1:]
    _t, rsapub, _ = _der_read_tlv(bitstr, 0)
    _t, n_bytes, p = _der_read_tlv(rsapub, 0)
    _t, e_bytes, _ = _der_read_tlv(rsapub, p)
    return int.from_bytes(n_bytes, "big"), int.from_bytes(e_bytes, "big")


def _rsa_pkcs1v15_pad(k, data):
    """PKCS#1 v1.5 加密填充：00 02 PS(非零随机) 00 data。返回 k 字节的 EM。"""
    ps_len = k - len(data) - 3
    if ps_len < 8:
        raise ValueError("RSA 明文过长（密钥 %d 位，最多 %d 字节）"
                         % (k * 8, k - 11))
    ps = b""
    while len(ps) < ps_len:
        chunk = secrets.token_bytes(ps_len - len(ps))
        ps += bytes(x for x in chunk if x != 0)
    return b"\x00\x02" + ps + b"\x00" + data


def rsa_pkcs1v15_encrypt(pubkey, plaintext):
    """用 RSA 公钥做 PKCS#1 v1.5 加密，返回 "{RSA}" + hex(ciphertext)。

    与 cloud189 c189_utils.rsa_encode(j_rsakey, string) 完全一致：
    rsa_encode = b64tohex(b64encode(rsa.encrypt(text, pubkey)))，
    再由调用方在前面拼 "{RSA}"（encryptConf 返回的 pre 字段）。
    1024 位密钥最多加密 117 字节（手机号 11 字节、短信码 6 字节都够）。
    """
    n, e = parse_rsa_public_key_spki(pubkey)
    k = (n.bit_length() + 7) // 8
    em = _rsa_pkcs1v15_pad(k, plaintext.encode("utf-8"))
    c = pow(int.from_bytes(em, "big"), e, n)
    c_bytes = c.to_bytes(k, "big")
    return "{RSA}" + b64tohex(base64.b64encode(c_bytes).decode("ascii"))


def rsa_pkcs1v15_encrypt_b64(pubkey, plaintext):
    """用 RSA 公钥做 PKCS#1 v1.5 加密，返回 base64(密文)。

    与 JSEncrypt（139 官方网页版 getSecretKey 用的 rsaEncrypt）一致：
    RSAES-PKCS1-v1_5、输出 base64。139 扫码登录用它把 16 字节会话 AES
    密钥加密后当 secret（mcloud-skey 头）发给服务端。
    接受 str 或 bytes 明文。
    """
    n, e = parse_rsa_public_key_spki(pubkey)
    k = (n.bit_length() + 7) // 8
    data = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
    em = _rsa_pkcs1v15_pad(k, data)
    c = pow(int.from_bytes(em, "big"), e, n)
    return base64.b64encode(c.to_bytes(k, "big")).decode("ascii")


def sha1_hex(s):
    """SHA1 十六进制大写（139 扫码登录的 secinfo 用）。"""
    return hashlib.sha1(s.encode("utf-8")).hexdigest().upper()
