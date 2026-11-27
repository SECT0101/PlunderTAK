# PlunderTAK certificate helpers in pure Python (stdlib only), so no openssl is needed:
#   - RSA key generation + PKCS#10 CSR (for TAK Server enrollment)
#   - PKCS#12 (.p12) reader: PBES2 (PBKDF2 + AES-CBC) and legacy PKCS#12 PBE (3DES, RC2)
# Not a general crypto library: just enough for TAK client certificates.
import base64, hashlib, hmac, os, struct

# ---------------------------------------------------------------------------------------------
# DER
# ---------------------------------------------------------------------------------------------
def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def d_int(v):
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=False)
    if b[0] & 0x80:
        b = b"\0" + b
    while len(b) > 1 and b[0] == 0 and not b[1] & 0x80:
        b = b[1:]
    return tlv(0x02, b)


def d_seq(*items):
    return tlv(0x30, b"".join(items))


def d_set(*items):
    return tlv(0x31, b"".join(items))


def d_oid(s):
    p = [int(x) for x in s.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for v in p[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(enc))
    return tlv(0x06, out)


def d_null():
    return b"\x05\x00"


def d_bits(b):
    return tlv(0x03, b"\0" + b)


def d_utf8(s):
    return tlv(0x0C, s.encode("utf-8"))


def d_printable(s):
    return tlv(0x13, s.encode("ascii"))


def parse(buf, i=0):
    """-> (tag, value_bytes, next_index)"""
    tag = buf[i]
    ln = buf[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0:  # indefinite length (BER) - not used by the files we read
            raise ValueError("indefinite length")
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    return tag, buf[i:i + ln], i + ln


def children(buf):
    out, i = [], 0
    while i < len(buf):
        t, v, i = parse(buf, i)
        out.append((t, v))
    return out


def oid_str(v):
    p = [v[0] // 40, v[0] % 40]
    acc = 0
    for b in v[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            p.append(acc)
            acc = 0
    return ".".join(map(str, p))


def pem(kind, der):
    b = base64.b64encode(der).decode()
    return "-----BEGIN %s-----\n%s\n-----END %s-----\n" % (kind, "\n".join(b[i:i + 64] for i in range(0, len(b), 64)), kind)


# ---------------------------------------------------------------------------------------------
# RSA key + CSR
# ---------------------------------------------------------------------------------------------
_SMALL = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** .5) + 1, 2))]


def _probable_prime(n, rounds=24):
    for p in _SMALL:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = 2 + int.from_bytes(os.urandom(32), "big") % (n - 3)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        c = int.from_bytes(os.urandom(bits // 8), "big") | (3 << (bits - 2)) | 1
        if _probable_prime(c):
            return c


def rsa_generate(bits=2048, e=65537):
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        if p == q:
            continue
        phi = (p - 1) * (q - 1)
        if phi % e == 0:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        d = pow(e, -1, phi)
        return {"n": n, "e": e, "d": d, "p": p, "q": q, "dp": d % (p - 1), "dq": d % (q - 1), "qi": pow(q, -1, p)}


def rsa_key_pem(k):
    der = d_seq(d_int(0), d_int(k["n"]), d_int(k["e"]), d_int(k["d"]), d_int(k["p"]), d_int(k["q"]),
                d_int(k["dp"]), d_int(k["dq"]), d_int(k["qi"]))
    return pem("RSA PRIVATE KEY", der)


def _rsa_sign_sha256(k, data):
    h = hashlib.sha256(data).digest()
    t = bytes.fromhex("3031300d060960864801650304020105000420") + h
    klen = (k["n"].bit_length() + 7) // 8
    em = b"\x00\x01" + b"\xff" * (klen - len(t) - 3) + b"\x00" + t
    m = int.from_bytes(em, "big")
    s1, s2 = pow(m, k["dp"], k["p"]), pow(m, k["dq"], k["q"])
    s = s2 + k["q"] * ((k["qi"] * (s1 - s2)) % k["p"])
    return s.to_bytes(klen, "big")


_NAME_OIDS = {"C": "2.5.4.6", "ST": "2.5.4.8", "L": "2.5.4.7", "O": "2.5.4.10", "OU": "2.5.4.11", "CN": "2.5.4.3"}


def csr_der(k, subject):
    """subject: list of (attr, value) e.g. [("O","TAK"),("OU","TAK"),("CN","user")]"""
    rdns = []
    for a, v in subject:
        oid = _NAME_OIDS.get(a.upper())
        if not oid:
            continue
        val = d_printable(v) if a.upper() == "C" else d_utf8(v)
        rdns.append(d_set(d_seq(d_oid(oid), val)))
    name = d_seq(*rdns)
    spki = d_seq(d_seq(d_oid("1.2.840.113549.1.1.1"), d_null()), d_bits(d_seq(d_int(k["n"]), d_int(k["e"]))))
    info = d_seq(d_int(0), name, spki, b"\xa0\x00")
    sig = _rsa_sign_sha256(k, info)
    return d_seq(info, d_seq(d_oid("1.2.840.113549.1.1.11"), d_null()), d_bits(sig))


# ---------------------------------------------------------------------------------------------
# AES (decrypt only, CBC)
# ---------------------------------------------------------------------------------------------
def _aes_tables():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    return sbox, inv


_SBOX, _INV = _aes_tables()


def _xt(a):
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _mul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xt(a)
        b >>= 1
    return r


_M9 = [_mul(i, 9) for i in range(256)]
_M11 = [_mul(i, 11) for i in range(256)]
_M13 = [_mul(i, 13) for i in range(256)]
_M14 = [_mul(i, 14) for i in range(256)]


def _expand(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    rcon = 1
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = t[1:] + t[:1]
            t = [_SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = _xt(rcon)
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([a ^ b for a, b in zip(w[i - nk], t)])
    return [sum(w[4 * r:4 * r + 4], []) for r in range(nr + 1)], nr


def _aes_decrypt_block(rk, nr, blk):
    s = [b ^ k for b, k in zip(blk, rk[nr])]
    for rnd in range(nr - 1, -1, -1):
        # inverse shift rows (column-major state)
        s = [s[((c - r) % 4) * 4 + r] for c in range(4) for r in range(4)]
        s = [_INV[b] for b in s]
        s = [b ^ k for b, k in zip(s, rk[rnd])]
        if rnd:
            o = []
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                o += [_M14[a0] ^ _M11[a1] ^ _M13[a2] ^ _M9[a3], _M9[a0] ^ _M14[a1] ^ _M11[a2] ^ _M13[a3],
                      _M13[a0] ^ _M9[a1] ^ _M14[a2] ^ _M11[a3], _M11[a0] ^ _M13[a1] ^ _M9[a2] ^ _M14[a3]]
            s = o
    return bytes(s)


def aes_cbc_decrypt(key, iv, data):
    rk, nr = _expand(key)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 16):
        blk = data[i:i + 16]
        out += bytes(a ^ b for a, b in zip(_aes_decrypt_block(rk, nr, blk), prev))
        prev = blk
    return _unpad(bytes(out), 16)


def _unpad(b, bs):
    n = b[-1] if b else 0
    if not 1 <= n <= bs or b[-n:] != bytes([n]) * n:
        raise ValueError("bad padding (wrong password?)")
    return b[:-n]


# ---------------------------------------------------------------------------------------------
# DES / 3DES (decrypt, CBC) - legacy PKCS#12
# ---------------------------------------------------------------------------------------------
_PC1 = [57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4]
_PC2 = [14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32]
_SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
_IP = [58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
       57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7]
_FP = [40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30, 37, 5, 45, 13, 53, 21, 61, 29,
       36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27, 34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25]
_E = [32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
      16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1]
_P = [16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25]
_S = [
    [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]]


def _perm(v, table, nbits):
    o = 0
    for t in table:
        o = (o << 1) | ((v >> (nbits - t)) & 1)
    return o


def _des_keys(key8):
    k = _perm(int.from_bytes(key8, "big"), _PC1, 64)
    c, d = k >> 28, k & 0xFFFFFFF
    ks = []
    for s in _SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        ks.append(_perm((c << 28) | d, _PC2, 56))
    return ks


def _des_block(ks, blk, decrypt):
    v = _perm(int.from_bytes(blk, "big"), _IP, 64)
    l, r = v >> 32, v & 0xFFFFFFFF
    for k in (reversed(ks) if decrypt else ks):
        x = _perm(r, _E, 32) ^ k
        f = 0
        for i in range(8):
            six = (x >> (42 - 6 * i)) & 0x3F
            f = (f << 4) | _S[i][((six & 0x20) >> 4 | (six & 1)) * 16 + ((six >> 1) & 0xF)]
        l, r = r, l ^ _perm(f, _P, 32)
    return _perm((r << 32) | l, _FP, 64).to_bytes(8, "big")


def des3_cbc_decrypt(key, iv, data):
    k1, k2, k3 = _des_keys(key[:8]), _des_keys(key[8:16]), _des_keys(key[16:24])
    out, prev = bytearray(), iv
    for i in range(0, len(data), 8):
        blk = data[i:i + 8]
        p = _des_block(k1, _des_block(k2, _des_block(k3, blk, True), False), True)
        out += bytes(a ^ b for a, b in zip(p, prev))
        prev = blk
    return _unpad(bytes(out), 8)


# ---------------------------------------------------------------------------------------------
# RC2 (decrypt, CBC) - legacy PKCS#12 certificate bags (RC2-40 / RC2-128)
# ---------------------------------------------------------------------------------------------
_PITABLE = bytes.fromhex(
    "d978f9c419ddb5ed28e9fd794aa0d89dc67e37832b76538e624c6488448bfba2179a59f587b34f1361456d8d09817d32"
    "bd8f40eb86b77b0bf09521225c6b4e8254d66593ce60b21c7356c014a78cf1dc1275ca1f3bbee4d1423dd430a33cb626"
    "6fbf0eda4669075727f21d9bbc944303f811c7f690ef3ee706c3d52fc8661ed708e8eade8052eef784aa72ac354d6a2a"
    "961ad2715a1549744b9fd05e0418a4ecc2e0416e0f51cbcc2491af50a1f47039997c3a8523b8b47afc02365b25559731"
    "2d5dfa98e38a92ae05df2910676cbac9d300e6cfe19ea82c6316013f58e289a90d38341bab33ffb0bb480c5fb9b1cd2e"
    "c5f3db47e5a59c770aa62068fe7fc1ad")


def _rc2_keyexp(key, bits):
    L = bytearray(key) + bytearray(128 - len(key))
    T = len(key)
    for i in range(T, 128):
        L[i] = _PITABLE[(L[i - 1] + L[i - T]) & 0xFF]
    T8 = (bits + 7) // 8
    TM = 0xFF % (1 << (8 + bits - 8 * T8))
    L[128 - T8] = _PITABLE[L[128 - T8] & TM]
    for i in range(127 - T8, -1, -1):
        L[i] = _PITABLE[L[i + 1] ^ L[i + T8]]
    return [L[2 * i] | (L[2 * i + 1] << 8) for i in range(64)]


def _rc2_decrypt_block(K, blk):
    R = list(struct.unpack("<4H", blk))
    s = [1, 2, 3, 5]
    j = 63
    for rnd in range(16):
        for i in (3, 2, 1, 0):
            R[i] = ((R[i] >> s[i]) | (R[i] << (16 - s[i]))) & 0xFFFF
            R[i] = (R[i] - K[j] - (R[(i - 1) % 4] & R[(i - 2) % 4]) - (~R[(i - 1) % 4] & R[(i - 3) % 4])) & 0xFFFF
            j -= 1
        if rnd in (4, 10):
            for i in (3, 2, 1, 0):
                R[i] = (R[i] - K[R[(i - 1) % 4] & 63]) & 0xFFFF
    return struct.pack("<4H", *R)


def rc2_cbc_decrypt(key, iv, data, bits):
    K = _rc2_keyexp(key, bits)
    out, prev = bytearray(), iv
    for i in range(0, len(data), 8):
        blk = data[i:i + 8]
        out += bytes(a ^ b for a, b in zip(_rc2_decrypt_block(K, blk), prev))
        prev = blk
    return _unpad(bytes(out), 8)


# ---------------------------------------------------------------------------------------------
# PKCS#12
# ---------------------------------------------------------------------------------------------
def _p12_kdf(pw_bmp, salt, iters, id_byte, n, hname="sha1"):
    """RFC 7292 appendix B.2"""
    h = getattr(hashlib, hname)
    u, v = h().digest_size, 64
    D = bytes([id_byte]) * v
    fill = lambda b: (b * ((v * ((len(b) + v - 1) // v)) // len(b) + 1))[:v * ((len(b) + v - 1) // v)] if b else b""
    I = bytearray(fill(salt) + fill(pw_bmp))
    out = b""
    while len(out) < n:
        A = h(D + bytes(I)).digest()
        for _ in range(iters - 1):
            A = h(A).digest()
        out += A
        B = (A * (v // u + 1))[:v]
        Bn = int.from_bytes(B, "big")
        for j in range(0, len(I), v):
            x = (int.from_bytes(I[j:j + v], "big") + Bn + 1) % (1 << (8 * v))
            I[j:j + v] = x.to_bytes(v, "big")
    return out[:n]


_HMAC = {"1.2.840.113549.2.7": "sha1", "1.2.840.113549.2.9": "sha256", "1.2.840.113549.2.10": "sha384",
         "1.2.840.113549.2.11": "sha512", "1.2.840.113549.2.8": "sha224"}
_AES = {"2.16.840.1.101.3.4.1.2": 16, "2.16.840.1.101.3.4.1.22": 24, "2.16.840.1.101.3.4.1.42": 32}


def _decrypt(alg, data, password):
    """alg = AlgorithmIdentifier bytes (SEQUENCE body)"""
    items = children(alg)
    oid = oid_str(items[0][1])
    pw_utf8 = password.encode("utf-8")
    pw_bmp = (password + "\0").encode("utf-16-be")
    if oid == "1.2.840.113549.1.5.13":  # PBES2
        kdf, enc = children(items[1][1])
        kdf_items = children(kdf[1])
        if oid_str(kdf_items[0][1]) != "1.2.840.113549.1.5.12":
            raise ValueError("unsupported key derivation")
        prm = children(kdf_items[1][1])
        salt = prm[0][1]
        iters = int.from_bytes(prm[1][1], "big")
        prf = "sha1"
        keylen = None
        for t, v in prm[2:]:
            if t == 0x02:
                keylen = int.from_bytes(v, "big")
            elif t == 0x30:
                prf = _HMAC.get(oid_str(children(v)[0][1]), "sha1")
        enc_items = children(enc[1])
        eoid = oid_str(enc_items[0][1])
        iv = enc_items[1][1]
        if eoid in _AES:
            kl = keylen or _AES[eoid]
            last = None
            for pw in (pw_utf8, pw_bmp[:-2]):
                try:
                    key = hashlib.pbkdf2_hmac(prf, pw, salt, iters, kl)
                    return aes_cbc_decrypt(key, iv, data)
                except ValueError as e:
                    last = e
            raise last
        if eoid == "1.2.840.113549.3.7":  # des-ede3-cbc
            key = hashlib.pbkdf2_hmac(prf, pw_utf8, salt, iters, 24)
            return des3_cbc_decrypt(key, iv, data)
        raise ValueError("unsupported cipher %s" % eoid)
    legacy = {"1.2.840.113549.1.12.1.3": ("3des", 24), "1.2.840.113549.1.12.1.4": ("2des", 16),
              "1.2.840.113549.1.12.1.5": ("rc2", 16), "1.2.840.113549.1.12.1.6": ("rc2", 5)}
    if oid in legacy:
        kind, kl = legacy[oid]
        prm = children(items[1][1])
        salt, iters = prm[0][1], int.from_bytes(prm[1][1], "big")
        key = _p12_kdf(pw_bmp, salt, iters, 1, kl)
        iv = _p12_kdf(pw_bmp, salt, iters, 2, 8)
        if kind == "3des":
            return des3_cbc_decrypt(key, iv, data)
        if kind == "2des":
            return des3_cbc_decrypt(key + key[:8], iv, data)
        return rc2_cbc_decrypt(key, iv, data, kl * 8)
    raise ValueError("unsupported encryption %s" % oid)


def _check_mac(pfx_items, auth_content, password):
    if len(pfx_items) < 3:
        return
    mac = children(pfx_items[2][1])
    digest_info = children(mac[0][1])
    alg = oid_str(children(digest_info[0][1])[0][1])
    want = digest_info[1][1]
    salt = mac[1][1]
    iters = int.from_bytes(mac[2][1], "big") if len(mac) > 2 else 1
    hname = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
             "2.16.840.1.101.3.4.2.3": "sha512"}.get(alg)
    if not hname:
        return
    n = hashlib.new(hname).digest_size
    for pw in ((password + "\0").encode("utf-16-be"), password.encode("utf-8")):
        key = _p12_kdf(pw, salt, iters, 3, n, hname)
        if hmac.compare_digest(hmac.new(key, auth_content, hname).digest(), want):
            return
    raise ValueError("wrong password for this .p12 (the integrity check failed)")


def read_p12(data, password):
    """-> (key_pem or None, [cert_pem, ...]). Raises ValueError with a readable reason."""
    try:
        t, pfx, _ = parse(data)
        items = children(pfx)
        ci = children(items[1][1])
        if oid_str(ci[0][1]) != "1.2.840.113549.1.7.1":
            raise ValueError("public-key protected .p12 files are not supported")
        auth_content = children(ci[1][1])[0][1]
    except (IndexError, ValueError) as e:
        if "supported" in str(e):
            raise
        raise ValueError("not a .p12 file (%s)" % e)
    _check_mac(items, auth_content, password)
    keys, certs = [], []

    def bags(safe_contents):
        for t, bag in children(parse(safe_contents)[1]):
            b = children(bag)
            bag_id = oid_str(b[0][1])
            val = children(b[1][1])[0]
            if bag_id == "1.2.840.113549.1.12.10.1.1":  # keyBag
                keys.append(tlv(val[0], val[1]))
            elif bag_id == "1.2.840.113549.1.12.10.1.2":  # pkcs8ShroudedKeyBag
                epki = children(val[1])
                keys.append(_decrypt(epki[0][1], epki[1][1], password))
            elif bag_id == "1.2.840.113549.1.12.10.1.3":  # certBag
                cb = children(val[1])
                if oid_str(cb[0][1]) == "1.2.840.113549.1.9.22.1":
                    certs.append(children(cb[1][1])[0][1])

    for t, ci in children(parse(auth_content)[1]):
        c = children(ci)
        ctype = oid_str(c[0][1])
        if ctype == "1.2.840.113549.1.7.1":
            bags(children(c[1][1])[0][1])
        elif ctype == "1.2.840.113549.1.7.6":
            ed = children(children(c[1][1])[0][1])
            eci = children(ed[1][1])
            alg = eci[1][1]
            enc = eci[2][1]
            if eci[2][0] == 0xA0:     # constructed [0]: concatenated OCTET STRINGs
                enc = b"".join(v for _, v in children(enc))
            bags(_decrypt(alg, enc, password))
    return (pem("PRIVATE KEY", keys[0]) if keys else None), [pem("CERTIFICATE", c) for c in certs]


def _rsa_n_from_cert(der):
    tbs = children(children(parse(der)[1])[0][1])
    off = 1 if tbs[0][0] == 0xA0 else 0
    spki = children(tbs[5 + off][1])
    pub = parse(spki[1][1][1:])[1]          # BIT STRING minus the unused-bits byte
    return int.from_bytes(children(pub)[0][1], "big")


def _rsa_n_from_key_pem(key_pem):
    der = base64.b64decode("".join(l for l in key_pem.splitlines() if not l.startswith("-----")))
    items = children(parse(der)[1])
    if items[0][0] == 0x02 and len(items) >= 3 and items[1][0] == 0x30:   # PKCS#8
        items = children(parse(items[2][1])[1])
    return int.from_bytes(items[1][1], "big")


def split_chain(key_pem, cert_pems):
    """-> (leaf_pem or None, [other cert pems]) - the leaf is the cert matching the private key."""
    if not key_pem:
        return None, list(cert_pems)
    try:
        n = _rsa_n_from_key_pem(key_pem)
    except Exception:
        return (cert_pems[0] if cert_pems else None), list(cert_pems[1:])
    leaf, rest = None, []
    for c in cert_pems:
        der = base64.b64decode("".join(l for l in c.splitlines() if not l.startswith("-----")))
        try:
            match = _rsa_n_from_cert(der) == n
        except Exception:
            match = False
        if match and leaf is None:
            leaf = c
        else:
            rest.append(c)
    return leaf, rest
