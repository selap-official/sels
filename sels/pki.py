"""외부 라이브러리 없이 쓰는 최소한의 RSA / X.509 / JWT 도구.

- HTTPS 자체 서명 인증서 만들기 (tlscert.py)
- Google Workspace 서비스 계정 JWT(RS256) 서명 (cloud.py)

암호 연산은 표준 RSA(PKCS#1 v1.5, SHA-256)만 쓴다. 키 생성은 secrets 모듈의 난수와
Miller-Rabin 소수 판정을 쓴다. 표준 라이브러리 ssl 모듈로 만든 인증서를 직접 읽어 검증하는 시험이 있다.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import secrets
import time
from datetime import datetime, timezone

# ====================================================================== DER 인코딩


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def der_int(n: int) -> bytes:
    if n == 0:
        return tlv(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(0x02, b)


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def der_set(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(items))


def oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    out = bytearray([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


NULL = b"\x05\x00"


def bitstring(b: bytes, unused: int = 0) -> bytes:
    return tlv(0x03, bytes([unused]) + b)


def octets(b: bytes) -> bytes:
    return tlv(0x04, b)


def utf8(s: str) -> bytes:
    return tlv(0x0C, s.encode("utf-8"))


def der_time(t: float) -> bytes:
    d = datetime.fromtimestamp(t, timezone.utc)
    if d.year < 2050:
        return tlv(0x17, d.strftime("%y%m%d%H%M%SZ").encode())
    return tlv(0x18, d.strftime("%Y%m%d%H%M%SZ").encode())


def explicit(n: int, inner: bytes) -> bytes:
    return tlv(0xA0 | n, inner)


# ====================================================================== DER 읽기 (키 파일용 최소 파서)


def parse(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """(tag, value, 다음 위치)"""
    tag = data[pos]
    ln = data[pos + 1]
    pos += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(data[pos:pos + k], "big")
        pos += k
    return tag, data[pos:pos + ln], pos + ln


def children(value: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(value):
        tag, v, pos = parse(value, pos)
        out.append((tag, v))
    return out


# ====================================================================== RSA

_SMALL_PRIMES = [p for p in range(3, 2000) if all(p % d for d in range(2, int(p ** 0.5) + 1))]


def _probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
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


def _prime(bits: int, e: int) -> int:
    while True:
        c = secrets.randbits(bits) | (3 << (bits - 2)) | 1  # 위 두 비트를 켜서 n 이 정확히 2*bits 비트가 되게
        if math.gcd(e, c - 1) == 1 and _probable_prime(c):
            return c


class RSAKey:
    def __init__(self, n: int, e: int, d: int, p: int = 0, q: int = 0):
        self.n, self.e, self.d, self.p, self.q = n, e, d, p, q

    @property
    def size(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @classmethod
    def generate(cls, bits: int = 2048, e: int = 65537) -> "RSAKey":
        while True:
            p, q = _prime(bits // 2, e), _prime(bits // 2, e)
            if p == q:
                continue
            n = p * q
            if n.bit_length() != bits:
                continue
            lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
            return cls(n, e, pow(e, -1, lam), p, q)

    # ---------------------------------------------------------------- 서명 (PKCS#1 v1.5 + SHA-256)
    _SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

    def sign_sha256(self, data: bytes) -> bytes:
        t = self._SHA256_PREFIX + hashlib.sha256(data).digest()
        k = self.size
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        m = int.from_bytes(em, "big")
        if self.p and self.q:  # CRT 로 빠르게
            dp, dq = self.d % (self.p - 1), self.d % (self.q - 1)
            m1, m2 = pow(m, dp, self.p), pow(m, dq, self.q)
            h = (pow(self.q, -1, self.p) * (m1 - m2)) % self.p
            s = m2 + h * self.q
        else:
            s = pow(m, self.d, self.n)
        return s.to_bytes(k, "big")

    def verify_sha256(self, data: bytes, sig: bytes) -> bool:
        t = self._SHA256_PREFIX + hashlib.sha256(data).digest()
        em = pow(int.from_bytes(sig, "big"), self.e, self.n).to_bytes(self.size, "big")
        return em == b"\x00\x01" + b"\xff" * (self.size - len(t) - 3) + b"\x00" + t

    # ---------------------------------------------------------------- 직렬화
    def public_der(self) -> bytes:
        """SubjectPublicKeyInfo"""
        return seq(seq(oid("1.2.840.113549.1.1.1"), NULL), bitstring(seq(der_int(self.n), der_int(self.e))))

    def pkcs1_pem(self) -> str:
        p, q, d = self.p, self.q, self.d
        body = seq(der_int(0), der_int(self.n), der_int(self.e), der_int(d), der_int(p), der_int(q),
                   der_int(d % (p - 1)), der_int(d % (q - 1)), der_int(pow(q, -1, p)))
        return pem("RSA PRIVATE KEY", body)

    @classmethod
    def from_pem(cls, text: str) -> "RSAKey":
        """PKCS#1(BEGIN RSA PRIVATE KEY) 또는 PKCS#8(BEGIN PRIVATE KEY, 암호 없는 것) 개인키."""
        der = unpem(text)
        _, body, _ = parse(der)
        items = children(body)
        if len(items) >= 3 and items[1][0] == 0x30 and items[2][0] == 0x04:  # PKCS#8
            _, body, _ = parse(items[2][1])
            items = children(body)
        ints = [int.from_bytes(v, "big") for tag, v in items if tag == 0x02]
        if len(ints) < 6:
            raise ValueError("RSA 개인키 형식이 아닙니다")
        _, n, e, d, p, q = ints[:6]
        return cls(n, e, d, p, q)


def pem(label: str, der: bytes) -> str:
    b = base64.b64encode(der).decode()
    lines = [b[i:i + 64] for i in range(0, len(b), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def unpem(text: str) -> bytes:
    lines = [ln.strip() for ln in text.strip().splitlines()]
    body = "".join(ln for ln in lines if ln and not ln.startswith("-----"))
    return base64.b64decode(body)


# ====================================================================== X.509 자체 서명 인증서

SHA256_RSA = seq(oid("1.2.840.113549.1.1.11"), NULL)


def _name(cn: str, org: str = "") -> bytes:
    rdns = [der_set(seq(oid("2.5.4.3"), utf8(cn)))]
    if org:
        rdns.append(der_set(seq(oid("2.5.4.10"), utf8(org))))
    return seq(*rdns)


def _ext(o: str, value: bytes, critical: bool = False) -> bytes:
    return seq(oid(o), *([tlv(0x01, b"\xff")] if critical else []), octets(value))


def self_signed_cert(key: RSAKey, cn: str, names: list[str], days: int = 825, org: str = "SelS",
                     now: float | None = None) -> bytes:
    """DER 인증서. names: SAN 에 넣을 호스트 이름/IP."""
    now = time.time() if now is None else now
    san = []
    for n in names:
        try:
            san.append(tlv(0x87, ipaddress.ip_address(n).packed))
        except ValueError:
            san.append(tlv(0x82, n.encode("idna")))
    spki = key.public_der()
    _, spk_body, _ = parse(spki)
    key_bits = children(spk_body)[1][1][1:]  # BIT STRING 의 앞 1바이트(unused bits) 제외
    ski = hashlib.sha1(key_bits).digest()
    exts = [
        _ext("2.5.29.19", seq(tlv(0x01, b"\xff")), critical=True),          # basicConstraints CA:TRUE (자체 서명 신뢰 앵커용)
        _ext("2.5.29.15", bitstring(b"\xa4", 2), critical=True),            # digitalSignature, keyEncipherment, keyCertSign
        _ext("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.1"))),                    # serverAuth
        _ext("2.5.29.17", seq(*san)),                                         # subjectAltName
        _ext("2.5.29.14", octets(ski)),                                       # subjectKeyIdentifier
    ]
    name = _name(cn, org)
    tbs = seq(explicit(0, der_int(2)), der_int(secrets.randbits(120) | (1 << 119)), SHA256_RSA, name,
              seq(der_time(now - 86400), der_time(now + days * 86400)), name, spki, explicit(3, seq(*exts)))
    return seq(tbs, SHA256_RSA, bitstring(key.sign_sha256(tbs)))


def cert_not_after(der: bytes) -> float:
    """인증서 만료 시각(epoch)."""
    _, body, _ = parse(der)
    tbs = children(children(body)[0][1])
    validity = next(v for t, v in tbs if t == 0x30 and len(children(v)) == 2 and children(v)[0][0] in (0x17, 0x18))
    tag, raw = children(validity)[1]
    fmt = "%y%m%d%H%M%SZ" if tag == 0x17 else "%Y%m%d%H%M%SZ"
    return datetime.strptime(raw.decode(), fmt).replace(tzinfo=timezone.utc).timestamp()


def fingerprint(der: bytes) -> str:
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


# ====================================================================== JWT (RS256)


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwt_rs256(claims: dict, key: RSAKey, headers: dict | None = None) -> str:
    h = {"alg": "RS256", "typ": "JWT", **(headers or {})}
    signing = b64url(json.dumps(h, separators=(",", ":")).encode()) + "." + \
        b64url(json.dumps(claims, separators=(",", ":")).encode())
    return signing + "." + b64url(key.sign_sha256(signing.encode()))
