"""TLS records on the wire: build a ClientHello, parse what comes back.

Only the handshake messages a passive observer would see are parsed: the
ServerHello (or HelloRetryRequest), and for TLS 1.2 and older the
Certificate, CertificateStatus and ServerKeyExchange messages. KVANT never
completes the handshake and never sends application data.

All parsing is bounds-checked; malformed input raises ParseError.
"""

from __future__ import annotations

import hashlib
import os
import struct
from dataclasses import dataclass, field

# Protocol constants (RFC 8446, RFC 5246, RFC 6101). These are wire-format
# numbers, not classifications.
V_SSL3, V_TLS10, V_TLS11, V_TLS12, V_TLS13 = 0x0300, 0x0301, 0x0302, 0x0303, 0x0304
VERSION_NAMES = {0x0002: "SSLv2", V_SSL3: "SSLv3", V_TLS10: "TLSv1.0", V_TLS11: "TLSv1.1",
                 V_TLS12: "TLSv1.2", V_TLS13: "TLSv1.3"}
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
TLS13_DOWNGRADE = (b"DOWNGRD\x01", b"DOWNGRD\x00")

EXT_SERVER_NAME = 0
EXT_STATUS_REQUEST = 5
EXT_SUPPORTED_GROUPS = 10
EXT_EC_POINT_FORMATS = 11
EXT_SIGNATURE_ALGORITHMS = 13
EXT_ALPN = 16
EXT_EXTENDED_MASTER_SECRET = 23
EXT_SESSION_TICKET = 35
EXT_SUPPORTED_VERSIONS = 43
EXT_PSK_MODES = 45
EXT_COOKIE = 44
EXT_KEY_SHARE = 51
EXT_RENEGOTIATION_INFO = 0xFF01

HS_SERVER_HELLO = 2
HS_CERTIFICATE = 11
HS_SERVER_KEY_EXCHANGE = 12
HS_SERVER_HELLO_DONE = 14
HS_CERTIFICATE_STATUS = 22

ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          42: "bad_certificate", 43: "unsupported_certificate", 47: "illegal_parameter", 50: "decode_error",
          51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
          86: "inappropriate_fallback", 90: "user_canceled", 109: "missing_extension",
          110: "unsupported_extension", 112: "unrecognized_name", 120: "no_application_protocol"}

MAX_HANDSHAKE_BYTES = 256 * 1024


class ParseError(Exception):
    pass


class Reader:
    def __init__(self, data: bytes):
        self.d = data
        self.i = 0

    def remaining(self) -> int:
        return len(self.d) - self.i

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.d):
            raise ParseError("truncated")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u24(self) -> int:
        b = self.take(3)
        return (b[0] << 16) | (b[1] << 8) | b[2]

    def vec8(self) -> bytes:
        return self.take(self.u8())

    def vec16(self) -> bytes:
        return self.take(self.u16())

    def vec24(self) -> bytes:
        return self.take(self.u24())


def _u16(n: int) -> bytes:
    return struct.pack(">H", n)


def _vec8(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def _vec16(b: bytes) -> bytes:
    return _u16(len(b)) + b


def _u24(n: int) -> bytes:
    return bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF])


def _ext(t: int, body: bytes) -> bytes:
    return _u16(t) + _vec16(body)


# ---------------------------------------------------------------- key shares
def key_share_for(group_name: str, group_code: int) -> bytes | None:
    """A well-formed client key share for a group, built from public parts
    only. The matching private key is discarded: KVANT never finishes the
    handshake. Returns None for groups KVANT cannot build a share for."""
    from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    n = group_name.lower()

    def ecpoint(curve) -> bytes:
        return ec.generate_private_key(curve).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)

    def x25519pub() -> bytes:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def mlkem_ek(k: int) -> bytes:
        # FIPS 203 encapsulation key: 384*k bytes of 12-bit coefficients
        # followed by a 32-byte seed. All-zero coefficients pass the modulus
        # check; the seed is random.
        return bytes(384 * k) + os.urandom(32)

    kmap = {"512": 2, "768": 3, "1024": 4}
    if n == "x25519":
        return x25519pub()
    if n == "x448":
        return x448.X448PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if n == "secp256r1":
        return ecpoint(ec.SECP256R1())
    if n == "secp384r1":
        return ecpoint(ec.SECP384R1())
    if n == "secp521r1":
        return ecpoint(ec.SECP521R1())
    if n.startswith("ffdhe") and n[5:].isdigit():
        size = int(n[5:]) // 8
        return (2).to_bytes(size, "big")
    for size, k in kmap.items():
        if n == f"mlkem{size}":
            return mlkem_ek(k)
    if n == "x25519mlkem768":
        return mlkem_ek(3) + x25519pub()
    if n == "secp256r1mlkem768":
        return ecpoint(ec.SECP256R1()) + mlkem_ek(3)
    if n == "secp384r1mlkem1024":
        return ecpoint(ec.SECP384R1()) + mlkem_ek(4)
    if n == "mlkem1024x448":
        return mlkem_ek(4) + x448.X448PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return None


# ---------------------------------------------------------------- ClientHello
@dataclass
class HelloSpec:
    server_name: str | None
    max_version: int = V_TLS13
    versions: list[int] = field(default_factory=lambda: [V_TLS13, V_TLS12])  # for supported_versions
    ciphers: list[int] = field(default_factory=list)
    groups: list[int] = field(default_factory=list)
    key_shares: list[tuple[int, bytes]] = field(default_factory=list)
    sigalgs: list[int] = field(default_factory=list)
    alpn: list[str] = field(default_factory=list)
    status_request: bool = True
    scsv_renegotiation: bool = True


def client_hello(spec: HelloSpec) -> bytes:
    tls13 = V_TLS13 in spec.versions
    legacy_version = min(spec.max_version, V_TLS12)
    random = os.urandom(32)
    session_id = os.urandom(32) if tls13 else b""
    suites = list(spec.ciphers)
    if spec.scsv_renegotiation and 0x00FF not in suites:
        suites.append(0x00FF)
    exts = b""
    if spec.server_name:
        name = spec.server_name.encode("idna")
        exts += _ext(EXT_SERVER_NAME, _vec16(b"\x00" + _vec16(name)))
    if spec.groups:
        exts += _ext(EXT_SUPPORTED_GROUPS, _vec16(b"".join(_u16(g) for g in spec.groups)))
    exts += _ext(EXT_EC_POINT_FORMATS, _vec8(b"\x00"))
    if spec.sigalgs:
        exts += _ext(EXT_SIGNATURE_ALGORITHMS, _vec16(b"".join(_u16(s) for s in spec.sigalgs)))
    if spec.status_request:
        exts += _ext(EXT_STATUS_REQUEST, b"\x01" + _vec16(b"") + _vec16(b""))
    if spec.alpn:
        exts += _ext(EXT_ALPN, _vec16(b"".join(_vec8(a.encode()) for a in spec.alpn)))
    exts += _ext(EXT_EXTENDED_MASTER_SECRET, b"")
    exts += _ext(EXT_SESSION_TICKET, b"")
    if tls13:
        exts += _ext(EXT_SUPPORTED_VERSIONS, _vec8(b"".join(_u16(v) for v in spec.versions)))
        exts += _ext(EXT_PSK_MODES, _vec8(b"\x01"))
        shares = b"".join(_u16(g) + _vec16(k) for g, k in spec.key_shares)
        exts += _ext(EXT_KEY_SHARE, _vec16(shares))
    body = _u16(legacy_version) + random + _vec8(session_id)
    body += _vec16(b"".join(_u16(c) for c in suites))
    body += _vec8(b"\x00")
    body += _vec16(exts)
    hs = bytes([1]) + _u24(len(body)) + body
    return _records(22, V_TLS10 if spec.max_version >= V_TLS10 else V_SSL3, hs)


def _records(ctype: int, version: int, payload: bytes) -> bytes:
    out = b""
    for i in range(0, len(payload), 16384):
        chunk = payload[i:i + 16384]
        out += bytes([ctype]) + _u16(version) + _u16(len(chunk)) + chunk
    return out


def sslv2_client_hello(ciphers: list[bytes]) -> bytes:
    """SSL 2.0 CLIENT-HELLO (two-byte header). `ciphers` are 3-byte kinds."""
    challenge = os.urandom(16)
    body = bytes([1]) + _u16(0x0002) + _u16(3 * len(ciphers)) + _u16(0) + _u16(len(challenge))
    body += b"".join(ciphers) + challenge
    return _u16(0x8000 | len(body)) + body


# ---------------------------------------------------------------- responses
@dataclass
class ServerResponse:
    alert: tuple[int, int] | None = None  # (level, description)
    hello_retry: bool = False
    version: int | None = None  # negotiated (supported_versions aware)
    legacy_version: int | None = None
    cipher: int | None = None
    group: int | None = None  # TLS 1.3 key_share selected group, or TLS 1.2 ECDHE named curve
    server_share: bytes = b""  # TLS 1.3 ServerHello key_exchange bytes
    cookie: bytes = b""  # HelloRetryRequest cookie, echoed in the second ClientHello
    dh_bits: int | None = None  # TLS 1.2 DHE prime size
    ske_sigalg: int | None = None
    certificates: list[bytes] = field(default_factory=list)
    ocsp_stapled: bool = False
    extensions: list[int] = field(default_factory=list)
    alpn: str | None = None
    downgrade_marker: bool = False
    sslv2: bool = False
    raw_len: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def accepted(self) -> bool:
        return self.alert is None and (self.version is not None or self.sslv2)

    def alert_name(self) -> str:
        return ALERTS.get(self.alert[1], str(self.alert[1])) if self.alert else ""


def parse_server_hello(body: bytes, resp: ServerResponse) -> None:
    r = Reader(body)
    resp.legacy_version = r.u16()
    random = r.take(32)
    if random == HRR_RANDOM:
        resp.hello_retry = True
    if random[24:] in TLS13_DOWNGRADE:
        resp.downgrade_marker = True
    r.vec8()  # session id
    resp.cipher = r.u16()
    r.u8()  # compression
    resp.version = resp.legacy_version
    if r.remaining() >= 2:
        ext = Reader(r.vec16())
        while ext.remaining() >= 4:
            et = ext.u16()
            ed = Reader(ext.vec16())
            resp.extensions.append(et)
            if et == EXT_SUPPORTED_VERSIONS and ed.remaining() >= 2:
                resp.version = ed.u16()
            elif et == EXT_KEY_SHARE and ed.remaining() >= 2:
                resp.group = ed.u16()  # HRR: selected group only; SH: group + share
                if not resp.hello_retry and ed.remaining() >= 2:
                    resp.server_share = ed.vec16()
            elif et == EXT_COOKIE and ed.remaining() >= 2:
                resp.cookie = ed.vec16()
            elif et == EXT_ALPN and ed.remaining() >= 3:
                lst = Reader(ed.vec16())
                resp.alpn = lst.vec8().decode("ascii", "replace")
            elif et == EXT_STATUS_REQUEST:
                pass


def parse_certificate(body: bytes, resp: ServerResponse, tls13: bool = False) -> None:
    r = Reader(body)
    if tls13:
        r.vec8()
    certs = Reader(r.vec24())
    while certs.remaining() >= 3:
        resp.certificates.append(certs.vec24())
        if tls13:
            certs.vec16()
        if len(resp.certificates) > 16:
            resp.notes.append("certificate chain truncated at 16 entries")
            break


def parse_server_key_exchange(body: bytes, resp: ServerResponse) -> None:
    """Best effort: ECDHE (named curve) and DHE (prime size). Which one it is
    depends on the negotiated suite; try ECDHE layout first."""
    r = Reader(body)
    try:
        curve_type = r.u8()
        if curve_type == 3:
            resp.group = r.u16()
            r.vec8()  # point
            if r.remaining() >= 4:
                resp.ske_sigalg = r.u16()
            return
    except ParseError:
        pass
    r = Reader(body)
    try:
        p = r.vec16()
        r.vec16()
        r.vec16()
        resp.dh_bits = len(p.lstrip(b"\x00")) * 8
        if r.remaining() >= 4:
            resp.ske_sigalg = r.u16()
    except ParseError:
        pass


class RecordBuffer:
    """Accumulates records and yields handshake messages."""

    def __init__(self):
        self.buf = b""
        self.hs = b""
        self.total = 0

    def feed(self, data: bytes) -> None:
        self.total += len(data)
        if self.total > MAX_HANDSHAKE_BYTES:
            raise ParseError("server sent more than the handshake size limit")
        self.buf += data

    def records(self):
        while len(self.buf) >= 5:
            ctype = self.buf[0]
            length = struct.unpack(">H", self.buf[3:5])[0]
            if length > 18432:
                raise ParseError("record too long")
            if len(self.buf) < 5 + length:
                return
            payload = self.buf[5:5 + length]
            self.buf = self.buf[5 + length:]
            yield ctype, payload

    def add_handshake(self, payload: bytes):
        self.hs += payload
        while len(self.hs) >= 4:
            mtype = self.hs[0]
            mlen = (self.hs[1] << 16) | (self.hs[2] << 8) | self.hs[3]
            if mlen > MAX_HANDSHAKE_BYTES:
                raise ParseError("handshake message too long")
            if len(self.hs) < 4 + mlen:
                return
            body = self.hs[4:4 + mlen]
            self.hs = self.hs[4 + mlen:]
            yield mtype, body


def looks_like_sslv2_server_hello(data: bytes) -> bool:
    return len(data) >= 3 and (data[0] & 0x80) and data[2] == 4
