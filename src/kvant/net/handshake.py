"""One TLS probe on one connection: send a ClientHello, read the answer, and for
`complete` probes finish the TLS 1.3 handshake.

A completed handshake means both Finished messages were exchanged: the server's
Finished was verified with the handshake keys derived from the negotiated group,
and KVANT sent its own. The server's CertificateVerify signature is checked against
the leaf key where the local library supports the key type. After a completed
handshake on an HTTPS service, one GET / request reads the response headers on the
same connection; the body is not read. Nothing else is sent. A HelloRetryRequest is answered on the same
connection with a second ClientHello carrying the requested key share.

All parsing is bounds-checked. Timeouts, resets, silent closes and malformed
answers are inconclusive, never a negative answer.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import hmac
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Any

from kvant import __version__, registry
from kvant.net import keyshare, starttls, tlswire
from kvant.net.tlswire import V_TLS10, V_TLS12, V_TLS13, ParseError, Reader, ServerResponse

SUITE_HASH = {0x1301: ("sha256", 16), 0x1302: ("sha384", 32), 0x1303: ("sha256", 32)}
HS_CLIENT_HELLO, HS_SERVER_HELLO, HS_NEW_SESSION_TICKET = 1, 2, 4
HS_ENCRYPTED_EXTENSIONS, HS_CERTIFICATE, HS_CERTIFICATE_REQUEST = 8, 11, 13
HS_CERTIFICATE_VERIFY, HS_FINISHED, HS_MESSAGE_HASH = 15, 20, 254
CT_CCS, CT_ALERT, CT_HANDSHAKE, CT_APPDATA = 20, 21, 22, 23
MAX_HEADERS = 32 * 1024
HTTP_WAIT = 2.0  # seconds to wait for response headers after the handshake


# ---------------------------------------------------------------- ClientHello
@dataclass
class Offer:
    groups: list[str]
    key_shares: list[str]
    versions: list[int] = field(default_factory=lambda: [V_TLS13, V_TLS12])
    ciphers: list[int] = field(default_factory=list)
    sigalgs: list[int] = field(default_factory=list)
    alpn: list[str] = field(default_factory=list)
    sni: str | None = None
    status_request: bool = True
    extra: list[tuple[int, bytes]] = field(default_factory=list)  # e.g. QUIC transport parameters
    scsv: bool = True

    def summary(self) -> dict[str, Any]:
        return {"versions": [tlswire.VERSION_NAMES.get(v, hex(v)) for v in self.versions],
                "groups": self.groups, "key_shares": self.key_shares,
                **({"alpn": self.alpn} if self.alpn else {})}


def _u16(n: int) -> bytes:
    return struct.pack(">H", n)


@functools.lru_cache(maxsize=256)
def _u16s(codes: tuple[int, ...]) -> bytes:
    """A run of 16-bit codes. The same few lists (suites, groups, signature schemes) go into every hello."""
    return struct.pack(f">{len(codes)}H", *codes)


def _vec8(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def _vec16(b: bytes) -> bytes:
    return _u16(len(b)) + b


def _u24(n: int) -> bytes:
    return n.to_bytes(3, "big")


def _ext(t: int, body: bytes) -> bytes:
    return _u16(t) + _vec16(body)


def hello_message(o: Offer, shares: list[keyshare.KeyShare], random: bytes, session_id: bytes,
                  cookie: bytes = b"") -> bytes:
    """The ClientHello handshake message (type, length, body)."""
    tls13 = V_TLS13 in o.versions
    legacy_version = min(max(o.versions), V_TLS12)
    suites = list(o.ciphers) + ([0x00FF] if o.scsv else [])
    codes = [c for c in (registry.group_code(g) for g in o.groups) if c is not None]
    exts = b""
    if o.sni:
        exts += _ext(0, _vec16(b"\x00" + _vec16(o.sni.encode("idna"))))
    if codes:
        exts += _ext(10, _vec16(_u16s(tuple(codes))))
    exts += _ext(11, _vec8(b"\x00"))
    if o.sigalgs:
        exts += _ext(13, _vec16(_u16s(tuple(o.sigalgs))))
    if o.status_request:
        exts += _ext(5, b"\x01" + _vec16(b"") + _vec16(b""))
    if o.alpn:
        exts += _ext(16, _vec16(b"".join(_vec8(a.encode()) for a in o.alpn)))
    exts += _ext(23, b"")
    if tls13:
        exts += _ext(43, _vec8(_u16s(tuple(o.versions))))
        exts += _ext(45, _vec8(b"\x01"))
        if cookie:
            exts += _ext(44, _vec16(cookie))
        exts += _ext(51, _vec16(b"".join(_u16(s.code) + _vec16(s.public) for s in shares)))
    for t, b in o.extra:
        exts += _ext(t, b)
    body = _u16(legacy_version) + random + _vec8(session_id)
    body += _vec16(_u16s(tuple(suites))) + _vec8(b"\x00") + _vec16(exts)
    return bytes([HS_CLIENT_HELLO]) + _u24(len(body)) + body


def record(ctype: int, payload: bytes, version: int = V_TLS10) -> bytes:
    out = b""
    for i in range(0, len(payload), 16384):
        chunk = payload[i:i + 16384]
        out += bytes([ctype]) + _u16(version) + _u16(len(chunk)) + chunk
    return out


# ---------------------------------------------------------------- key schedule
def _hkdf_extract(alg: str, salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, alg).digest()


def _hkdf_expand(alg: str, prk: bytes, info: bytes, length: int) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]), alg).digest()
        out += block
        i += 1
    return out[:length]


def expand_label(alg: str, secret: bytes, label: str, context: bytes, length: int) -> bytes:
    full = b"tls13 " + label.encode()
    info = _u16(length) + _vec8(full) + _vec8(context)
    return _hkdf_expand(alg, secret, info, length)


class Transcript:
    def __init__(self, alg: str):
        self.alg = alg
        self.msgs: list[bytes] = []

    def add(self, m: bytes) -> None:
        self.msgs.append(m)

    def digest(self) -> bytes:
        return hashlib.new(self.alg, b"".join(self.msgs)).digest()

    def replace_first_with_hash(self) -> None:
        """RFC 8446 4.4.1: after a HelloRetryRequest, ClientHello1 becomes message_hash."""
        h = hashlib.new(self.alg, self.msgs[0]).digest()
        self.msgs[0] = bytes([HS_MESSAGE_HASH, 0, 0, len(h)]) + h


class Protector:
    """One direction of TLS 1.3 record protection."""

    def __init__(self, suite: int, alg: str, key_len: int, secret: bytes):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

        self.key = expand_label(alg, secret, "key", b"", key_len)
        self.iv = expand_label(alg, secret, "iv", b"", 12)
        self.aead = ChaCha20Poly1305(self.key) if suite == 0x1303 else AESGCM(self.key)
        self.seq = 0

    def _nonce(self) -> bytes:
        n = bytes(4) + self.seq.to_bytes(8, "big")
        self.seq += 1
        return bytes(a ^ b for a, b in zip(self.iv, n, strict=True))

    def open(self, header: bytes, payload: bytes) -> tuple[int, bytes]:
        pt = self.aead.decrypt(self._nonce(), payload, header)
        i = len(pt) - 1
        while i >= 0 and pt[i] == 0:
            i -= 1
        if i < 0:
            raise ParseError("record with no content type")
        return pt[i], pt[:i]

    def seal(self, ctype: int, data: bytes) -> bytes:
        inner = data + bytes([ctype])
        header = bytes([CT_APPDATA]) + _u16(V_TLS12) + _u16(len(inner) + 16)
        return header + self.aead.encrypt(self._nonce(), inner, header)


# ---------------------------------------------------------------- results
@dataclass
class ProbeResult:
    id: str
    question: str = ""
    offer: dict[str, Any] = field(default_factory=dict)
    result: str = "inconclusive"  # accepted | rejected | retry | inconclusive | unreachable | skipped
    observation: dict[str, Any] = field(default_factory=dict)
    strength: str = ""  # completed-handshake | server-share | retry-request | ""
    version: str = ""
    cipher: str = ""
    group: str = ""
    hrr_group: str = ""
    finished_verified: bool = False
    certificate_verify: dict[str, Any] = field(default_factory=dict)
    certificates: list[bytes] = field(default_factory=list)
    ocsp_stapled: bool = False
    alpn: str = ""
    http: dict[str, str] = field(default_factory=dict)
    client_hello_bytes: int = 0
    split: bool = False
    attempts: int = 0
    duration_ms: int = 0
    connections: int = 0
    note: str = ""
    derived_from: str = ""

    def public(self) -> dict[str, Any]:
        d = {k: v for k, v in self.__dict__.items() if k != "certificates" and v not in ("", [], {}, 0, False, None)}
        if self.certificates:
            d["certificates"] = len(self.certificates)
        return d


class Unanswered(Exception):
    """No TLS answer: timeout, reset or close. Always inconclusive."""


# ---------------------------------------------------------------- connection
class Conn:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, timeout: float):
        self.r, self.w, self.timeout = reader, writer, timeout
        self.buf = b""

    async def send(self, data: bytes, split_at: int = 0) -> None:
        sock = self.w.get_extra_info("socket")
        if split_at and 0 < split_at < len(data):
            if sock is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            self.w.write(data[:split_at])
            await self.w.drain()
            await asyncio.sleep(0.005)
            self.w.write(data[split_at:])
        else:
            self.w.write(data)
        await self.w.drain()

    async def record(self) -> tuple[int, bytes, bytes]:
        """Next record: (content type, header, payload)."""
        while True:
            if self.buf[:4] == b"SSH-":
                raise ParseError("SSH banner received")  # an SSH server speaks first; this port is not TLS
            if len(self.buf) >= 5:
                length = struct.unpack(">H", self.buf[3:5])[0]
                if length > 18432:
                    raise ParseError("record too long")
                if len(self.buf) >= 5 + length:
                    header, payload = self.buf[:5], self.buf[5:5 + length]
                    self.buf = self.buf[5 + length:]
                    return header[0], header, payload
            try:
                chunk = await asyncio.wait_for(self.r.read(16384), self.timeout)
            except asyncio.TimeoutError:
                raise Unanswered("timeout waiting for the server") from None
            except (ConnectionResetError, BrokenPipeError) as e:
                raise Unanswered(f"connection reset ({type(e).__name__})") from None
            if not chunk:
                raise Unanswered("connection closed without a reply" if not self.buf else "connection closed mid-record")
            self.buf += chunk
            if len(self.buf) > tlswire.MAX_HANDSHAKE_BYTES:
                raise ParseError("server sent more than the handshake size limit")

    def close(self) -> None:
        try:
            self.w.close()
        except Exception:  # noqa: BLE001,S110 - closing a socket the server may have dropped  # nosec B110
            pass


class Messages:
    """Handshake messages reassembled across records."""

    def __init__(self):
        self.hs = b""

    def feed(self, payload: bytes):
        self.hs += payload
        while len(self.hs) >= 4:
            mlen = int.from_bytes(self.hs[1:4], "big")
            if mlen > tlswire.MAX_HANDSHAKE_BYTES:
                raise ParseError("handshake message too long")
            if len(self.hs) < 4 + mlen:
                return
            msg = self.hs[:4 + mlen]
            self.hs = self.hs[4 + mlen:]
            yield msg[0], msg[4:], msg


def _alert(payload: bytes) -> dict[str, Any]:
    if len(payload) < 2:
        return {"type": "malformed-alert"}
    return {"type": "alert", "level": "fatal" if payload[0] == 2 else "warning",
            "description": tlswire.ALERTS.get(payload[1], str(payload[1])), "code": payload[1]}


NEGATIVE_ALERTS = (40, 71, 70, 47, 109)  # handshake_failure, insufficient_security, protocol_version, ...


# ---------------------------------------------------------------- the probe
class Handshaker:
    def __init__(self, open_conn, timeout: float, group_layouts: dict[str, list[str]]):
        """open_conn: async (endpoint) -> (reader, writer, preamble). One per probe connection."""
        self.open_conn = open_conn
        self.timeout = timeout
        self.layouts = group_layouts

    def shares(self, names: list[str]) -> list[keyshare.KeyShare]:
        out = []
        for g in names:
            code = registry.group_code(g)
            if code is None or g not in self.layouts:
                continue
            out.append(keyshare.make(g, code, self.layouts[g]))
        return out

    async def tls13(self, ep, res: ProbeResult, offer: Offer, *, complete: bool, split_at: int = 0,
                    follow_hrr: bool = True, http_host: str | None = None) -> ProbeResult:
        """TLS 1.3 (or whatever the server picks from offer.versions)."""
        t0 = time.monotonic()
        res.offer = offer.summary()
        try:
            reader, writer, _pre = await self.open_conn(ep)
        except starttls.TLSRefused as e:
            res.result, res.note = "inconclusive", f"STARTTLS preamble failed: {e}"
            res.observation = {"type": "tls-refused", "detail": str(e)[:200]}
            return res
        except starttls.PreambleError as e:
            res.result, res.note = "inconclusive", f"STARTTLS preamble failed: {e}"
            return res
        except (OSError, asyncio.TimeoutError) as e:
            res.result, res.note = "unreachable", f"{type(e).__name__}: {e}".strip(": ")
            return res
        res.connections += 1
        conn = Conn(reader, writer, self.timeout)
        try:
            await self._run13(conn, res, offer, complete, split_at, follow_hrr, http_host)
        except Unanswered as e:
            res.result = "inconclusive"
            res.observation = res.observation or {"type": "no-answer"}
            res.note = str(e)
        except (ParseError, ValueError, keyshare.ShareError) as e:
            res.result = "inconclusive" if not res.version else res.result
            res.note = f"malformed or unexpected answer: {e}"
            if str(e).startswith("SSH banner"):
                res.observation = {"type": "ssh-banner"}
        except (OSError, asyncio.IncompleteReadError) as e:
            res.result = "inconclusive"
            res.note = f"{type(e).__name__}: {e}"
        finally:
            conn.close()
            res.duration_ms += int((time.monotonic() - t0) * 1000)
        return res

    async def _read_hello(self, conn: Conn, res: ProbeResult, msgs: Messages):
        """Records until a ServerHello / HelloRetryRequest message or an alert."""
        while True:
            ctype, _hdr, payload = await conn.record()
            if ctype == CT_ALERT:
                res.observation = _alert(payload)
                return None, None
            if ctype == CT_CCS:
                continue
            if ctype != CT_HANDSHAKE:
                raise ParseError(f"unexpected record type {ctype} before ServerHello")
            for mtype, body, raw in msgs.feed(payload):
                if mtype != HS_SERVER_HELLO:
                    raise ParseError(f"unexpected handshake message {mtype} before ServerHello")
                sh = ServerResponse()
                tlswire.parse_server_hello(body, sh)
                return sh, raw

    async def _run13(self, conn: Conn, res: ProbeResult, offer: Offer, complete: bool, split_at: int,
                     follow_hrr: bool, http_host: str | None) -> None:
        shares = self.shares(offer.key_shares)
        random, session_id = os.urandom(32), os.urandom(32)
        ch1 = hello_message(offer, shares, random, session_id)
        wire = record(CT_HANDSHAKE, ch1)
        res.client_hello_bytes = len(wire)
        res.split = bool(split_at) and split_at < len(wire)
        res.attempts += 1
        await conn.send(wire, split_at if res.split else 0)
        msgs = Messages()
        sh, sh_raw = await self._read_hello(conn, res, msgs)
        if sh is None:
            res.result = "rejected" if res.observation.get("code") in NEGATIVE_ALERTS else "inconclusive"
            return
        transcript_msgs = [ch1]
        if sh.hello_retry:
            res.hrr_group = registry.group_name(sh.group)
            res.observation = {"type": "hello-retry-request", "group": res.hrr_group,
                               "cipher": registry.cipher_name(sh.cipher)}
            res.strength = "retry-request"
            if not follow_hrr or res.hrr_group not in self.layouts:
                res.result = "retry"
                if res.hrr_group not in self.layouts:
                    res.note = f"server asked for {res.hrr_group}, which KVANT cannot build a share for"
                return
            shares = self.shares([res.hrr_group])
            ch2 = hello_message(offer, shares, random, session_id, cookie=sh.cookie)
            transcript_msgs += [sh_raw, ch2]
            await conn.send(record(CT_HANDSHAKE, ch2))
            res.connections += 0
            sh, sh_raw = await self._read_hello(conn, res, msgs)
            if sh is None:
                res.result = "rejected" if res.observation.get("code") in NEGATIVE_ALERTS else "inconclusive"
                return
            if sh.hello_retry:
                raise ParseError("second HelloRetryRequest")
        transcript_msgs.append(sh_raw)
        res.version = tlswire.VERSION_NAMES.get(sh.version or 0, hex(sh.version or 0))
        res.cipher = registry.cipher_name(sh.cipher)
        res.alpn = sh.alpn or ""
        if sh.version != V_TLS13:
            # The server chose TLS 1.2 or older from our supported_versions.
            res.group = registry.group_name(sh.group) if sh.group is not None else ""
            res.observation = {"type": "server-hello", "version": res.version, "cipher": res.cipher}
            res.result, res.strength = "accepted", "server-share"
            await self._read12_rest(conn, res, msgs)
            return
        res.group = registry.group_name(sh.group)
        share = next((s for s in shares if s.code == sh.group), None)
        res.observation = {"type": "server-hello", "version": res.version, "cipher": res.cipher, "group": res.group,
                           "share_bytes": len(sh.server_share)}
        if share is None:
            raise ParseError(f"server selected {res.group}, for which no share was sent")
        if len(sh.server_share) != share.server_share_len():
            res.result = "inconclusive"
            res.note = f"server share is {len(sh.server_share)} bytes; {share.server_share_len()} expected"
            return
        res.result, res.strength = "accepted", "server-share"
        if not complete:
            return
        if not share.completable or sh.cipher not in SUITE_HASH:
            res.note = "handshake not completed: no local implementation for this group or suite"
            return
        await self._finish13(conn, res, share, sh, transcript_msgs, msgs, http_host)

    async def _finish13(self, conn: Conn, res: ProbeResult, share, sh, transcript_msgs, msgs: Messages,
                        http_host: str | None) -> None:
        alg, key_len = SUITE_HASH[sh.cipher]
        hl = hashlib.new(alg).digest_size
        tr = Transcript(alg)
        for m in transcript_msgs:
            tr.add(m)
        if len(transcript_msgs) == 4:  # CH1, HRR, CH2, SH
            tr.replace_first_with_hash()
        secret = share.shared_secret(sh.server_share)
        early = _hkdf_extract(alg, bytes(hl), bytes(hl))
        derived = expand_label(alg, early, "derived", hashlib.new(alg, b"").digest(), hl)
        hs_secret = _hkdf_extract(alg, derived, secret)
        c_hs = expand_label(alg, hs_secret, "c hs traffic", tr.digest(), hl)
        s_hs = expand_label(alg, hs_secret, "s hs traffic", tr.digest(), hl)
        s_prot = Protector(sh.cipher, alg, key_len, s_hs)
        c_prot = Protector(sh.cipher, alg, key_len, c_hs)
        cert_requested = False
        emsgs = Messages()
        while True:
            ctype, hdr, payload = await conn.record()
            if ctype == CT_CCS:
                continue
            if ctype == CT_ALERT:
                res.observation = {**res.observation, "after_server_hello": _alert(payload)}
                res.note = "server aborted after ServerHello"
                return
            if ctype != CT_APPDATA:
                raise ParseError(f"unexpected record type {ctype} in the encrypted handshake")
            inner, data = s_prot.open(hdr, payload)
            if inner == CT_ALERT:
                res.observation = {**res.observation, "after_server_hello": _alert(data)}
                res.note = "server aborted during its encrypted handshake"
                return
            if inner != CT_HANDSHAKE:
                raise ParseError("unexpected inner content type")
            for mtype, body, raw in emsgs.feed(data):
                if mtype == HS_FINISHED:
                    finished_key = expand_label(alg, s_hs, "finished", b"", hl)
                    expect = hmac.new(finished_key, tr.digest(), alg).digest()
                    if not hmac.compare_digest(expect, body):
                        raise ParseError("server Finished did not verify")
                    res.finished_verified = True
                    tr.add(raw)
                    await self._client_finish(conn, res, alg, hl, hs_secret, c_hs, c_prot, tr, cert_requested,
                                              sh.cipher, key_len, http_host)
                    return
                if mtype == HS_CERTIFICATE:
                    r = ServerResponse()
                    tlswire.parse_certificate(body, r, tls13=True)
                    res.certificates = r.certificates
                elif mtype == HS_CERTIFICATE_VERIFY:
                    rd = Reader(body)
                    scheme, sig = rd.u16(), rd.vec16()
                    res.certificate_verify = {"scheme": registry.sigscheme_name(scheme),
                                              **verify_cv(res.certificates, scheme, sig, tr.digest())}
                elif mtype == HS_CERTIFICATE_REQUEST:
                    cert_requested = True
                elif mtype == HS_ENCRYPTED_EXTENSIONS:
                    pass
                tr.add(raw)

    async def _client_finish(self, conn, res, alg, hl, hs_secret, c_hs, c_prot, tr, cert_requested, suite, key_len,
                             http_host) -> None:
        server_done = tr.digest()  # through server Finished, for the application secrets
        out = record(CT_CCS, b"\x01", V_TLS12)
        if cert_requested:
            empty_cert = bytes([HS_CERTIFICATE]) + _u24(4) + b"\x00" + _u24(0)
            tr.add(empty_cert)
            out += c_prot.seal(CT_HANDSHAKE, empty_cert)
        fk = expand_label(alg, c_hs, "finished", b"", hl)
        fin_body = hmac.new(fk, tr.digest(), alg).digest()
        fin = bytes([HS_FINISHED]) + _u24(len(fin_body)) + fin_body
        out += c_prot.seal(CT_HANDSHAKE, fin)
        derived = expand_label(alg, hs_secret, "derived", hashlib.new(alg, b"").digest(), hl)
        master = _hkdf_extract(alg, derived, bytes(hl))
        c_ap = expand_label(alg, master, "c ap traffic", server_done, hl)
        s_ap = expand_label(alg, master, "s ap traffic", server_done, hl)
        c_app = Protector(suite, alg, key_len, c_ap)
        s_app = Protector(suite, alg, key_len, s_ap)
        if http_host and not cert_requested:
            req = (f"GET / HTTP/1.1\r\nHost: {http_host}\r\nUser-Agent: kvant-scanner/{__version__}\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n").encode()
            out += c_app.seal(CT_APPDATA, req)
        await conn.send(out)
        res.strength = "completed-handshake"
        if http_host and not cert_requested:
            conn.timeout = min(conn.timeout, HTTP_WAIT)
            try:
                res.http = await self._read_http(conn, s_app)
            except (Unanswered, ParseError, ValueError) as e:
                res.http = {"_error": str(e)}
        try:
            await conn.send(c_app.seal(CT_ALERT, b"\x01\x00"))
        except OSError:
            pass

    async def _read_http(self, conn: Conn, s_app: Protector) -> dict[str, str]:
        data = b""
        while b"\r\n\r\n" not in data and len(data) < MAX_HEADERS:
            ctype, hdr, payload = await conn.record()
            if ctype != CT_APPDATA:
                continue
            inner, pt = s_app.open(hdr, payload)
            if inner == CT_APPDATA:
                data += pt
            elif inner == CT_ALERT:
                break
        head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
        lines = head.split("\r\n")
        out = {"_status": lines[0][:100]} if lines else {}
        for line in lines[1:80]:
            if ":" in line:
                k, v = line.split(":", 1)
                k = k.strip().lower()
                if k not in out:
                    out[k] = v.strip()[:500]
        return out

    async def _read12_rest(self, conn: Conn, res: ProbeResult, msgs: Messages) -> None:
        """TLS 1.2 and older: Certificate, CertificateStatus and ServerKeyExchange are in clear."""
        r = ServerResponse()
        try:
            while True:
                ctype, _hdr, payload = await conn.record()
                if ctype != CT_HANDSHAKE:
                    break
                done = False
                for mtype, body, _raw in msgs.feed(payload):
                    if mtype == tlswire.HS_CERTIFICATE:
                        tlswire.parse_certificate(body, r)
                    elif mtype == tlswire.HS_CERTIFICATE_STATUS:
                        r.ocsp_stapled = True
                    elif mtype == tlswire.HS_SERVER_KEY_EXCHANGE:
                        tlswire.parse_server_key_exchange(body, r)
                    elif mtype == tlswire.HS_SERVER_HELLO_DONE:
                        done = True
                if done:
                    break
        except (Unanswered, ParseError):
            pass
        res.certificates = r.certificates
        res.ocsp_stapled = r.ocsp_stapled
        if r.group is not None:
            res.group = registry.group_name(r.group)
        elif r.dh_bits:
            res.group = f"DH-{r.dh_bits}"
        if r.ske_sigalg is not None:
            res.certificate_verify = {"scheme": registry.sigscheme_name(r.ske_sigalg), "verified": None,
                                      "how": "ServerKeyExchange signature scheme (TLS 1.2)"}

    async def tls12(self, ep, res: ProbeResult, offer: Offer) -> ProbeResult:
        """ClientHello without supported_versions; read through ServerHelloDone."""
        t0 = time.monotonic()
        res.offer = offer.summary()
        try:
            reader, writer, _pre = await self.open_conn(ep)
        except starttls.TLSRefused as e:
            res.result, res.note = "inconclusive", f"STARTTLS preamble failed: {e}"
            res.observation = {"type": "tls-refused", "detail": str(e)[:200]}
            return res
        except starttls.PreambleError as e:
            res.result, res.note = "inconclusive", f"STARTTLS preamble failed: {e}"
            return res
        except (OSError, asyncio.TimeoutError) as e:
            res.result, res.note = "unreachable", f"{type(e).__name__}: {e}".strip(": ")
            return res
        res.connections += 1
        conn = Conn(reader, writer, self.timeout)
        try:
            ch = hello_message(offer, [], os.urandom(32), b"")
            wire = record(CT_HANDSHAKE, ch, V_TLS10 if max(offer.versions) >= V_TLS10 else max(offer.versions))
            res.client_hello_bytes = len(wire)
            res.attempts += 1
            await conn.send(wire)
            msgs = Messages()
            sh, _raw = await self._read_hello(conn, res, msgs)
            if sh is None:
                res.result = "rejected" if res.observation.get("code") in NEGATIVE_ALERTS else "inconclusive"
                return res
            res.version = tlswire.VERSION_NAMES.get(sh.version or 0, hex(sh.version or 0))
            res.cipher = registry.cipher_name(sh.cipher)
            res.observation = {"type": "server-hello", "version": res.version, "cipher": res.cipher}
            if (sh.version or 0) > max(offer.versions):
                res.result, res.note = "inconclusive", "server answered with a version that was not offered"
                return res
            res.result, res.strength = "accepted", "server-share"
            await self._read12_rest(conn, res, msgs)
        except Unanswered as e:
            res.result, res.note = "inconclusive", str(e)
            res.observation = res.observation or {"type": "no-answer"}
        except (ParseError, ValueError) as e:
            res.result, res.note = "inconclusive", f"malformed or unexpected answer: {e}"
        except OSError as e:
            res.result, res.note = "inconclusive", f"{type(e).__name__}: {e}"
        finally:
            conn.close()
            res.duration_ms += int((time.monotonic() - t0) * 1000)
        return res


# ---------------------------------------------------------------- CertificateVerify
def verify_cv(certs: list[bytes], scheme: int, sig: bytes, transcript_hash: bytes) -> dict[str, Any]:
    """Check the server's CertificateVerify signature with the leaf key (RFC 8446 4.4.3)."""
    if not certs:
        return {"verified": None, "how": "no certificate to check against"}
    content = b" " * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00" + transcript_hash
    try:
        from cryptography import x509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, padding, rsa

        key = x509.load_der_x509_certificate(certs[0]).public_key()
        name = registry.sigscheme_name(scheme).lower()
        h = {"sha256": hashes.SHA256(), "sha384": hashes.SHA384(), "sha512": hashes.SHA512()}
        hname = next((k for k in h if k in name), "")
        if isinstance(key, rsa.RSAPublicKey) and "pss" in name:
            key.verify(sig, content, padding.PSS(mgf=padding.MGF1(h[hname]), salt_length=h[hname].digest_size),
                       h[hname])
        elif isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, content, padding.PKCS1v15(), h[hname])
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, content, ec.ECDSA(h[hname]))
        elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            key.verify(sig, content)
        elif hasattr(key, "verify") and "mldsa" in name:
            key.verify(sig, content)
        else:
            return {"verified": None, "how": f"no local verifier for {type(key).__name__}"}
        return {"verified": True, "how": "signature checked against the leaf certificate key"}
    except InvalidSignature:
        return {"verified": False, "how": "signature did not verify against the leaf certificate key"}
    except Exception as e:  # noqa: BLE001 - unusual keys must not stop the probe
        return {"verified": None, "how": f"not checked: {type(e).__name__}"}
