"""QUIC version 1 Initial probe: which key exchange group an HTTP/3 endpoint picks.

KVANT sends the browser-class ClientHello in client Initial packets (RFC 9001 section 5:
Initial keys derived from the destination connection ID and the version 1 salt in
data/probes.yaml), reads the server's Initial packets, removes header protection,
decrypts them and reads the ServerHello from the CRYPTO frames. It then closes the
connection with CONNECTION_CLOSE. The QUIC handshake is not completed: the group
comes from the server's key share (evidence strength "server-share").

Only run when the endpoint advertises HTTP/3 (Alt-Svc or DNS HTTPS alpn).
"""

from __future__ import annotations

import asyncio
import os
import struct
from dataclasses import dataclass, field
from typing import Any

from kvant import datastore, registry
from kvant.net import keyshare
from kvant.net.handshake import Offer, expand_label, hello_message
from kvant.net.tlswire import V_TLS13, ParseError, ServerResponse, parse_server_hello

MAX_DATAGRAM = 1452


def _varint(n: int) -> bytes:
    if n < 0x40:
        return bytes([n])
    if n < 0x4000:
        return struct.pack(">H", 0x4000 | n)
    if n < 0x40000000:
        return struct.pack(">I", 0x80000000 | n)
    return struct.pack(">Q", 0xC000000000000000 | n)


def _read_varint(b: bytes, i: int) -> tuple[int, int]:
    if i >= len(b):
        raise ParseError("truncated varint")
    ln = 1 << (b[i] >> 6)
    if i + ln > len(b):
        raise ParseError("truncated varint")
    v = b[i] & 0x3F
    for k in range(1, ln):
        v = (v << 8) | b[i + k]
    return v, i + ln


class Keys:
    def __init__(self, secret: bytes):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self.key = expand_label("sha256", secret, "quic key", b"", 16)
        self.iv = expand_label("sha256", secret, "quic iv", b"", 12)
        self.hp = expand_label("sha256", secret, "quic hp", b"", 16)
        self.aead = AESGCM(self.key)

    def mask(self, sample: bytes) -> bytes:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        # RFC 9001 5.4.3: header protection is AES-ECB over one 16-byte sample by definition.
        enc = Cipher(algorithms.AES(self.hp), modes.ECB()).encryptor()  # noqa: S305  # nosec B305
        return enc.update(sample) + enc.finalize()

    def nonce(self, pn: int) -> bytes:
        return bytes(a ^ b for a, b in zip(self.iv, pn.to_bytes(12, "big"), strict=True))


def initial_keys(dcid: bytes, salt: bytes) -> tuple[Keys, Keys]:
    import hmac

    initial = hmac.new(salt, dcid, "sha256").digest()
    return (Keys(expand_label("sha256", initial, "client in", b"", 32)),
            Keys(expand_label("sha256", initial, "server in", b"", 32)))


def build_initial(keys: Keys, version: int, dcid: bytes, scid: bytes, token: bytes, pn: int, frames: bytes,
                  min_size: int) -> bytes:
    pn_len = 2
    header_wo_len = bytes([0xC0 | (pn_len - 1)]) + struct.pack(">I", version) + bytes([len(dcid)]) + dcid + \
        bytes([len(scid)]) + scid + _varint(len(token)) + token
    # Pad the frames so the whole datagram reaches min_size.
    overhead = len(header_wo_len) + 2 + pn_len + 16
    if overhead + len(frames) < min_size:
        frames += bytes(min_size - overhead - len(frames))
    length = pn_len + len(frames) + 16
    header = header_wo_len + _varint(length) + pn.to_bytes(pn_len, "big")
    ct = keys.aead.encrypt(keys.nonce(pn), frames, header)
    pn_off = len(header) - pn_len
    sample = ct[4 - pn_len:4 - pn_len + 16]
    m = keys.mask(sample)
    first = bytes([header[0] ^ (m[0] & 0x0F)])
    pn_bytes = bytes(a ^ b for a, b in zip(header[pn_off:], m[1:1 + pn_len], strict=True))
    return first + header[1:pn_off] + pn_bytes + ct


@dataclass
class QUICResult:
    port: int
    result: str = "inconclusive"  # accepted | retry | rejected | inconclusive | unreachable
    group: str = ""
    hrr_group: str = ""
    cipher: str = ""
    version: str = ""
    alpn: str = ""
    observation: dict[str, Any] = field(default_factory=dict)
    note: str = ""
    datagrams_sent: int = 0
    client_hello_bytes: int = 0
    strength: str = ""

    def public(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v not in ("", {}, 0, None)}


class _Proto(asyncio.DatagramProtocol):
    def __init__(self):
        self.q: asyncio.Queue[bytes] = asyncio.Queue()

    def datagram_received(self, data, addr):
        if len(data) <= 65535:
            self.q.put_nowait(data)

    def error_received(self, exc):
        self.q.put_nowait(b"")


def _parse_long(dgram: bytes, server: Keys) -> list[tuple[int, Any]]:
    """Frames from the Initial packets in a datagram: [(packet type, plaintext)]."""
    out = []
    i = 0
    while i < len(dgram):
        first = dgram[i]
        if not first & 0x80:
            break
        if i + 7 > len(dgram):
            break
        version = struct.unpack(">I", dgram[i + 1:i + 5])[0]
        if version == 0:
            out.append((-1, dgram[i:]))
            break
        ptype = (first >> 4) & 3
        j = i + 5
        dl = dgram[j]
        j += 1 + dl
        sl = dgram[j]
        scid = dgram[j + 1:j + 1 + sl]
        j += 1 + sl
        if ptype == 3:  # Retry: token then 16-byte integrity tag
            out.append((3, (scid, dgram[j:len(dgram) - 16])))
            break
        if ptype == 0:
            tl, j = _read_varint(dgram, j)
            j += tl
        length, j = _read_varint(dgram, j)
        end = j + length
        if end > len(dgram):
            raise ParseError("truncated packet")
        if ptype != 0:
            i = end
            continue
        sample = dgram[j + 4:j + 20]
        m = server.mask(sample)
        f0 = first ^ (m[0] & 0x0F)
        pn_len = (f0 & 3) + 1
        pn_b = bytes(a ^ b for a, b in zip(dgram[j:j + pn_len], m[1:1 + pn_len], strict=True))
        header = bytes([f0]) + dgram[i + 1:j] + pn_b
        pn = int.from_bytes(pn_b, "big")
        pt = server.aead.decrypt(server.nonce(pn), dgram[j + pn_len:end], header)
        out.append((0, pt))
        i = end
    return out


def _crypto_frames(pt: bytes, into: dict[int, bytes]) -> dict[str, Any] | None:
    i = 0
    while i < len(pt):
        t = pt[i]
        i += 1
        if t in (0x00, 0x01):
            continue
        if t in (0x02, 0x03):
            _, i = _read_varint(pt, i)
            _, i = _read_varint(pt, i)
            n, i = _read_varint(pt, i)
            _, i = _read_varint(pt, i)
            for _ in range(n * 2):
                _, i = _read_varint(pt, i)
            if t == 0x03:
                for _ in range(3):
                    _, i = _read_varint(pt, i)
        elif t == 0x06:
            off, i = _read_varint(pt, i)
            ln, i = _read_varint(pt, i)
            into[off] = pt[i:i + ln]
            i += ln
        elif t in (0x1C, 0x1D):
            code, i = _read_varint(pt, i)
            if t == 0x1C:
                _, i = _read_varint(pt, i)
            rl, i = _read_varint(pt, i)
            return {"type": "connection-close", "error_code": code, "tls_alert": code - 0x100 if 0x100 <= code < 0x200
                    else None, "reason": pt[i:i + rl].decode("utf-8", "replace")[:200]}
        else:
            break
    return None


def _assemble(chunks: dict[int, bytes]) -> bytes:
    out = b""
    while len(out) in chunks:
        out += chunks[len(out)]
    return out


async def probe(host: str, address: str, port: int, timeout: float, sni: str | None) -> QUICResult:
    P = datastore.load("probes.yaml")
    q = P["quic"]
    version = int(q["version"]["value"])
    salt = bytes.fromhex(str(q["initial_salt"]["value"]))
    min_dgram = int(q["min_datagram"]["value"])
    layouts = {g: e["layout"] for g, e in P["groups"].items()}
    offer_spec = P["offers"]["modern"]
    res = QUICResult(port=port)
    scid = os.urandom(8)
    offer = Offer(groups=list(offer_spec["groups"]), key_shares=list(offer_spec["key_shares"]), versions=[V_TLS13],
                  ciphers=registry.tls13_suites(), sigalgs=registry.sigalgs_for_hello(), sni=sni,
                  alpn=list(q["alpn"]["value"]), status_request=False, scsv=False,
                  extra=[(0x39, b"\x0f" + _varint(len(scid)) + scid + b"\x04" + _varint(4) + _varint(1 << 20))])
    shares = [keyshare.make(g, registry.group_code(g), layouts[g]) for g in offer.key_shares if g in layouts]
    ch = hello_message(offer, shares, os.urandom(32), b"")
    res.client_hello_bytes = len(ch)
    loop = asyncio.get_running_loop()
    try:
        transport, proto = await loop.create_datagram_endpoint(_Proto, remote_addr=(address, port))
    except OSError as e:
        res.result, res.note = "unreachable", f"{type(e).__name__}: {e}"
        return res
    try:
        token, dcid = b"", os.urandom(8)
        for _round in range(2):  # a second round only after a Retry
            ck, sk = initial_keys(dcid, salt)
            pn = 0
            room = MAX_DATAGRAM - 60
            for off in range(0, len(ch), room):
                part = ch[off:off + room]
                frame = b"\x06" + _varint(off) + _varint(len(part)) + part
                transport.sendto(build_initial(ck, version, dcid, scid, token, pn, frame, min_dgram))
                pn += 1
                res.datagrams_sent += 1
            chunks: dict[int, bytes] = {}
            retry = None
            deadline = loop.time() + timeout
            while loop.time() < deadline:
                try:
                    d = await asyncio.wait_for(proto.q.get(), max(0.05, deadline - loop.time()))
                except asyncio.TimeoutError:
                    break
                if not d:
                    res.result, res.note = "inconclusive", "ICMP error or refused UDP port"
                    return res
                try:
                    pkts = _parse_long(d, sk)
                except (ParseError, ValueError, IndexError) as e:
                    res.note = f"undecodable packet: {type(e).__name__}"
                    continue
                for ptype, pt in pkts:
                    if ptype == -1:
                        res.result = "rejected"
                        res.observation = {"type": "version-negotiation", "detail": "QUIC version 1 not offered"}
                        return res
                    if ptype == 3:
                        retry = pt
                        break
                    close = _crypto_frames(pt, chunks)
                    if close:
                        res.observation = close
                        res.result = "rejected" if close.get("tls_alert") in (40, 70, 71, 109, 120) else "inconclusive"
                        return res
                if retry:
                    break
                data = _assemble(chunks)
                if len(data) >= 4 and data[0] == 2 and len(data) >= 4 + int.from_bytes(data[1:4], "big"):
                    sh = ServerResponse()
                    parse_server_hello(data[4:4 + int.from_bytes(data[1:4], "big")], sh)
                    res.cipher = registry.cipher_name(sh.cipher)
                    res.version = "TLSv1.3" if sh.version == V_TLS13 else str(sh.version)
                    if sh.hello_retry:
                        res.result, res.hrr_group, res.strength = "retry", registry.group_name(sh.group), "retry-request"
                        res.observation = {"type": "hello-retry-request", "group": res.hrr_group}
                    else:
                        res.result, res.group, res.strength = "accepted", registry.group_name(sh.group), "server-share"
                        res.observation = {"type": "server-hello", "group": res.group, "cipher": res.cipher,
                                           "share_bytes": len(sh.server_share)}
                    close = b"\x1c" + _varint(0) + _varint(0) + _varint(0)
                    transport.sendto(build_initial(ck, version, dcid, scid, token, pn, close, min_dgram))
                    return res
            if retry:
                new_scid, token = retry
                dcid = new_scid or dcid
                res.note = "server sent a Retry; answered with its token"
                continue
            break
        res.result = "inconclusive"
        res.note = res.note or "no QUIC answer before the timeout"
        return res
    finally:
        transport.close()
