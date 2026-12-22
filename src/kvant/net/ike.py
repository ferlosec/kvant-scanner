"""IKEv2 probing over UDP 500 (best effort).

KVANT sends IKE_SA_INIT requests (RFC 7296) and reads the responder's answer:
the chosen proposal, an INVALID_KE_PAYLOAD naming the responder's preferred
group, or NO_PROPOSAL_CHOSEN. Post-quantum support is tested by offering
ML-KEM as an additional key exchange (RFC 9370 ADDKE1). KVANT never sends
IKE_AUTH and never creates a security association.

Limits: responders that require a cookie are retried once with it; responders
that drop unknown peers silently are reported as "no response", which does not
prove IKE is absent.
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Any

from kvant import registry
from kvant.ratelimit import Limiter

EXCH_IKE_SA_INIT = 34
PL_SA, PL_KE, PL_NONCE, PL_NOTIFY = 33, 34, 40, 41
T_ENCR, T_PRF, T_INTEG, T_KE, T_ADDKE1 = 1, 2, 3, 4, 6
N_NO_PROPOSAL_CHOSEN, N_INVALID_KE_PAYLOAD, N_COOKIE = 14, 17, 16390
ATTR_KEY_LENGTH = 0x800E


def _transform(ttype: int, tid: int, keylen: int | None = None, last: bool = False) -> bytes:
    attrs = struct.pack(">HH", ATTR_KEY_LENGTH, keylen) if keylen else b""
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def _proposal(num: int, transforms: list[tuple], last: bool) -> bytes:
    body = b""
    for i, t in enumerate(transforms):
        body += _transform(*t, last=(i == len(transforms) - 1))
    return struct.pack(">BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(transforms)) + body


def _payload(next_pl: int, body: bytes) -> bytes:
    return struct.pack(">BBH", next_pl, 0, 4 + len(body)) + body


def ke_data(group: int) -> bytes | None:
    """Public value for a KE payload; private parts are discarded."""
    from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    modp = {1: 768, 2: 1024, 5: 1536, 14: 2048, 15: 3072, 16: 4096, 17: 6144, 18: 8192}
    if group in modp:
        return (2).to_bytes(modp[group] // 8, "big")
    if group == 31:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if group == 32:
        return x448.X448PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    curves = {19: ec.SECP256R1(), 20: ec.SECP384R1(), 21: ec.SECP521R1()}
    if group in curves:
        pt = ec.generate_private_key(curves[group]).public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint)
        return pt[1:]  # IKEv2 ECP: x || y without the point-format byte
    return None


def build_sa_init(proposals: list[list[tuple]], group: int, cookie: bytes | None = None,
                  spi: bytes | None = None) -> tuple[bytes, bytes]:
    spi = spi or os.urandom(8)
    props = b"".join(_proposal(i + 1, p, i == len(proposals) - 1) for i, p in enumerate(proposals))
    ked = ke_data(group) or b""
    ke = struct.pack(">HH", group, 0) + ked
    nonce = os.urandom(32)
    payloads = b""
    first = PL_SA
    if cookie:
        notify = struct.pack(">BBH", 0, 0, N_COOKIE) + cookie
        payloads += _payload(PL_SA, notify)
        first = PL_NOTIFY
    payloads += _payload(PL_KE, props) + _payload(PL_NONCE, ke) + _payload(0, nonce)
    hdr = spi + b"\x00" * 8 + struct.pack(">BBBBII", first, 0x20, EXCH_IKE_SA_INIT, 0x08, 0, 28 + len(payloads))
    return hdr + payloads, spi


@dataclass
class IKEResponse:
    chosen: dict[str, Any] = field(default_factory=dict)
    ke_group: int | None = None
    notify: list[tuple[int, bytes]] = field(default_factory=list)
    error: str = ""


def parse_response(data: bytes, spi: bytes) -> IKEResponse:
    r = IKEResponse()
    if len(data) < 28 or data[:8] != spi:
        r.error = "not a reply to this request"
        return r
    next_pl = data[16]
    length = struct.unpack(">I", data[24:28])[0]
    if length > len(data) or length > 65535:
        r.error = "truncated"
        return r
    i = 28
    while next_pl and i + 4 <= length:
        nxt, _, plen = struct.unpack(">BBH", data[i:i + 4])
        if plen < 4 or i + plen > length:
            r.error = "bad payload length"
            break
        body = data[i + 4:i + plen]
        if next_pl == PL_SA and len(body) >= 8:
            _, _, plen2, _, _, spisize, ntrans = struct.unpack(">BBHBBBB", body[:8])
            j = 8 + spisize
            for _ in range(ntrans):
                if j + 8 > len(body):
                    break
                _, _, tlen, ttype, _, tid = struct.unpack(">BBHBBH", body[j:j + 8])
                keylen = None
                if tlen >= 12 and struct.unpack(">H", body[j + 8:j + 10])[0] == ATTR_KEY_LENGTH:
                    keylen = struct.unpack(">H", body[j + 10:j + 12])[0]
                r.chosen.setdefault(ttype, []).append((tid, keylen))
                j += max(tlen, 8)
        elif next_pl == PL_KE and len(body) >= 2:
            r.ke_group = struct.unpack(">H", body[:2])[0]
        elif next_pl == PL_NOTIFY and len(body) >= 4:
            _, spisize, ntype = struct.unpack(">BBH", body[:4])
            r.notify.append((ntype, body[4 + spisize:]))
        next_pl = nxt
        i += plen
    return r


def _sendrecv(address: str, port: int, packet: bytes, timeout: float) -> bytes | None:
    fam = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(packet, (address, port))
        try:
            data, _ = s.recvfrom(65535)
            return data
        except TimeoutError:
            return None


@dataclass
class IKEReport:
    host: str
    port: int
    address: str
    reachable: bool = False
    error: str = ""
    negotiated: dict[str, str] = field(default_factory=dict)
    preferred_group: str = ""
    mlkem_additional_ke: bool | None = None
    weak_accepted: bool | None = None
    exchanges: list[dict[str, Any]] = field(default_factory=list)


def _name(kind: str, tid: int, keylen: int | None = None) -> str:
    e = registry.ike(kind).get(tid)
    n = e["name"] if e else str(tid)
    return f"{n}-{keylen}" if keylen else n


MODERN = [
    [(T_ENCR, 20, 256), (T_ENCR, 20, 128), (T_ENCR, 28), (T_PRF, 5), (T_PRF, 6), (T_PRF, 7),
     (T_KE, 31), (T_KE, 19), (T_KE, 20), (T_KE, 21), (T_KE, 32), (T_KE, 14), (T_KE, 15), (T_KE, 16),
     (T_ADDKE1, 36), (T_ADDKE1, 37), (T_ADDKE1, 35), (T_ADDKE1, 0)],
    [(T_ENCR, 12, 256), (T_ENCR, 12, 128), (T_PRF, 5), (T_PRF, 6), (T_PRF, 7), (T_INTEG, 12), (T_INTEG, 13),
     (T_INTEG, 14), (T_KE, 31), (T_KE, 19), (T_KE, 20), (T_KE, 21), (T_KE, 14), (T_KE, 15), (T_KE, 16),
     (T_ADDKE1, 36), (T_ADDKE1, 37), (T_ADDKE1, 35), (T_ADDKE1, 0)],
]
WEAK = [[(T_ENCR, 3), (T_ENCR, 2), (T_PRF, 1), (T_PRF, 2), (T_INTEG, 1), (T_INTEG, 2), (T_KE, 2), (T_KE, 1)]]


async def _exchange(address: str, port: int, proposals, group: int, limiter: Limiter, timeout: float,
                    rep: IKEReport, label: str) -> IKEResponse:
    cookie = None
    for _ in range(2):
        pkt, spi = build_sa_init(proposals, group, cookie)
        async with limiter.slot(address):
            data = await asyncio.to_thread(_sendrecv, address, port, pkt, timeout)
        if data is None:
            rep.exchanges.append({"probe": label, "result": "no response"})
            return IKEResponse(error="no response")
        resp = parse_response(data, spi)
        cookies = [d for t, d in resp.notify if t == N_COOKIE]
        if cookies and cookie is None:
            cookie = cookies[0][:64]
            continue
        rec: dict[str, Any] = {"probe": label, "offered_ke": group}
        if resp.chosen:
            rec["chosen"] = {str(k): v for k, v in resp.chosen.items()}
        if resp.notify:
            rec["notify"] = [t for t, _ in resp.notify]
        rep.exchanges.append(rec)
        return resp
    return IKEResponse(error="cookie loop")


async def probe(host: str, port: int, address: str, limiter: Limiter, timeout: float = 5.0) -> IKEReport:
    rep = IKEReport(host=host, port=port, address=address)
    group = 31
    resp = await _exchange(address, port, MODERN, group, limiter, timeout, rep, "modern proposals")
    for t, d in resp.notify:
        if t == N_INVALID_KE_PAYLOAD and len(d) >= 2:
            group = struct.unpack(">H", d[:2])[0]
            rep.preferred_group = _name("ke", group)
            if ke_data(group) is not None:
                resp = await _exchange(address, port, MODERN, group, limiter, timeout, rep,
                                       f"modern proposals, KE {rep.preferred_group}")
            break
    if resp.error == "no response":
        rep.error = "no response (responder may drop unknown peers; absence not proven)"
        return rep
    rep.reachable = True
    if resp.chosen:
        c = resp.chosen
        if T_ENCR in c:
            rep.negotiated["encryption"] = _name("encr", *c[T_ENCR][0])
        if T_PRF in c:
            rep.negotiated["prf"] = _name("prf", c[T_PRF][0][0])
        if T_INTEG in c:
            rep.negotiated["integrity"] = _name("integ", c[T_INTEG][0][0])
        if T_KE in c:
            rep.negotiated["key_exchange"] = _name("ke", c[T_KE][0][0])
        add = c.get(T_ADDKE1, [(0, None)])[0][0]
        rep.mlkem_additional_ke = add in (35, 36, 37)
        rep.negotiated["additional_key_exchange"] = _name("ke", add) if add else "NONE"
        if not rep.preferred_group and T_KE in c:
            rep.preferred_group = _name("ke", c[T_KE][0][0])
    elif any(t == N_NO_PROPOSAL_CHOSEN for t, _ in resp.notify):
        rep.negotiated["result"] = "NO_PROPOSAL_CHOSEN for modern proposals"
    weak = await _exchange(address, port, WEAK, 2, limiter, timeout, rep, "legacy proposals")
    if not weak.error:
        rep.weak_accepted = bool(weak.chosen) or any(t == N_INVALID_KE_PAYLOAD for t, _ in weak.notify)
    return rep
