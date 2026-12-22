"""SSH probing: banner, the server's KEXINIT (RFC 4253) and one key exchange.

One connection. The server sends its KEXINIT right after the version exchange. From it:

  offered     every algorithm the server lists
  preferred   the server's first entry per category
  negotiated  what a current OpenSSH client gets (RFC 4253 7.1: the first
              client algorithm the server also supports); client lists in
              data/clients.yaml
  fallback    whether classical key exchange is also listed

KVANT then runs the key exchange to the server's reply: mlkem768x25519-sha256
(RFC 10042) when the server offers it, else curve25519-sha256. The reply carries
the host key and its signature over the exchange hash, which KVANT verifies for
Ed25519, ECDSA and RSA host keys. KVANT disconnects before NEWKEYS: no session is
opened and nothing is authenticated.
"""

from __future__ import annotations

import asyncio
import os
import struct
from dataclasses import dataclass, field
from typing import Any

from kvant import __version__, datastore
from kvant.ratelimit import Limiter

MAX_PACKET = 35000
MAX_PRE_LINES = 20

CATEGORIES = ["kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c"]


@dataclass
class SSHReport:
    host: str
    port: int
    address: str
    reachable: bool = False
    error: str = ""
    banner: str = ""
    protocol: str = ""
    software: str = ""
    offered: dict[str, list[str]] = field(default_factory=dict)
    preferred: dict[str, str] = field(default_factory=dict)
    negotiated: dict[str, str] = field(default_factory=dict)
    strict_kex: bool = False
    exchange: dict[str, Any] = field(default_factory=dict)
    clients: list[dict[str, Any]] = field(default_factory=list)
    fallback: dict[str, Any] = field(default_factory=dict)


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if not payload or payload[0] != 20:
        raise ValueError("not a KEXINIT message")
    i = 17  # type + 16-byte cookie
    out: dict[str, list[str]] = {}
    for cat in CATEGORIES + ["lang_c2s", "lang_s2c"]:
        if i + 4 > len(payload):
            raise ValueError("truncated KEXINIT")
        n = struct.unpack(">I", payload[i:i + 4])[0]
        i += 4
        if n > 8192 or i + n > len(payload):
            raise ValueError("name-list too long")
        raw = payload[i:i + n].decode("ascii", "replace")
        i += n
        out[cat] = [x for x in raw.split(",") if x]
    return out


def negotiate(client: list[str], server: list[str]) -> str:
    for c in client:
        if c in server:
            return c
    return ""


async def _read_banner(reader: asyncio.StreamReader, timeout: float) -> str:
    for _ in range(MAX_PRE_LINES):
        line = await asyncio.wait_for(reader.readline(), timeout)
        if not line:
            raise ConnectionError("closed before banner")
        if len(line) > 255:
            raise ValueError("banner line too long")
        s = line.decode("utf-8", "replace").rstrip("\r\n")
        if s.startswith("SSH-"):
            return s
    raise ValueError("no SSH banner")


async def _read_packet(reader: asyncio.StreamReader, timeout: float) -> bytes:
    head = await asyncio.wait_for(reader.readexactly(5), timeout)
    plen, padlen = struct.unpack(">IB", head)
    if plen > MAX_PACKET or plen < padlen + 1:
        raise ValueError("bad packet length")
    rest = await asyncio.wait_for(reader.readexactly(plen - 1), timeout)
    return rest[: plen - 1 - padlen]


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _nl(items: list[str]) -> bytes:
    return _s(",".join(items).encode())


def _packet(payload: bytes) -> bytes:
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + os.urandom(pad)


def _client_kexinit(kex: list[str]) -> bytes:
    """KEXINIT payload with the given key exchange list and OpenSSH's other lists."""
    cli = datastore.load("ports.yaml")["typical_ssh_client"]["openssh"]
    payload = bytes([20]) + os.urandom(16)
    payload += _nl(kex) + _nl(cli["hostkey"]) + _nl(cli["enc"]) + _nl(cli["enc"])
    payload += _nl(cli["mac"]) + _nl(cli["mac"]) + _nl(["none"]) + _nl(["none"]) + _nl([]) + _nl([])
    payload += b"\x00" + b"\x00\x00\x00\x00"
    return payload


class _R:
    def __init__(self, b: bytes, i: int = 0):
        self.b, self.i = b, i

    def string(self) -> bytes:
        if self.i + 4 > len(self.b):
            raise ValueError("truncated string")
        n = struct.unpack(">I", self.b[self.i:self.i + 4])[0]
        if n > len(self.b) - self.i - 4:
            raise ValueError("string longer than packet")
        v = self.b[self.i + 4:self.i + 4 + n]
        self.i += 4 + n
        return v


def _shares(alg: str):
    """(client public bytes, finish(server reply) -> shared secret K as SSH string-encoded bytes)."""
    import hashlib

    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    xk = x25519.X25519PrivateKey.generate()
    xpub = xk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if alg.startswith("mlkem768x25519"):
        from kvant.net.keyshare import make_part

        mk = make_part("mlkem768")
        if mk.private is None:
            return None

        def finish(reply: bytes) -> bytes:
            if len(reply) != 1088 + 32:
                raise ValueError(f"server reply is {len(reply)} bytes, expected 1120")
            ss = mk.private.decapsulate(reply[:1088]) + xk.exchange(x25519.X25519PublicKey.from_public_bytes(reply[1088:]))
            return _s(hashlib.sha256(ss).digest())

        return mk.public + xpub, finish

    def finish_x(reply: bytes) -> bytes:
        if len(reply) != 32:
            raise ValueError(f"server reply is {len(reply)} bytes, expected 32")
        k = xk.exchange(x25519.X25519PublicKey.from_public_bytes(reply))
        return _mpint(k)

    return xpub, finish_x


def _mpint(b: bytes) -> bytes:
    b = b.lstrip(b"\x00")
    if b and b[0] & 0x80:
        b = b"\x00" + b
    return _s(b)


def _verify_hostkey(ks: bytes, sig_blob: bytes, h: bytes) -> tuple[bool | None, str]:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    k = _R(ks)
    ktype = k.string().decode("ascii", "replace")
    s = _R(sig_blob)
    stype = s.string().decode("ascii", "replace")
    sig = s.string()
    try:
        if ktype == "ssh-ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(k.string()).verify(sig, h)
        elif ktype.startswith("ecdsa-sha2-nistp"):
            curve = {"256": (ec.SECP256R1(), hashes.SHA256()), "384": (ec.SECP384R1(), hashes.SHA384()),
                     "521": (ec.SECP521R1(), hashes.SHA512())}[ktype[-3:]]
            k.string()
            pub = ec.EllipticCurvePublicKey.from_encoded_point(curve[0], k.string())
            rs = _R(sig)
            r, ss = int.from_bytes(rs.string(), "big"), int.from_bytes(rs.string(), "big")
            pub.verify(encode_dss_signature(r, ss), h, ec.ECDSA(curve[1]))
        elif ktype == "ssh-rsa":
            e, n = int.from_bytes(k.string(), "big"), int.from_bytes(k.string(), "big")
            pub = rsa.RSAPublicNumbers(e, n).public_key()
            # SHA-1 only to check a signature the server already chose (ssh-rsa); it is reported as weak.
            sha1 = hashes.SHA1()  # noqa: S303  # nosec B303
            hh = {"rsa-sha2-512": hashes.SHA512(), "rsa-sha2-256": hashes.SHA256(), "ssh-rsa": sha1}[stype]
            pub.verify(sig, h, padding.PKCS1v15(), hh)
        else:
            return None, f"no local verifier for {ktype}"
        return True, f"{stype} signature over the exchange hash verified"
    except InvalidSignature:
        return False, f"{stype} signature over the exchange hash did not verify"
    except (KeyError, ValueError) as e:
        return None, f"not verified: {e}"


def _hostkey_info(ks: bytes) -> dict[str, Any]:
    import base64
    import hashlib

    t = _R(ks).string().decode("ascii", "replace")
    fp = base64.b64encode(hashlib.sha256(ks).digest()).decode().rstrip("=")
    info: dict[str, Any] = {"type": t, "fingerprint": f"SHA256:{fp}"}
    if t == "ssh-rsa":
        r = _R(ks)
        r.string()
        r.string()
        info["bits"] = int.from_bytes(r.string(), "big").bit_length()
    return info


async def probe(host: str, port: int, address: str, limiter: Limiter, timeout: float = 8.0,
                retries: int = 1) -> SSHReport:
    rep = SSHReport(host=host, port=port, address=address)
    last: Exception | None = None
    for attempt in range(retries + 1):
        try:
            async with limiter.slot(address, port):
                reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), timeout)
                try:
                    writer.write(f"SSH-2.0-kvant_{__version__}\r\n".encode())
                    await writer.drain()
                    rep.banner = await _read_banner(reader, timeout)
                    parts = rep.banner.split("-", 2)
                    rep.protocol = parts[1] if len(parts) > 1 else ""
                    rep.software = parts[2] if len(parts) > 2 else ""
                    rep.reachable = True
                    if rep.protocol not in ("2.0", "1.99"):
                        rep.error = f"SSH protocol {rep.protocol} only"
                        return rep
                    for _ in range(4):
                        pkt = await _read_packet(reader, timeout)
                        if pkt and pkt[0] == 20:
                            break
                    else:
                        raise ValueError("no KEXINIT from server")
                    try:
                        await _exchange(reader, writer, rep, pkt, timeout)
                    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError, ConnectionError) as e:
                        rep.exchange.update({"result": "inconclusive", "note": f"{type(e).__name__}: {e}"})
                finally:
                    writer.close()
            offered = parse_kexinit(pkt)
            markers = {"kex-strict-s-v00@openssh.com", "ext-info-s"}
            rep.strict_kex = "kex-strict-s-v00@openssh.com" in offered.get("kex", [])
            offered["kex"] = [k for k in offered["kex"] if k not in markers]
            rep.offered = {k: v for k, v in offered.items() if k in CATEGORIES}
            rep.preferred = {k: (v[0] if v else "") for k, v in rep.offered.items()}
            cli = datastore.load("ports.yaml")["typical_ssh_client"]["openssh"]
            rep.negotiated = {
                "kex": negotiate(cli["kex"], rep.offered.get("kex", [])),
                "hostkey": negotiate(cli["hostkey"], rep.offered.get("hostkey", [])),
                "enc": negotiate(cli["enc"], rep.offered.get("enc_c2s", [])),
                "mac": negotiate(cli["mac"], rep.offered.get("mac_c2s", [])),
            }
            if rep.negotiated["enc"] in ("chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com",
                                         "aes256-gcm@openssh.com"):
                rep.negotiated["mac"] = "(implicit, AEAD cipher)"
            _simulate(rep)
            return rep
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ValueError, ConnectionError) as e:
            last = e
            if rep.reachable or isinstance(e, ConnectionRefusedError):
                break
            await asyncio.sleep(0.5 * (attempt + 1))
    rep.error = f"{type(last).__name__}: {last}" if last else "no response"
    return rep


async def _exchange(reader, writer, rep: SSHReport, server_kexinit: bytes, timeout: float) -> None:
    from kvant.classify import is_pq

    offered = parse_kexinit(server_kexinit)["kex"]
    want = datastore.load("probes.yaml")["ssh"]["exchange"]["value"]
    alg = next((a for a in (want, "curve25519-sha256", "curve25519-sha256@libssh.org") if a in offered), "")
    if not alg:
        rep.exchange = {"result": "not run", "note": "the server offers no exchange KVANT implements"}
        return
    shares = _shares(alg)
    if shares is None:
        rep.exchange = {"result": "not run", "note": "no local ML-KEM-768"}
        return
    q_c, finish = shares
    i_c = _client_kexinit([alg, "kex-strict-c-v00@openssh.com"])
    writer.write(_packet(i_c) + _packet(bytes([30]) + _s(q_c)))
    await writer.drain()
    for _ in range(4):
        pkt = await _read_packet(reader, timeout)
        if pkt and pkt[0] == 31:
            break
        if pkt and pkt[0] == 1:
            raise ConnectionError("server disconnected during key exchange")
    else:
        raise ValueError("no KEX reply")
    r = _R(pkt, 1)
    ks, q_s, sig = r.string(), r.string(), r.string()
    import hashlib

    k = finish(q_s)
    v_c = f"SSH-2.0-kvant_{__version__}".encode()
    h = hashlib.sha256(_s(v_c) + _s(rep.banner.encode()) + _s(i_c) + _s(server_kexinit) + _s(ks) + _s(q_c)
                       + _s(q_s) + k).digest()
    ok, how = _verify_hostkey(ks, sig, h)
    sig_alg = _R(sig).string().decode("ascii", "replace")
    rep.exchange = {"result": "completed" if ok else "inconclusive" if ok is None else "failed",
                    "algorithm": alg, "pq": is_pq(alg), "reply_bytes": len(q_s), "host_key": _hostkey_info(ks),
                    "signature": sig_alg, "verified": ok, "how": how,
                    "strength": "server-reply-verified" if ok else "server-reply"}


def _simulate(rep: SSHReport) -> None:
    from kvant.classify import is_pq

    kex = rep.offered.get("kex", [])
    hk = rep.offered.get("hostkey", [])
    rows = []
    for cid, c in datastore.load("clients.yaml")["ssh"].items():
        k, h = negotiate(c["kex"], kex), negotiate(c["hostkey"], hk)
        rows.append({"client": cid, "name": c["name"], "kex": k, "hostkey": h, "pq": is_pq(k) if k else False,
                     "result": "connects" if k and h else "refused", "basis": "derived from the server KEXINIT",
                     "source": c["source"]})
    rep.clients = rows
    classical = [a for a in kex if not is_pq(a)]
    rep.fallback = {"result": "accepted" if classical else "refused", "algorithms": classical[:8],
                    "strength": "advertised"}


def to_evidence(rep: SSHReport) -> dict[str, Any]:
    return {"banner": rep.banner, "offered": rep.offered, "server_preferred": rep.preferred,
            "negotiated_with_openssh_defaults": rep.negotiated, "strict_kex": rep.strict_kex,
            "exchange": rep.exchange, "fallback": rep.fallback}
