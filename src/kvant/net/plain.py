"""Plaintext service checks: does a port answer a standard client greeting without TLS?

One connection per check, one greeting, one read. No login, no command beyond the
greeting a client library sends first:

  redis    PING                          any RESP reply means plaintext is served
  kafka    ApiVersions request (v0)      a reply with our correlation id
  amqp     the AMQP 0-9-1 protocol header Connection.Start, or the server's header
  mongodb  OP_MSG hello on admin          an OP_MSG reply to our request id
  mssql    TDS PRELOGIN, encryption off  the server's ENCRYPTION option: required,
                                         off (login only), or not available

A silent close or a TLS alert is "no plaintext". A timeout is inconclusive.
"""

from __future__ import annotations

import asyncio
import os
import struct
from dataclasses import dataclass, field
from typing import Any

MAX_READ = 16384


@dataclass
class PlainResult:
    protocol: str
    port: int
    result: str = "inconclusive"  # plaintext | no-plaintext | inconclusive | unreachable
    encryption: str = ""  # mssql: required | off | not-supported | on
    detail: str = ""
    observation: dict[str, Any] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        return {k: v for k, v in self.__dict__.items() if v not in ("", {}, None)}


def _bson_hello() -> bytes:
    els = b"\x10hello\x00" + struct.pack("<i", 1)
    els += b"\x02$db\x00" + struct.pack("<i", 6) + b"admin\x00"
    return struct.pack("<i", 4 + len(els) + 1) + els + b"\x00"


def greeting(proto: str) -> tuple[bytes, Any]:
    if proto == "redis":
        return b"PING\r\n", None
    if proto == "kafka":
        cid = int.from_bytes(os.urandom(3), "big")
        client = b"kvant"
        body = struct.pack(">hhi", 18, 0, cid) + struct.pack(">h", len(client)) + client
        return struct.pack(">i", len(body)) + body, cid
    if proto == "amqp":
        return b"AMQP\x00\x00\x09\x01", None
    if proto == "mongodb":
        rid = int.from_bytes(os.urandom(3), "big")
        body = struct.pack("<I", 0) + b"\x00" + _bson_hello()
        return struct.pack("<iiii", 16 + len(body), rid, 0, 2013) + body, rid
    if proto == "mssql":
        # PRELOGIN: VERSION, ENCRYPTION (off), INSTOPT, THREADID, MARS, terminator.
        opts = [(0x00, b"\x00" * 6), (0x01, b"\x00"), (0x02, b"\x00"), (0x03, b"\x00" * 4), (0x04, b"\x00")]
        off = 5 * len(opts) + 1
        head, data = b"", b""
        for tok, val in opts:
            head += struct.pack(">BHH", tok, off + len(data), len(val))
            data += val
        payload = head + b"\xff" + data
        return struct.pack(">BBHHBB", 0x12, 0x01, 8 + len(payload), 0, 1, 0) + payload, None
    raise ValueError(f"no greeting for {proto}")


MSSQL_ENC = {0: "off", 1: "on", 2: "not-supported", 3: "required"}


def interpret(proto: str, reply: bytes, token: Any) -> tuple[str, str, str]:
    """(result, encryption, detail) from the first bytes the server sent."""
    if not reply:
        return "no-plaintext", "", "the server closed the connection without answering"
    if reply[:1] == b"\x15" and len(reply) >= 7 and reply[1] == 3:
        return "no-plaintext", "", "the server answered with a TLS alert"
    if proto == "redis":
        if reply[:1] in (b"+", b"-", b":", b"$", b"*", b"%", b"_"):
            return "plaintext", "", f"RESP reply: {reply[:40].decode('ascii', 'replace').strip()}"
    elif proto == "kafka":
        if len(reply) >= 8 and struct.unpack(">i", reply[4:8])[0] == token:
            return "plaintext", "", "ApiVersions reply with the request's correlation id"
    elif proto == "amqp":
        if reply.startswith(b"\x01\x00\x00"):
            return "plaintext", "", "Connection.Start frame"
        if reply.startswith(b"AMQP"):
            return "plaintext", "", "AMQP protocol header (version mismatch)"
    elif proto == "mongodb":
        if len(reply) >= 16:
            _ln, _rid, resp_to, op = struct.unpack("<iiii", reply[:16])
            if resp_to == token and op in (2013, 1):
                return "plaintext", "", "OP_MSG reply to hello"
    elif proto == "mssql":
        if len(reply) >= 8 and reply[0] == 0x04:
            body = reply[8:]
            i = 0
            while i + 5 <= len(body) and body[i] != 0xFF:
                tok, off, ln = struct.unpack(">BHH", body[i:i + 5])
                if tok == 0x01 and ln >= 1 and off < len(body):
                    enc = MSSQL_ENC.get(body[off], f"0x{body[off]:02x}")
                    res = "no-plaintext" if enc == "required" else "plaintext"
                    detail = {"required": "PRELOGIN ENCRYPTION: required",
                              "off": "PRELOGIN ENCRYPTION: off; only the login packet is encrypted",
                              "not-supported": "PRELOGIN ENCRYPTION: the server states encryption is not available; nothing is encrypted",
                              "on": "PRELOGIN ENCRYPTION: on"}.get(enc, f"PRELOGIN ENCRYPTION: {enc}")
                    return res, enc, detail
                i += 5
            return "inconclusive", "", "PRELOGIN reply without an ENCRYPTION option"
    return "no-plaintext", "", f"reply not understood as {proto}: {reply[:16].hex()}"


async def check(proto: str, host: str, address: str, port: int, timeout: float) -> PlainResult:
    res = PlainResult(protocol=proto, port=port)
    msg, token = greeting(proto)
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(address, port), timeout)
    except (OSError, asyncio.TimeoutError) as e:
        res.result, res.detail = "unreachable", f"{type(e).__name__}: {e}"
        return res
    try:
        w.write(msg)
        await w.drain()
        try:
            reply = await asyncio.wait_for(r.read(MAX_READ), timeout)
        except asyncio.TimeoutError:
            res.detail = "no reply before the timeout"
            return res
        except ConnectionResetError:
            reply = b""
        res.result, res.encryption, res.detail = interpret(proto, reply, token)
        res.observation = {"first_bytes": reply[:32].hex(), "bytes": len(reply)}
        return res
    finally:
        w.close()
