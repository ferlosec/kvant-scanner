"""Plaintext preambles that upgrade a connection to TLS (STARTTLS and
friends). Each preamble speaks only the standard commands needed to reach the
TLS handshake and returns the server greeting for fingerprinting.
"""

from __future__ import annotations

import asyncio
import struct

MAX_LINE = 4096
MAX_LINES = 64


class PreambleError(Exception):
    pass


class TLSRefused(PreambleError):
    """The server said, in its own protocol, that it does not offer TLS."""


async def _readline(reader: asyncio.StreamReader, timeout: float) -> str:
    try:
        line = await asyncio.wait_for(reader.readuntil(b"\n"), timeout)
    except asyncio.LimitOverrunError as e:
        raise PreambleError("line too long") from e
    except asyncio.IncompleteReadError as e:
        raise PreambleError("connection closed during preamble") from e
    if len(line) > MAX_LINE:
        raise PreambleError("line too long")
    return line.decode("utf-8", "replace").rstrip("\r\n")


async def _read_reply(reader, timeout: float) -> list[str]:
    """SMTP/FTP multi-line reply: lines 'NNN-...' end with 'NNN ...'."""
    lines = []
    for _ in range(MAX_LINES):
        line = await _readline(reader, timeout)
        lines.append(line)
        if len(line) >= 4 and line[:3].isdigit() and line[3] == " ":
            return lines
        if len(line) == 3 and line.isdigit():
            return lines
    raise PreambleError("reply too long")


async def smtp(reader, writer, host: str, timeout: float) -> dict:
    banner = await _read_reply(reader, timeout)
    if not banner[0].startswith("220"):
        raise PreambleError(f"unexpected SMTP greeting: {banner[0][:80]}")
    writer.write(b"EHLO kvant-scanner.invalid\r\n")
    await writer.drain()
    ehlo = await _read_reply(reader, timeout)
    if not any("STARTTLS" in x.upper() for x in ehlo):
        raise TLSRefused("server does not offer STARTTLS")
    writer.write(b"STARTTLS\r\n")
    await writer.drain()
    resp = await _read_reply(reader, timeout)
    if not resp[-1].startswith("220"):
        raise TLSRefused(f"STARTTLS refused: {resp[-1][:80]}")
    return {"banner": banner[0][4:200], "protocol": "smtp"}


async def imap(reader, writer, host: str, timeout: float) -> dict:
    greet = await _readline(reader, timeout)
    if not greet.startswith("* OK"):
        raise PreambleError(f"unexpected IMAP greeting: {greet[:80]}")
    writer.write(b"a1 STARTTLS\r\n")
    await writer.drain()
    for _ in range(MAX_LINES):
        line = await _readline(reader, timeout)
        if line.startswith("a1 "):
            if not line.upper().startswith("A1 OK"):
                raise TLSRefused(f"STARTTLS refused: {line[:80]}")
            return {"banner": greet[4:200], "protocol": "imap"}
    raise PreambleError("no STARTTLS response")


async def pop3(reader, writer, host: str, timeout: float) -> dict:
    greet = await _readline(reader, timeout)
    if not greet.startswith("+OK"):
        raise PreambleError(f"unexpected POP3 greeting: {greet[:80]}")
    writer.write(b"STLS\r\n")
    await writer.drain()
    line = await _readline(reader, timeout)
    if not line.startswith("+OK"):
        raise TLSRefused(f"STLS refused: {line[:80]}")
    return {"banner": greet[3:200].strip(), "protocol": "pop3"}


async def ftp(reader, writer, host: str, timeout: float) -> dict:
    greet = await _read_reply(reader, timeout)
    if not greet[0].startswith("220"):
        raise PreambleError(f"unexpected FTP greeting: {greet[0][:80]}")
    writer.write(b"AUTH TLS\r\n")
    await writer.drain()
    resp = await _read_reply(reader, timeout)
    if not resp[-1].startswith("234"):
        raise TLSRefused(f"AUTH TLS refused: {resp[-1][:80]}")
    return {"banner": greet[0][4:200], "protocol": "ftp"}


LDAP_STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"


async def ldap(reader, writer, host: str, timeout: float) -> dict:
    # ExtendedRequest { requestName [0] LDAPOID } as messageID 1
    req_name = b"\x80" + bytes([len(LDAP_STARTTLS_OID)]) + LDAP_STARTTLS_OID
    ext = b"\x77" + bytes([len(req_name)]) + req_name
    msgid = b"\x02\x01\x01"
    msg = b"\x30" + bytes([len(msgid) + len(ext)]) + msgid + ext
    writer.write(msg)
    await writer.drain()
    head = await asyncio.wait_for(reader.readexactly(2), timeout)
    if head[0] != 0x30:
        raise PreambleError("unexpected LDAP response")
    ln = head[1]
    if ln & 0x80:
        nbytes = ln & 0x7F
        if nbytes > 3:
            raise PreambleError("LDAP response too long")
        ln = int.from_bytes(await asyncio.wait_for(reader.readexactly(nbytes), timeout), "big")
    if ln > 65536:
        raise PreambleError("LDAP response too long")
    body = await asyncio.wait_for(reader.readexactly(ln), timeout)
    # find ExtendedResponse (0x78) then resultCode ENUMERATED (0x0a 0x01 code)
    i = body.find(b"\x78")
    j = body.find(b"\x0a\x01", i if i >= 0 else 0)
    if i < 0 or j < 0 or j + 2 >= len(body):
        raise PreambleError("LDAP StartTLS response not understood")
    if body[j + 2] != 0:
        raise TLSRefused(f"LDAP StartTLS refused (resultCode {body[j + 2]})")
    return {"banner": "", "protocol": "ldap"}


async def xmpp(reader, writer, host: str, timeout: float, server: bool = False) -> dict:
    ns = "jabber:server" if server else "jabber:client"
    writer.write(
        f"<?xml version='1.0'?><stream:stream to='{host}' xmlns='{ns}' "
        "xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>".encode()
    )
    await writer.drain()
    buf = b""
    while b"</stream:features>" not in buf:
        chunk = await asyncio.wait_for(reader.read(4096), timeout)
        if not chunk:
            raise PreambleError("connection closed before stream features")
        buf += chunk
        if len(buf) > 65536:
            raise PreambleError("stream features too long")
    if b"urn:ietf:params:xml:ns:xmpp-tls" not in buf:
        raise TLSRefused("server does not offer STARTTLS")
    writer.write(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
    await writer.drain()
    resp = b""
    while b"<proceed" not in resp:
        chunk = await asyncio.wait_for(reader.read(1024), timeout)
        if not chunk or b"<failure" in resp + chunk:
            raise TLSRefused("STARTTLS refused")
        resp += chunk
        if len(resp) > 8192:
            raise PreambleError("unexpected response")
    return {"banner": "", "protocol": "xmpp"}


async def xmpp_server(reader, writer, host, timeout):
    return await xmpp(reader, writer, host, timeout, server=True)


async def postgres(reader, writer, host: str, timeout: float) -> dict:
    writer.write(struct.pack(">II", 8, 80877103))
    await writer.drain()
    b = await asyncio.wait_for(reader.readexactly(1), timeout)
    if b != b"S":
        raise TLSRefused("server does not accept SSL")
    return {"banner": "", "protocol": "postgresql"}


CLIENT_SSL = 0x00000800
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_SECURE_CONNECTION = 0x00008000


async def mysql(reader, writer, host: str, timeout: float) -> dict:
    hdr = await asyncio.wait_for(reader.readexactly(4), timeout)
    ln = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16)
    if ln > 65536:
        raise PreambleError("greeting too long")
    pkt = await asyncio.wait_for(reader.readexactly(ln), timeout)
    if not pkt or pkt[0] == 0xFF:
        raise PreambleError("server refused connection")
    if pkt[0] != 10:
        raise PreambleError(f"unsupported MySQL protocol {pkt[0]}")
    end = pkt.find(b"\x00", 1)
    version = pkt[1:end].decode("ascii", "replace") if end > 0 else ""
    p = end + 1 + 4 + 8 + 1  # thread id, auth data part 1, filler
    if p + 2 > len(pkt):
        raise PreambleError("short greeting")
    caps = pkt[p] | (pkt[p + 1] << 8)
    if not caps & CLIENT_SSL:
        raise TLSRefused("server does not offer TLS")
    flags = CLIENT_SSL | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION
    body = struct.pack("<IIB", flags, 16777216, 33) + b"\x00" * 23
    writer.write(struct.pack("<I", len(body))[:3] + b"\x01" + body)
    await writer.drain()
    return {"banner": version[:120], "protocol": "mysql"}


PREAMBLES = {
    "smtp": smtp,
    "imap": imap,
    "pop3": pop3,
    "ftp": ftp,
    "ldap": ldap,
    "xmpp": xmpp,
    "xmpp-server": xmpp_server,
    "postgres": postgres,
    "mysql": mysql,
}
