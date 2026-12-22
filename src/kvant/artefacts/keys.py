"""Certificates, keys and keystores on disk.

Reads PEM/DER certificates, PEM and OpenSSH private keys (type and size only),
public keys, SSH authorized_keys/known_hosts lines, PKCS#12 files (when not
password-protected) and the certificate entries of JKS/JCEKS keystores (which
are stored unencrypted). Key material is never printed, logged or stored:
only the algorithm, size and whether the private key is encrypted.
"""

from __future__ import annotations

import base64
import re
import struct
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.serialization import (
    load_der_public_key,
    load_pem_private_key,
    load_pem_public_key,
)

from kvant.artefacts.certs import analyse_certificate, describe_public_key, load_certificates
from kvant.code import context as ctxmod
from kvant.code.walk import iter_files, read_bytes
from kvant.findings import check, from_name
from kvant.model import COUNTED, INFORMATIONAL, Context, Evidence, Finding

KEY_EXT = {".pem", ".crt", ".cer", ".der", ".key", ".p12", ".pfx", ".jks", ".keystore", ".jceks", ".pub", ".csr",
           ".p7b", ".ca-bundle", ".truststore", ".bks"}
KEY_NAMES = {"authorized_keys", "known_hosts", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "ssh_host_rsa_key",
             "ssh_host_ecdsa_key", "ssh_host_ed25519_key", "ssh_host_dsa_key"}
MAX = 4 * 1024 * 1024
PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", re.S)
SSH_LINE = re.compile(r"(?:^|\s)((?:ssh|ecdsa|sk)-[\w@.-]+|ssh-ed25519)\s+([A-Za-z0-9+/=]{40,})")


def _ssh_string(b: bytes, i: int) -> tuple[bytes, int]:
    if i + 4 > len(b):
        raise ValueError("truncated")
    n = struct.unpack(">I", b[i:i + 4])[0]
    if n > len(b) - i - 4 or n > 65536:
        raise ValueError("bad length")
    return b[i + 4:i + 4 + n], i + 4 + n


def ssh_blob_info(blob: bytes) -> dict[str, Any]:
    t, i = _ssh_string(blob, 0)
    kt = t.decode("ascii", "replace")
    info: dict[str, Any] = {"type": kt}
    if kt == "ssh-rsa":
        _e, i = _ssh_string(blob, i)
        n, i = _ssh_string(blob, i)
        bits = len(n.lstrip(b"\x00")) * 8
        info.update(bits=bits, name=f"RSA-{bits}")
    elif kt.startswith("ecdsa-sha2-"):
        curve, _ = _ssh_string(blob, i)
        info.update(curve=curve.decode(), name=f"ECDSA {curve.decode()}")
    elif kt == "ssh-ed25519":
        info.update(name="Ed25519")
    elif kt == "ssh-dss":
        info.update(name="DSA")
    else:
        info.update(name=kt)
    return info


def openssh_private_info(body: bytes) -> dict[str, Any]:
    raw = base64.b64decode(b"".join(body.split()), validate=False)
    magic = b"openssh-key-v1\x00"
    if not raw.startswith(magic):
        raise ValueError("not openssh-key-v1")
    i = len(magic)
    cipher, i = _ssh_string(raw, i)
    _kdf, i = _ssh_string(raw, i)
    _kdfopts, i = _ssh_string(raw, i)
    i += 4  # number of keys
    pub, i = _ssh_string(raw, i)
    info = ssh_blob_info(pub)
    info["encrypted"] = cipher != b"none"
    return info


def _jks_certs(data: bytes) -> tuple[list[bytes], list[str]]:
    """Certificate entries from a JKS or JCEKS keystore. Private and secret key
    entries are skipped without decrypting them."""
    magic = struct.unpack(">I", data[:4])[0]
    if magic not in (0xFEEDFEED, 0xCECECECE):
        raise ValueError("not a JKS/JCEKS keystore")
    i = 8
    count = struct.unpack(">I", data[i:i + 4])[0]
    i += 4
    certs, notes = [], []

    def utf(i):
        n = struct.unpack(">H", data[i:i + 2])[0]
        return data[i + 2:i + 2 + n].decode("utf-8", "replace"), i + 2 + n

    def cert(i):
        _t, i = utf(i)
        n = struct.unpack(">I", data[i:i + 4])[0]
        if n > len(data):
            raise ValueError("bad certificate length")
        return data[i + 4:i + 4 + n], i + 4 + n

    for _ in range(min(count, 1000)):
        tag = struct.unpack(">I", data[i:i + 4])[0]
        i += 4
        alias, i = utf(i)
        i += 8  # timestamp
        if tag == 1:  # private key entry: encrypted key, then the certificate chain
            n = struct.unpack(">I", data[i:i + 4])[0]
            i += 4 + n
            chain = struct.unpack(">I", data[i:i + 4])[0]
            i += 4
            for _ in range(min(chain, 20)):
                c, i = cert(i)
                certs.append(c)
            notes.append(f"{alias}: private key entry (key not read)")
        elif tag == 2:
            c, i = cert(i)
            certs.append(c)
        else:
            notes.append(f"{alias}: secret key entry; remaining entries not parsed")
            break
    return certs, notes


def scan(root: Path, asset, max_files: int = 200_000) -> list[Finding]:
    root = root.resolve()
    out: list[Finding] = []
    for p in iter_files(root, max_files=max_files):
        name = p.name
        if p.suffix.lower() not in KEY_EXT and name not in KEY_NAMES and not name.startswith("ssh_host_"):
            continue
        data = read_bytes(p, MAX)
        if not data:
            continue
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        env, env_reason = ctxmod.environment(rel)
        ctx = Context(use="security", environment=env, reasons=[env_reason, "key or certificate file"])
        status = INFORMATIONAL if env in ("test", "example", "vendored") else COUNTED
        out.extend(_scan_file(asset, rel, name, data, ctx, status))
    return out


def _f(asset, rel, title, name, role, data, ctx, status, excerpt, dimension="authentication"):
    ev = Evidence(kind="certificate" if "cert" in title.lower() else "file", location=rel, data=data,
                  excerpt=excerpt)
    return from_name(asset.id, title, dimension, name, role, [ev], ctx, status=status, agility="config")


def _scan_file(asset, rel: str, name: str, data: bytes, ctx: Context, status: str) -> list[Finding]:
    out: list[Finding] = []
    blocks = PEM_BLOCK.findall(data)
    if blocks:
        for label, body in blocks[:50]:
            lab = label.decode()
            pem = b"-----BEGIN " + label + b"-----" + body + b"-----END " + label + b"-----"
            try:
                if lab in ("CERTIFICATE", "TRUSTED CERTIFICATE"):
                    for c in load_certificates(pem):
                        info = analyse_certificate(c)
                        ex = f"subject={info['subject'][:80]} key={info['key']['name']}"
                        out.append(_f(asset, rel, f"Certificate key {info['key']['name']} ({rel})", info["key"]["name"],
                                      "signature", info, ctx, status, ex))
                        if not info["self_signed"]:
                            out.append(_f(asset, rel, f"Certificate signature {info['signature']['name']} ({rel})",
                                          info["signature"]["name"], "signature", info, ctx, status, ex))
                        if info["expired"]:
                            out.append(check(asset.id, "cert-expired",
                                             [Evidence(kind="certificate", location=rel, data=info, excerpt=ex)],
                                             context=ctx))
                elif lab == "OPENSSH PRIVATE KEY":
                    info = openssh_private_info(body)
                    out.append(_f(asset, rel, f"SSH private key {info['name']} ({rel})", info["name"], "signature",
                                  {"type": info["type"], "encrypted": info["encrypted"]}, ctx, status,
                                  f"{lab} type={info['type']} encrypted={info['encrypted']}"))
                elif lab.endswith("PRIVATE KEY"):
                    encrypted = lab.startswith("ENCRYPTED") or b"ENCRYPTED" in body[:200]
                    if encrypted:
                        kt = lab.replace("PRIVATE KEY", "").replace("ENCRYPTED", "").strip() or "unknown"
                        f = _f(asset, rel, f"Encrypted private key ({rel})", kt, "signature",
                               {"block": lab, "encrypted": True}, ctx, status,
                               f"{lab} (encrypted; type and size not read)")
                        out.append(f)
                        continue
                    key = load_pem_private_key(pem, password=None)
                    info = describe_public_key(key)
                    del key
                    out.append(_f(asset, rel, f"Private key {info['name']} ({rel})", info["name"], "signature",
                                  {**info, "encrypted": False}, ctx, status, f"{lab} {info['name']} (unencrypted)"))
                elif lab == "PUBLIC KEY":
                    info = describe_public_key(load_pem_public_key(pem))
                    out.append(_f(asset, rel, f"Public key {info['name']} ({rel})", info["name"], "signature", info,
                                  ctx, status, f"{lab} {info['name']}"))
                elif lab == "CERTIFICATE REQUEST":
                    from cryptography import x509

                    csr = x509.load_pem_x509_csr(pem)
                    info = describe_public_key(csr.public_key())
                    out.append(_f(asset, rel, f"Certificate request key {info['name']} ({rel})", info["name"],
                                  "signature", info, ctx, status, f"CSR {info['name']}"))
            except Exception as e:  # noqa: BLE001 - unreadable blocks are recorded, never fatal
                out.append(check(asset.id, "scan-incomplete",
                                 [Evidence(kind="file", location=rel, data={"block": lab, "error": type(e).__name__})],
                                 detail=f"{lab} block could not be read.", context=ctx))
        return out
    text = data.decode("utf-8", "replace") if len(data) < 1_000_000 else ""
    if text and SSH_LINE.search(text):
        seen = set()
        for m in SSH_LINE.finditer(text):
            try:
                info = ssh_blob_info(base64.b64decode(m.group(2)))
            except (ValueError, base64.binascii.Error):
                continue
            if info["name"] in seen:
                continue
            seen.add(info["name"])
            out.append(_f(asset, rel, f"SSH public key {info['name']} ({rel})", info["name"], "signature", info, ctx,
                          status, f"{m.group(1)} [key {len(m.group(2))} chars]"))
        return out
    if data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
        try:
            certs, notes = _jks_certs(data)
        except (ValueError, struct.error) as e:
            return [check(asset.id, "scan-incomplete", [Evidence(kind="file", location=rel, data={"error": str(e)})],
                          detail="Keystore could not be parsed.", context=ctx)]
        for der in certs[:200]:
            info = analyse_certificate(der)
            out.append(_f(asset, rel, f"Keystore certificate key {info['key']['name']} ({rel})", info["key"]["name"],
                          "signature", {**info, "keystore_notes": notes[:10]}, ctx, status,
                          f"JKS entry subject={info['subject'][:80]}"))
        return out
    if p_suffix(name) in (".p12", ".pfx"):
        from cryptography.hazmat.primitives.serialization import pkcs12

        try:
            key, cert, extra = pkcs12.load_key_and_certificates(data, None)
        except ValueError:
            try:
                key, cert, extra = pkcs12.load_key_and_certificates(data, b"")
            except ValueError:
                f = check(asset.id, "scan-incomplete", [Evidence(kind="file", location=rel,
                                                                 data={"format": "PKCS#12", "protected": True})],
                          detail="PKCS#12 file is password-protected; contents not read.", context=ctx)
                f.status = INFORMATIONAL
                return [f]
        if key is not None:
            info = describe_public_key(key)
            del key
            out.append(_f(asset, rel, f"PKCS#12 private key {info['name']} ({rel})", info["name"], "signature",
                          {**info, "protected": False}, ctx, status, "PKCS#12 without password"))
        for c in ([cert] if cert else []) + list(extra or []):
            info = analyse_certificate(c)
            out.append(_f(asset, rel, f"PKCS#12 certificate key {info['key']['name']} ({rel})", info["key"]["name"],
                          "signature", info, ctx, status, f"subject={info['subject'][:80]}"))
        return out
    if p_suffix(name) in (".der", ".cer", ".crt"):
        for c in load_certificates(data):
            info = analyse_certificate(c)
            out.append(_f(asset, rel, f"Certificate key {info['key']['name']} ({rel})", info["key"]["name"],
                          "signature", info, ctx, status, f"subject={info['subject'][:80]}"))
        if not out:
            try:
                info = describe_public_key(load_der_public_key(data))
                out.append(_f(asset, rel, f"Public key {info['name']} ({rel})", info["name"], "signature", info, ctx,
                              status, "DER public key"))
            except ValueError:
                pass
    return out


def p_suffix(name: str) -> str:
    return ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
