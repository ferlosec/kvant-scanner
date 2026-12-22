"""Optional encryption of report bundles: a zip of the outputs sealed with
AES-256-GCM under a key derived from a passphrase with scrypt."""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from kvant.artefacts.archive import safe_name

MAGIC = b"KVANTENC1"
EARLIER_MAGIC = (b"CRQCENC1", b"SURTENC1")  # bundles sealed under the earlier names still open
N, R, P = 2**16, 8, 1
MAX_BUNDLE = 512 * 1024 * 1024


def _key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=N, r=R, p=P).derive(passphrase.encode("utf-8"))


def seal(files: list[Path], passphrase: str) -> bytes:
    if len(passphrase) < 12:
        raise ValueError("passphrase must be at least 12 characters")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in files:
            z.write(f, arcname=f.name)
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(_key(passphrase, salt)).encrypt(nonce, buf.getvalue(), MAGIC)
    return MAGIC + salt + nonce + ct


def open_bundle(data: bytes, passphrase: str, dest: Path) -> list[Path]:
    magic = next((m for m in (MAGIC, *EARLIER_MAGIC) if data.startswith(m)), None)
    if magic is None or len(data) > MAX_BUNDLE:
        raise ValueError("not a KVANT bundle")
    body = data[len(magic):]
    salt, nonce, ct = body[:16], body[16:28], body[28:]
    raw = AESGCM(_key(passphrase, salt)).decrypt(nonce, ct, magic)
    out = []
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True, mode=0o700)
    from kvant.output.files import write_private

    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for info in z.infolist()[:1000]:
            name = safe_name(info.filename)
            if not name or info.is_dir() or info.file_size > MAX_BUNDLE:
                continue
            target = (dest / name).resolve()
            if not target.is_relative_to(dest):
                continue
            out.append(write_private(target, z.read(info)))
    return out
