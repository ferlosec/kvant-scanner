"""ECHConfigList parsing (RFC 9849 section 4) from the DNS HTTPS `ech` parameter."""

from __future__ import annotations

import base64
from typing import Any

from kvant import datastore
from kvant.net.tlswire import ParseError, Reader


def parse(b64: str) -> list[dict[str, Any]]:
    """Each ECHConfig: version, config id, HPKE KEM (code, name, classifier name), public name."""
    try:
        raw = base64.b64decode(b64.strip().strip('"'), validate=False)
    except (ValueError, TypeError) as e:
        raise ParseError(f"ech is not base64: {e}") from None
    kems = datastore.load("probes.yaml").get("ech_kems", {})
    out = []
    r = Reader(raw)
    body = Reader(r.vec16())
    while body.remaining() >= 4:
        version = body.u16()
        content = Reader(body.vec16())
        if version != 0xFE0D:
            out.append({"version": f"0x{version:04x}", "note": "unknown ECHConfig version, not read"})
            continue
        config_id = content.u8()
        kem = content.u16()
        content.vec16()  # public key
        suites = Reader(content.vec16())
        pairs = []
        while suites.remaining() >= 4:
            pairs.append((suites.u16(), suites.u16()))
        content.u8()  # maximum_name_length
        public_name = content.vec8().decode("ascii", "replace")
        e = kems.get(kem) or {}
        out.append({"version": "0xfe0d", "config_id": config_id, "kem_id": f"0x{kem:04x}",
                    "kem": e.get("name", f"0x{kem:04x}"), "algorithm": e.get("algorithm", ""),
                    "public_name": public_name[:255], "cipher_suites": [f"0x{k:04x}/0x{a:04x}" for k, a in pairs]})
    return out
