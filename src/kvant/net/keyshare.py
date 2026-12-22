"""TLS 1.3 key shares with their private parts, so a handshake can be completed.

Each share is generated fresh for one ClientHello and discarded after the probe. The
layout of hybrid shares follows the group definitions: for X25519MLKEM768 the ML-KEM
encapsulation key comes first, for the SecP*MLKEM* groups the curve point comes first.
Which group is hybrid and how its parts are ordered comes from data/probes.yaml.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import x25519

# The NIST curves, X448 and the point encoding load when a group that uses them is first offered:
# the browser-class offer that opens every scan needs X25519 and ML-KEM only.
CURVES = {"secp256r1": "SECP256R1", "secp384r1": "SECP384R1", "secp521r1": "SECP521R1"}
POINT_LEN = {"secp256r1": 65, "secp384r1": 97, "secp521r1": 133, "x25519": 32, "x448": 56}
MLKEM_K = {"mlkem512": 2, "mlkem768": 3, "mlkem1024": 4}
MLKEM_CT = {"mlkem512": 768, "mlkem768": 1088, "mlkem1024": 1568}


class ShareError(Exception):
    pass


def _mlkem(name: str):
    from cryptography.hazmat.primitives.asymmetric import mlkem

    cls = {"mlkem768": "MLKEM768PrivateKey", "mlkem1024": "MLKEM1024PrivateKey"}.get(name)
    if cls is None or not hasattr(mlkem, cls):
        return None
    return getattr(mlkem, cls).generate()


@dataclass
class Part:
    kind: str  # x25519 | x448 | secp256r1 ... | mlkem768 ...
    private: object | None  # None: a placeholder share that cannot be completed
    public: bytes


@dataclass
class KeyShare:
    group: str
    code: int
    parts: list[Part]

    @property
    def public(self) -> bytes:
        return b"".join(p.public for p in self.parts)

    @property
    def completable(self) -> bool:
        return all(p.private is not None for p in self.parts)

    def server_share_len(self) -> int:
        return sum(MLKEM_CT[p.kind] if p.kind.startswith("mlkem") else POINT_LEN[p.kind] for p in self.parts)

    def shared_secret(self, server_share: bytes) -> bytes:
        """Concatenated shared secrets in the group's part order."""
        if len(server_share) != self.server_share_len():
            raise ShareError(f"server share is {len(server_share)} bytes, expected {self.server_share_len()}")
        out, i = b"", 0
        for p in self.parts:
            n = MLKEM_CT[p.kind] if p.kind.startswith("mlkem") else POINT_LEN[p.kind]
            chunk = server_share[i:i + n]
            i += n
            if p.private is None:
                raise ShareError(f"{p.kind} share was a placeholder")
            if p.kind.startswith("mlkem"):
                out += p.private.decapsulate(chunk)
            elif p.kind == "x25519":
                out += p.private.exchange(x25519.X25519PublicKey.from_public_bytes(chunk))
            elif p.kind == "x448":
                from cryptography.hazmat.primitives.asymmetric import x448

                out += p.private.exchange(x448.X448PublicKey.from_public_bytes(chunk))
            else:
                from cryptography.hazmat.primitives.asymmetric import ec

                peer = ec.EllipticCurvePublicKey.from_encoded_point(getattr(ec, CURVES[p.kind])(), chunk)
                out += p.private.exchange(ec.ECDH(), peer)
        return out


def make_part(kind: str) -> Part:
    if kind == "x25519":
        k = x25519.X25519PrivateKey.generate()
        return Part(kind, k, k.public_key().public_bytes_raw())
    if kind == "x448":
        from cryptography.hazmat.primitives.asymmetric import x448

        k = x448.X448PrivateKey.generate()
        return Part(kind, k, k.public_key().public_bytes_raw())
    if kind in CURVES:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        k = ec.generate_private_key(getattr(ec, CURVES[kind])())
        return Part(kind, k, k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    if kind in MLKEM_K:
        k = _mlkem(kind)
        if k is not None:
            return Part(kind, k, k.public_key().public_bytes_raw())
        # No local ML-KEM at this size: a well-formed placeholder encapsulation key
        # (zero coefficients pass the FIPS 203 modulus check, the seed is random).
        return Part(kind, None, bytes(384 * MLKEM_K[kind]) + os.urandom(32))
    raise ShareError(f"no key share for {kind}")


def make(group: str, code: int, layout: list[str]) -> KeyShare:
    """`layout` lists the parts in wire order, from data/probes.yaml groups."""
    return KeyShare(group, code, [make_part(k) for k in layout])
