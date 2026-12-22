"""Certificate and public-key analysis.

Reads X.509 certificates (DER or PEM) and describes the key and signature in
terms the classifier understands. Key material is never kept: only type,
size, curve and a fingerprint of the public certificate.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

from kvant import datastore

# Scanned certificates often trip the library's deprecation warnings; they are findings, not errors.
try:
    import warnings

    from cryptography.utils import CryptographyDeprecationWarning

    warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
except ImportError:
    pass


def oid_name(dotted: str) -> str:
    e = datastore.load("oids.yaml").get("oids", {}).get(dotted)
    return e["name"] if e else dotted


# ---- minimal DER walking, used when the crypto library cannot load a key type
def _der_tlv(data: bytes, i: int) -> tuple[int, int, int]:
    """Return (tag, content_start, content_end) for the TLV at i."""
    if i + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[i]
    ln = data[i + 1]
    j = i + 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or j + n > len(data):
            raise ValueError("bad DER length")
        ln = int.from_bytes(data[j:j + n], "big")
        j += n
    if j + ln > len(data):
        raise ValueError("truncated DER")
    return tag, j, j + ln


def _decode_oid(b: bytes) -> str:
    if not b:
        return ""
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(str(p) for p in parts)


def spki_algorithm_oid(spki_der: bytes) -> str:
    """SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }"""
    _, s, _ = _der_tlv(spki_der, 0)
    _, a, _ = _der_tlv(spki_der, s)  # AlgorithmIdentifier
    tag, o, oe = _der_tlv(spki_der, a)
    if tag != 0x06:
        raise ValueError("no OID")
    return _decode_oid(spki_der[o:oe])


def describe_public_key(key) -> dict[str, Any]:
    """Type, size and a classifier name for a public (or private) key object."""
    if isinstance(key, (rsa.RSAPublicKey, rsa.RSAPrivateKey)):
        return {"type": "RSA", "bits": key.key_size, "name": f"RSA-{key.key_size}"}
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        c = key.curve.name
        from kvant.classify import analyse

        canon = analyse(f"ECDSA {c}", "signature").classification.algorithm
        return {"type": "EC", "curve": c, "bits": key.curve.key_size,
                "name": canon if canon != "unrecognised" else f"ECDSA {c}"}
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return {"type": "Ed25519", "bits": 256, "name": "Ed25519"}
    if isinstance(key, (ed448.Ed448PublicKey, ed448.Ed448PrivateKey)):
        return {"type": "Ed448", "bits": 456, "name": "Ed448"}
    if isinstance(key, (x25519.X25519PublicKey, x25519.X25519PrivateKey)):
        return {"type": "X25519", "bits": 256, "name": "X25519"}
    if isinstance(key, (x448.X448PublicKey, x448.X448PrivateKey)):
        return {"type": "X448", "bits": 448, "name": "X448"}
    if isinstance(key, (dsa.DSAPublicKey, dsa.DSAPrivateKey)):
        return {"type": "DSA", "bits": key.key_size, "name": f"DSA-{key.key_size}"}
    tn = type(key).__name__
    for marker in ("MLDSA", "MLKEM", "SLHDSA"):
        if marker in tn.upper().replace("_", ""):
            return {"type": tn, "name": tn}
    return {"type": tn, "name": tn}


def _key_from_cert(cert: x509.Certificate) -> dict[str, Any]:
    try:
        d = describe_public_key(cert.public_key())
        if d["name"] != d["type"] or d["type"] in ("RSA", "EC", "DSA"):
            return d
    except (UnsupportedAlgorithm, ValueError):
        pass
    try:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        spki = cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception:  # noqa: BLE001 - fall back to raw TBS walking below
        spki = None
    oid = ""
    if spki:
        oid = spki_algorithm_oid(spki)
    else:
        oid = _spki_oid_from_cert(cert.public_bytes(_der()))
    name = oid_name(oid)
    return {"type": name, "oid": oid, "name": name}


def _der():
    from cryptography.hazmat.primitives.serialization import Encoding

    return Encoding.DER


def _spki_oid_from_cert(der: bytes) -> str:
    """Certificate -> TBSCertificate -> 7th field (SPKI), skipping [0] version."""
    _, s, _ = _der_tlv(der, 0)
    tag, t, te = _der_tlv(der, s)
    i = t
    fields = []
    while i < te and len(fields) < 8:
        tag, cs, ce = _der_tlv(der, i)
        fields.append((tag, i, ce))
        i = ce
    if fields and fields[0][0] == 0xA0:
        fields = fields[1:]
    # serial, signature, issuer, validity, subject, spki
    if len(fields) < 6:
        raise ValueError("short TBSCertificate")
    _, st, en = fields[5]
    return spki_algorithm_oid(der[st:en])


def load_certificates(data: bytes) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        try:
            certs = x509.load_pem_x509_certificates(data)
        except ValueError:
            certs = []
    else:
        try:
            certs = [x509.load_der_x509_certificate(data)]
        except ValueError:
            certs = []
    return certs


def analyse_certificate(cert: x509.Certificate | bytes, now: datetime | None = None) -> dict[str, Any]:
    if isinstance(cert, (bytes, bytearray)):
        cert = x509.load_der_x509_certificate(bytes(cert))
    now = now or datetime.now(timezone.utc)
    nb = cert.not_valid_before_utc
    na = cert.not_valid_after_utc
    sig_oid = cert.signature_algorithm_oid.dotted_string
    sig_name = oid_name(sig_oid)
    if sig_name == sig_oid:
        sig_name = getattr(cert.signature_algorithm_oid, "_name", sig_oid)
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bool(bc.ca)
    except x509.ExtensionNotFound:
        is_ca = False
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)[:20]
    except x509.ExtensionNotFound:
        names = []
    der = cert.public_bytes(_der())
    try:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        spki = hashlib.sha256(cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    except Exception:  # noqa: BLE001 - a key type the library cannot load has no fingerprint here
        spki = ""
    return {
        "subject": cert.subject.rfc4514_string()[:300],
        "issuer": cert.issuer.rfc4514_string()[:300],
        "serial": format(cert.serial_number, "x"),
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "lifetime_days": (na - nb).days,
        "days_left": (na - now).days,
        "expired": na < now,
        "self_signed": cert.issuer == cert.subject,
        "is_ca": is_ca,
        "dns_names": names,
        "key": _key_from_cert(cert),
        "signature": {"oid": sig_oid, "name": sig_name},
        "sha256": hashlib.sha256(der).hexdigest(),
        "key_sha256": spki,  # the public key alone: the same key under a renewed certificate keeps this value
    }
