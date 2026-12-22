"""Certificate chain validation for TLS endpoints.

The chain the server sent is validated with the cryptography library's X.509 path
builder (RFC 5280 with the CA/Browser Forum server profile) against the Mozilla root
store shipped in certifi, and against --ca-file when given. A failure never stops the
audit: the chain is kept, every certificate is still classified, and the error is
reported. Keys the library cannot verify (ML-DSA, SLH-DSA, composites) give an error
that says so rather than a false "invalid".
"""

from __future__ import annotations

import functools
import ipaddress
from datetime import datetime, timezone
from typing import Any


@functools.cache
def _store(path: str):
    from cryptography import x509
    from cryptography.x509.verification import Store

    with open(path, "rb") as fh:
        certs = x509.load_pem_x509_certificates(fh.read())
    return Store(certs), len(certs)


def _public_path() -> str:
    """The root store file in certifi. Found beside the package without importing it when it is an
    ordinary install, since the import alone loads the archive and temporary-file libraries."""
    import importlib.util
    import os

    try:
        spec = importlib.util.find_spec("certifi")
        direct = os.path.join(os.path.dirname(spec.origin or ""), "cacert.pem") if spec else ""
    except (ImportError, ValueError):
        direct = ""
    if direct and os.path.isfile(direct):
        return direct
    import certifi

    return certifi.where()


def _verify(store, host: str, chain: list) -> tuple[bool, str, int]:
    from cryptography import x509
    from cryptography.x509.verification import PolicyBuilder, VerificationError

    try:
        ip = ipaddress.ip_address(host)
        subject = x509.IPAddress(ip)
    except ValueError:
        subject = x509.DNSName(host)
    verifier = PolicyBuilder().store(store).time(datetime.now(timezone.utc)).build_server_verifier(subject)
    try:
        built = verifier.verify(chain[0], chain[1:])
        return True, "", len(built)
    except VerificationError as e:
        msg = str(e).split(" (encountered processing", 1)[0]
        return False, msg.removeprefix("validation failed: ")[:300], 0
    except Exception as e:  # noqa: BLE001 - unsupported key types and malformed chains
        return False, f"{type(e).__name__}: {str(e)[:250]}", 0


def check(host: str, ders: list[bytes], ca_file: str = "") -> dict[str, Any]:
    """{"result": valid|invalid|not checked, "pki": public|private|unknown, "error", "store", ...}"""
    out: dict[str, Any] = {"result": "not checked", "pki": "unknown"}
    if not ders:
        out["error"] = "no certificate received"
        return out
    try:
        from cryptography import x509

        chain = [x509.load_der_x509_certificate(d) for d in ders[:10]]
    except Exception as e:  # noqa: BLE001
        out["error"] = f"chain not parsed: {type(e).__name__}"
        return out
    try:
        import certifi

        store, n = _store(_public_path())
        ok, err, depth = _verify(store, host, chain)
        out.update({"store": f"Mozilla roots via certifi {certifi.__version__} ({n} roots)"})
    except Exception as e:  # noqa: BLE001 - trust store missing or unreadable
        ok, err, depth = False, f"public trust store unavailable: {type(e).__name__}", 0
    if ok:
        out.update({"result": "valid", "pki": "public", "path_length": depth})
        return out
    out["public_error"] = err
    if ca_file:
        try:
            pstore, pn = _store(ca_file)
            pok, perr, pdepth = _verify(pstore, host, chain)
        except Exception as e:  # noqa: BLE001
            pok, perr, pdepth, pn = False, f"--ca-file not read: {type(e).__name__}", 0, 0
        out["private_store"] = f"{ca_file} ({pn} certificates)"
        if pok:
            out.update({"result": "valid", "pki": "private", "path_length": pdepth})
            return out
        out["private_error"] = perr
    out["result"] = "invalid"
    out["error"] = err
    last = chain[-1]
    out["pki"] = "private" if last.issuer == last.subject or "issuer" in err.lower() else "unknown"
    return out
