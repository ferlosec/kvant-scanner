"""Identity provider keys: OIDC discovery, JWKS and SAML metadata.

For every HTTPS endpoint on the paths in data/discovery.yaml (identity.paths) KVANT
sends one GET for the OIDC discovery document. When it names a jwks_uri on an
in-scope host, one more GET reads the keys. A URL target is fetched once and read
as JWKS, OIDC discovery or SAML metadata, whichever it is. Redirects are not
followed. Responses are capped in size and parsed without executing anything
(JSON, and XML through defusedxml).
"""

from __future__ import annotations

import base64
import json
from typing import Any
from urllib.parse import urlsplit

from kvant import datastore
from kvant.classify import analyse
from kvant.findings import from_name
from kvant.model import INFORMATIONAL, Context, Evidence, Finding

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
ALG = "urn:oasis:names:tc:SAML:metadata:algsupport"


def _cfg() -> dict[str, Any]:
    return datastore.load("discovery.yaml")["identity"]


async def fetch(url: str, timeout: float, verify: Any = True) -> tuple[int, str, bytes]:
    import httpx

    cap = int(_cfg()["max_bytes"]["value"])
    async with httpx.AsyncClient(verify=verify, timeout=timeout, follow_redirects=False,
                                 headers={"User-Agent": "kvant-scanner", "Accept": "application/json, application/xml"}) \
            as client:
        async with client.stream("GET", url) as r:
            body = b""
            async for chunk in r.aiter_bytes():
                body += chunk
                if len(body) > cap:
                    raise ValueError(f"response larger than {cap} bytes")
            return r.status_code, r.headers.get("content-type", ""), body


def jwk_keys(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Each key: kid, kty, alg, use, curve or size, and the classifier name."""
    m = datastore.load("kms.yaml")["jwk"]
    out = []
    for k in (doc.get("keys") or [])[:200]:
        if not isinstance(k, dict):
            continue
        kty = str(k.get("kty", ""))
        info: dict[str, Any] = {"kid": str(k.get("kid", ""))[:100], "kty": kty, "alg": str(k.get("alg", "")),
                                "use": str(k.get("use", ""))}
        if kty == "RSA" and isinstance(k.get("n"), str):
            n = base64.urlsafe_b64decode(k["n"] + "=" * (-len(k["n"]) % 4))
            info["bits"] = int.from_bytes(n, "big").bit_length()
        if k.get("crv"):
            info["crv"] = str(k["crv"])
        spec = m.get(kty)
        if spec:
            try:
                info["algorithm"] = spec["algorithm"].format(bits=info.get("bits", ""), crv=info.get("crv", ""),
                                                             alg=info.get("alg", ""))
            except (KeyError, IndexError):
                info["algorithm"] = kty
            info["role"] = spec["role"]
        if isinstance(k.get("x5c"), list) and k["x5c"]:
            info["x5c"] = len(k["x5c"])
        out.append(info)
    return out


def saml_metadata(xml: bytes) -> dict[str, Any]:
    from defusedxml import ElementTree

    root = ElementTree.fromstring(xml)
    certs, sigs, digests = [], [], []
    for kd in root.iter(f"{{{MD}}}KeyDescriptor"):
        use = kd.get("use", "signing and encryption")
        for c in kd.iter(f"{{{DS}}}X509Certificate"):
            try:
                der = base64.b64decode("".join((c.text or "").split()))
            except ValueError:
                continue
            certs.append((use, der))
    for e in root.iter(f"{{{ALG}}}SigningMethod"):
        sigs.append(e.get("Algorithm", ""))
    for e in root.iter(f"{{{ALG}}}DigestMethod"):
        digests.append(e.get("Algorithm", ""))
    return {"entity": root.get("entityID", ""), "certificates": certs[:20], "signing_methods": sigs[:40],
            "digest_methods": digests[:40]}


def _uri_name(uri: str) -> str:
    """xmldsig algorithm URI -> name the classifier reads (rsa-sha256, ecdsa-sha384, ...)."""
    name = uri.rsplit("#", 1)[-1] if "#" in uri else uri.rsplit("/", 1)[-1]
    return name.removeprefix("eddsa-")


def findings_for(asset_id: str, location: str, kind: str, doc: Any, ctx: Context) -> list[Finding]:
    out: list[Finding] = []
    algs = datastore.load("kms.yaml")["jose_algs"]
    if kind == "jwks":
        for k in jwk_keys(doc):
            name = k.get("algorithm") or k.get("kty")
            ev = [Evidence(kind="identity", location=location, data=k,
                           excerpt=f"JWK kid={k['kid']} kty={k['kty']} alg={k['alg'] or '-'} "
                                   f"{k.get('crv') or (str(k.get('bits')) + ' bits' if k.get('bits') else '')}")]
            out.append(from_name(asset_id, f"JWKS key {name} (kid {k['kid'][:40] or 'none'})", "authentication", name,
                                 k.get("role", "signature"), ev, ctx, agility="config"))
    elif kind == "oidc":
        for field in ("id_token_signing_alg_values_supported", "userinfo_signing_alg_values_supported",
                      "request_object_signing_alg_values_supported", "token_endpoint_auth_signing_alg_values_supported"):
            for a in (doc.get(field) or [])[:30]:
                spec = algs.get(str(a))
                name = spec["algorithm"] if spec else str(a)
                ev = [Evidence(kind="identity", location=location, data={field: doc.get(field)},
                               excerpt=f"{field}: {a}")]
                f = from_name(asset_id, f"OIDC {field.split('_values')[0].replace('_', ' ')} {a}", "authentication",
                              name, spec["role"] if spec else "signature", ev, ctx, agility="config")
                if str(a) == "none":
                    f.classification.verdict = "weak"
                    f.classification.reason = "Unsigned tokens (alg none) are accepted by this issuer's metadata."
                f.status = INFORMATIONAL if field != "id_token_signing_alg_values_supported" else f.status
                out.append(f)
    elif kind == "saml":
        from kvant.net.findings import certificate_findings

        for i, (use, der) in enumerate(doc["certificates"]):
            fs = certificate_findings(asset_id, f"{location} KeyDescriptor[{i}] {use}", [der], "SAML metadata", ctx,
                                      kind="identity", public_tls=False)
            out.extend(fs)
        for uri in doc["signing_methods"]:
            name = _uri_name(uri)
            ev = [Evidence(kind="identity", location=location, data={"SigningMethod": uri}, excerpt=uri)]
            f = from_name(asset_id, f"SAML signing method {name}", "authentication", name, "signature", ev, ctx,
                          agility="config")
            f.status = INFORMATIONAL
            out.append(f)
    return out


def sniff(body: bytes, content_type: str) -> tuple[str, Any]:
    """('jwks'|'oidc'|'saml'|'', parsed document)."""
    text = body.lstrip()
    if text[:1] in (b"{", b"["):
        try:
            doc = json.loads(body)
        except ValueError:
            return "", None
        if isinstance(doc, dict) and isinstance(doc.get("keys"), list):
            return "jwks", doc
        if isinstance(doc, dict) and ("jwks_uri" in doc or "issuer" in doc):
            return "oidc", doc
        return "", None
    if text[:1] == b"<" and (b"EntityDescriptor" in body[:4096] or b"EntitiesDescriptor" in body[:4096]):
        return "saml", saml_metadata(body)
    return "", None


def same_scope(url: str, allowed) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return bool(host) and allowed(host)


def classify_name(name: str, role: str) -> str:
    return analyse(name, role).verdict
