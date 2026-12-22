"""Brokers, databases, DNSSEC, identity providers and cloud key inventories."""

import asyncio
import base64
import datetime
import json
import struct

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from kvant import identity
from kvant.cloud import kms
from kvant.model import Context
from kvant.net import plain


def _cert_der(key=None):
    key = key or ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "idp.example.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(7).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=10))
         .sign(key, hashes.SHA256()))
    return c.public_bytes(serialization.Encoding.DER), c


@pytest.mark.parametrize("proto,reply,result", [
    ("redis", b"+PONG\r\n", "plaintext"), ("redis", b"-NOAUTH Authentication required.\r\n", "plaintext"),
    ("redis", b"", "no-plaintext"), ("redis", b"\x15\x03\x01\x00\x02\x02\x28", "no-plaintext"),
    ("amqp", b"\x01\x00\x00\x00\x00\x01\x00", "plaintext"), ("amqp", b"AMQP\x00\x00\x09\x01", "plaintext"),
])
def test_plaintext_replies(proto, reply, result):
    assert plain.interpret(proto, reply, None)[0] == result


def test_kafka_and_mongodb_correlation():
    msg, cid = plain.greeting("kafka")
    assert struct.unpack(">h", msg[4:6])[0] == 18
    assert plain.interpret("kafka", struct.pack(">ii", 10, cid) + b"\x00" * 6, cid)[0] == "plaintext"
    assert plain.interpret("kafka", struct.pack(">ii", 10, cid + 1) + b"\x00" * 6, cid)[0] == "no-plaintext"
    msg, rid = plain.greeting("mongodb")
    assert struct.unpack("<i", msg[12:16])[0] == 2013 and b"hello" in msg
    assert plain.interpret("mongodb", struct.pack("<iiii", 16, 1, rid, 2013), rid)[0] == "plaintext"


@pytest.mark.parametrize("enc,expect", [(3, "required"), (0, "off"), (2, "not-supported")])
def test_mssql_prelogin(enc, expect):
    msg, _ = plain.greeting("mssql")
    assert msg[0] == 0x12 and struct.unpack(">H", msg[2:4])[0] == len(msg)
    body = struct.pack(">BHH", 0x00, 11, 6) + struct.pack(">BHH", 0x01, 17, 1) + b"\xff" + b"\x0f\x00\x07\xd0\x00\x00" + bytes([enc])
    reply = struct.pack(">BBHHBB", 0x04, 0x01, 8 + len(body), 0, 1, 0) + body
    res, e, _detail = plain.interpret("mssql", reply, None)
    assert e == expect and res == ("no-plaintext" if expect == "required" else "plaintext")


def test_plaintext_check_live():
    async def main():
        async def handle(r, w):
            await r.read(100)
            w.write(b"+PONG\r\n")
            await w.drain()
            w.close()

        srv = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        async with srv:
            return await plain.check("redis", "127.0.0.1", "127.0.0.1", port, 2)

    res = asyncio.run(main())
    assert res.result == "plaintext" and "PONG" in res.detail


def test_jwks_oidc_and_saml():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    n = k.public_key().public_numbers().n.to_bytes(256, "big")
    n64 = base64.urlsafe_b64encode(n).decode().rstrip("=")
    jwks = {"keys": [{"kty": "RSA", "kid": "a", "alg": "RS256", "use": "sig", "n": n64, "e": "AQAB"},
                     {"kty": "EC", "kid": "b", "crv": "P-256", "x": "", "y": ""},
                     {"kty": "AKP", "kid": "c", "alg": "ML-DSA-65", "pub": ""}]}
    kind, doc = identity.sniff(json.dumps(jwks).encode(), "application/json")
    assert kind == "jwks"
    ctx = Context(use="security")
    fs = identity.findings_for("idp:x", "https://idp/jwks", kind, doc, ctx)
    got = {f.title.split(" (")[0]: f.verdict for f in fs}
    assert got == {"JWKS key RSA-2048": "vulnerable", "JWKS key ECDSA P-256": "vulnerable", "JWKS key ML-DSA-65": "safe"}
    kind, doc = identity.sniff(json.dumps({"issuer": "https://idp", "jwks_uri": "https://idp/jwks",
                                           "id_token_signing_alg_values_supported": ["RS256", "none"]}).encode(), "")
    assert kind == "oidc"
    fs = identity.findings_for("idp:x", "https://idp/.well-known/openid-configuration", kind, doc, ctx)
    assert {f.verdict for f in fs} == {"vulnerable", "weak"}
    der, _ = _cert_der()
    xml = f"""<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
 xmlns:alg="urn:oasis:names:tc:SAML:metadata:algsupport" entityID="https://idp.example.test">
 <md:Extensions><alg:SigningMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/></md:Extensions>
 <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
 <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{base64.b64encode(der).decode()}</ds:X509Certificate>
 </ds:X509Data></ds:KeyInfo></md:KeyDescriptor></md:IDPSSODescriptor></md:EntityDescriptor>""".encode()
    kind, doc = identity.sniff(xml, "application/xml")
    assert kind == "saml" and doc["entity"] == "https://idp.example.test"
    fs = identity.findings_for("idp:y", "https://idp/metadata", kind, doc, ctx)
    assert any(f.title.startswith("Certificate key ECDSA P-256") for f in fs)
    assert any(f.title == "SAML signing method rsa-sha256" for f in fs)
    from kvant import catalogue

    assert catalogue.rule_for(fs[0], None) == "KVANT-IDP-KEY-CLASSICAL"


def _mock(routes):
    def handler(request: httpx.Request):
        for (method, prefix), body in routes.items():
            if request.method == method and str(request.url).startswith(prefix):
                return httpx.Response(200, json=body)
        return httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_cloud_inventories(monkeypatch):
    monkeypatch.setenv("KVANT_AZURE_TOKEN", "t")
    monkeypatch.setenv("KVANT_GCP_TOKEN", "t")
    monkeypatch.setenv("KVANT_VAULT_TOKEN", "t")
    monkeypatch.setenv("KVANT_VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("KVANT_K8S_API", "https://k8s.test")
    monkeypatch.setenv("KVANT_K8S_TOKEN", "t")
    n = base64.urlsafe_b64encode(b"\x80" + b"\x00" * 383).decode().rstrip("=")
    az = _mock({("GET", "https://kv1.vault.azure.net/keys?"): {"value": [{"kid": "https://kv1.vault.azure.net/keys/sig"}]},
                ("GET", "https://kv1.vault.azure.net/keys/sig"): {"key": {"kty": "RSA-HSM", "n": n}}})
    assets, fs = kms.azure("kv1", client=az)
    assert fs[0].classification.algorithm == "RSA-3072" and fs[0].verdict == "vulnerable"
    g = _mock({("GET", "https://cloudkms.googleapis.com/v1/projects/p/locations/l/keyRings/r/cryptoKeys"):
               {"cryptoKeys": [{"name": "projects/p/locations/l/keyRings/r/cryptoKeys/a", "purpose": "ASYMMETRIC_SIGN",
                                "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_65"}},
                               {"name": "projects/p/locations/l/keyRings/r/cryptoKeys/b", "purpose": "ENCRYPT_DECRYPT",
                                "versionTemplate": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}}]}})
    assets, fs = kms.gcp("projects/p/locations/l/keyRings/r", client=g)
    assert [f.verdict for f in fs] == ["safe", "safe"]
    v = _mock({("LIST", "https://vault.test/v1/transit/keys"): {"data": {"keys": ["k1", "k2"]}},
               ("GET", "https://vault.test/v1/transit/keys/k1"): {"data": {"type": "ecdsa-p256"}},
               ("GET", "https://vault.test/v1/transit/keys/k2"): {"data": {"type": "hybrid", "parameter_set": "65",
                                                                           "hybrid_key_type_ec": "ecdsa-p256"}}})
    assets, fs = kms.vault("transit", client=v)
    assert [f.verdict for f in fs] == ["vulnerable", "hybrid"]
    der, c = _cert_der()
    pem = c.public_bytes(serialization.Encoding.PEM)
    k = _mock({("GET", "https://k8s.test/api/v1/namespaces/default/secrets"):
               {"items": [{"metadata": {"namespace": "default", "name": "web"},
                           "data": {"tls.crt": base64.b64encode(pem).decode(), "tls.key": "c2VjcmV0"}}]},
               ("GET", "https://k8s.test/apis/cert-manager.io/v1/namespaces/default/certificates"):
               {"items": [{"metadata": {"namespace": "default", "name": "web"},
                           "spec": {"privateKey": {"algorithm": "ECDSA", "size": 384}}}]}})
    assets, fs = kms.k8s("default", client=k)
    titles = [f.title for f in fs]
    assert any(t.startswith("Certificate key ECDSA P-256") for t in titles)
    assert "cert-manager private key ECDSA P-384" in titles
    assert all("c2VjcmV0" not in json.dumps(f.evidence[0].data, default=str) for f in fs)


def test_dnssec_findings(monkeypatch):
    from kvant.discovery import dns as sdns
    from kvant.pipeline import Options, Scan

    async def fake(name, timeout=5.0):
        return [{"flags": 257, "role": "KSK", "algorithm": 13, "key_tag": 1, "key_bytes": 64},
                {"flags": 256, "role": "ZSK", "algorithm": 5, "key_tag": 2, "key_bytes": 260}], []

    monkeypatch.setattr(sdns, "dnskeys", fake)
    s = Scan(Options(targets=["example.test"]))
    from kvant.model import Asset

    dom = s.add_asset(Asset(id="dns:example.test", type="domain", name="example.test", source="t"))
    asyncio.run(s._dnssec(dom, "example.test"))
    got = {f.title: f.verdict for f in s.r.findings}
    assert got == {"DNSSEC RSASHA1 (algorithm 5)": "weak", "DNSSEC ECDSAP256SHA256 (algorithm 13)": "vulnerable"}
    from kvant import catalogue

    assert {catalogue.rule_for(f, dom) for f in s.r.findings} == {"KVANT-DNSSEC-BROKEN", "KVANT-DNSSEC-CLASSICAL"}
    assert dom.details["coverage"]["area"] == "dnssec"


def test_findings_doc_in_step():
    from pathlib import Path

    from kvant import catalogue

    assert (Path(__file__).parent.parent / "docs" / "findings.md").read_text() == catalogue.markdown()
