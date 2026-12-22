"""TLS 1.3 engine, probe staging, QUIC keys, SSH exchange, ECH, imports and validation."""

import asyncio
import base64
import datetime
import ssl
import struct
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

from kvant.net import ech, handshake, keyshare, quic, ssh, validate
from kvant.net.tls import Endpoint, Prober
from kvant.ratelimit import Limiter


def _ca_and_leaf(tmp_path, san="localhost"):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kvant test root")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, san)]))
            .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    ca_pem = tmp_path / "ca.pem"
    ca_pem.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    chain = tmp_path / "chain.pem"
    chain.write_bytes(leaf.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(serialization.Encoding.PEM))
    kp = tmp_path / "key.pem"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    return ca_pem, chain, kp, [leaf.public_bytes(serialization.Encoding.DER), ca.public_bytes(serialization.Encoding.DER)]


def _server(chain, key, curve="prime256v1"):
    import socket

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(chain, key)
    ctx.set_ecdh_curve(curve)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            conn.settimeout(3)
            try:
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=loop, daemon=True).start()
    return srv, srv.getsockname()[1]


def test_quic_initial_keys_rfc9001():
    # RFC 9001 Appendix A.1
    ck, sk = quic.initial_keys(bytes.fromhex("8394c8f03e515708"), bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"))
    assert ck.key.hex() == "1f369613dd76d5467730efcbe3b1a22d"
    assert ck.iv.hex() == "fa044b2f42a3fd3b46fb255c"
    assert ck.hp.hex() == "9f50449e04a0e810283a1e9933adedd2"
    assert sk.key.hex() == "cf3a5331653c364c88f0f379b6067e37"
    assert sk.iv.hex() == "0ac1493ca1905853b0bba03e"
    assert sk.hp.hex() == "c206b8d9b9f0f37644430b490eeaa314"


def test_tls13_key_schedule_rfc8448():
    import hashlib
    import hmac

    early = hmac.new(bytes(32), bytes(32), "sha256").digest()
    assert early.hex() == "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
    derived = handshake.expand_label("sha256", early, "derived", hashlib.sha256(b"").digest(), 32)
    assert derived.hex() == "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"


@pytest.mark.parametrize("group,layout", [("X25519MLKEM768", ["mlkem768", "x25519"]),
                                          ("SecP256r1MLKEM768", ["secp256r1", "mlkem768"]),
                                          ("SecP384r1MLKEM1024", ["secp384r1", "mlkem1024"])])
def test_hybrid_share_round_trip(group, layout):
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

    ks = keyshare.make(group, 0, layout)
    assert ks.completable
    server_parts, expect = b"", b""
    i = 0
    for p in ks.parts:
        n = len(p.public)
        pub = ks.public[i:i + n]
        i += n
        if p.kind.startswith("mlkem"):
            cls = mlkem.MLKEM768PublicKey if p.kind == "mlkem768" else mlkem.MLKEM1024PublicKey
            ss, ct = cls.from_public_bytes(pub).encapsulate()
            server_parts += ct
            expect += ss
        elif p.kind == "x25519":
            k = x25519.X25519PrivateKey.generate()
            server_parts += k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
            expect += k.exchange(x25519.X25519PublicKey.from_public_bytes(pub))
        else:
            curve = getattr(ec, keyshare.CURVES[p.kind])()
            k = ec.generate_private_key(curve)
            server_parts += k.public_key().public_bytes(serialization.Encoding.X962,
                                                        serialization.PublicFormat.UncompressedPoint)
            expect += k.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(curve, pub))
    assert ks.shared_secret(server_parts) == expect


def test_probe_completes_after_retry_and_classifies(tmp_path):
    ca, chain, key, _ = _ca_and_leaf(tmp_path)
    srv, port = _server(str(chain), str(key))
    try:
        rep = asyncio.run(Prober(Limiter(50, 100, 8, 4), timeout=3).probe(Endpoint("localhost", port, "127.0.0.1")))
    finally:
        srv.close()
    m = rep.probe("modern")
    assert m.result == "accepted" and m.finished_verified and m.strength == "completed-handshake"
    assert m.group == "secp256r1" and m.hrr_group == "secp256r1"
    assert m.certificate_verify.get("verified") is True
    assert rep.kx["status"] == "classical-only"
    assert rep.kx["fallback"]["result"] == "accepted"
    assert all(s["result"] == "rejected" for g, s in rep.kx["supported"].items() if "MLKEM" in g)
    assert rep.probe("classical-13").result == "accepted"
    assert rep.probe("rsa-kex").result == "rejected" and rep.probe("rsa-kex").derived_from
    assert len(rep.certificates) == 2 and "TLS 1.3" in rep.chain_source
    assert rep.handshakes <= 11
    names = {c["client"]: c for c in rep.clients}
    assert names["chrome"]["group"] == "secp256r1" and names["chrome"]["hrr"] is True
    v = validate.check("localhost", rep.certificates, str(ca))
    assert v["result"] == "valid" and v["pki"] == "private"
    assert validate.check("localhost", rep.certificates)["result"] == "invalid"


def test_unanswered_probe_is_inconclusive():
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)
    port = s.getsockname()[1]
    stop = threading.Event()

    def sink():
        conns = []
        while not stop.is_set():
            try:
                s.settimeout(0.2)
                c, _ = s.accept()
                conns.append(c)  # accept and never answer
            except OSError:
                continue

    threading.Thread(target=sink, daemon=True).start()
    try:
        rep = asyncio.run(Prober(Limiter(50, 100, 8, 4), timeout=0.5, retries=0)
                          .probe(Endpoint("127.0.0.1", port, "127.0.0.1")))
    finally:
        stop.set()
        s.close()
    assert rep.probe("modern").result == "inconclusive"
    assert rep.kx["status"] == "inconclusive"
    assert all(s["result"] != "rejected" for s in rep.kx["supported"].values())


def test_ssh_host_key_signature_verifies():
    k = ed25519.Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ks = ssh._s(b"ssh-ed25519") + ssh._s(pub)
    h = b"\x01" * 32
    sig = ssh._s(b"ssh-ed25519") + ssh._s(k.sign(h))
    assert ssh._verify_hostkey(ks, sig, h)[0] is True
    assert ssh._verify_hostkey(ks, sig, b"\x02" * 32)[0] is False


def _echconfig(kem: int, name: bytes) -> bytes:
    contents = bytes([7]) + struct.pack(">H", kem) + struct.pack(">H", 32) + bytes(32)
    contents += struct.pack(">H", 4) + struct.pack(">HH", 1, 1) + bytes([0]) + bytes([len(name)]) + name
    contents += struct.pack(">H", 0)
    return struct.pack(">HH", 0xFE0D, len(contents)) + contents


def test_ech_config_kem():
    body = _echconfig(0x0020, b"public.example") + _echconfig(0x647A, b"public.example")
    cfgs = ech.parse(base64.b64encode(struct.pack(">H", len(body)) + body).decode())
    assert [c["algorithm"] for c in cfgs] == ["X25519", "ML-KEM-768 X25519"]
    assert cfgs[0]["public_name"] == "public.example"


def test_nmap_and_masscan_xml(tmp_path):
    from kvant.discovery import scanxml

    p = tmp_path / "scan.xml"
    p.write_text("""<?xml version="1.0"?><nmaprun scanner="nmap">
<host><address addr="192.0.2.10" addrtype="ipv4"/><hostnames><hostname name="www.example.test"/></hostnames>
<ports><port protocol="tcp" portid="443"><state state="open"/></port>
<port protocol="tcp" portid="80"><state state="closed"/></port></ports></host>
<host><address addr="2001:db8::1" addrtype="ipv6"/><ports><port protocol="tcp" portid="22"><state state="open"/></port></ports></host>
</nmaprun>""")
    assert scanxml.is_scan_xml(str(p))
    assert scanxml.targets(str(p)) == ["www.example.test:443", "[2001:db8::1]:22"]
    bad = tmp_path / "bomb.xml"
    bad.write_text('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>')
    with pytest.raises(Exception):  # noqa: B017 - defusedxml refuses entity declarations
        scanxml.targets(str(bad))


def test_client_profiles_and_probes_have_sources():
    from kvant import datastore

    assert datastore.validate("clients.yaml") == []
    assert datastore.validate("probes.yaml") == []
    tls = datastore.load("clients.yaml")["tls"]
    for cid in ("chrome", "firefox", "safari", "edge", "openssl", "go", "java", "dotnet-windows"):
        assert cid in tls
