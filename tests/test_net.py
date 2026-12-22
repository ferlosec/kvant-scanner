"""Network probes against servers started by the tests on 127.0.0.1."""

import datetime
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from kvant.net import ike, tlswire
from kvant.pipeline import Options, run

HERE = Path(__file__).parent


def _cert(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=200))
            .sign(key, hashes.SHA256()))
    c, k = tmp_path / "c.pem", tmp_path / "k.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return c, k


def _tls_server(tmp_path):
    import socket

    c, k = _cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(c, k)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(64)
    port = srv.getsockname()[1]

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
    return srv, port


def test_tls_probe_local(tmp_path):
    srv, port = _tls_server(tmp_path)
    try:
        r = run(Options(targets=[f"127.0.0.1:{port}"]))
    finally:
        srv.close()
    a = r.assets[0]
    assert a.type == "tls-endpoint" and a.scan_status != "failed"
    kex = [f for f in r.findings if f.title.startswith("Key exchange") and "negotiated" in f.title]
    assert kex and kex[0].evidence[0].kind == "handshake"
    assert any(f.title.startswith("Certificate key ECDSA P-256") for f in r.findings)
    assert a.score.get("score") is not None and "calculation" in a.score


def test_ssh_probe_local():
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    p = subprocess.Popen([sys.executable, str(HERE / "fixtures" / "fake_ssh_server.py"), str(port)])
    try:
        time.sleep(1.0)
        r = run(Options(targets=[f"127.0.0.1:{port}"]))
    finally:
        p.terminate()
    a = r.assets[0]
    assert a.type == "ssh-endpoint"
    assert any(x["id"] == "openssh" and x["version"] == "8.2" for x in a.software)
    kex = next(f for f in r.findings if f.title.startswith("SSH key exchange"))
    assert kex.verdict == "vulnerable"
    assert any(f.verdict == "weak" and "ssh-rsa" in f.title for f in r.findings)


def test_hybrid_key_share_sizes():
    from kvant import registry

    for name, size in (("X25519MLKEM768", 1184 + 32), ("SecP256r1MLKEM768", 65 + 1184),
                       ("SecP384r1MLKEM1024", 97 + 1568), ("MLKEM768", 1184)):
        ks = tlswire.key_share_for(name, registry.group_code(name))
        assert ks is not None and len(ks) == size, name


def test_ike_packet():
    import struct

    pkt, spi = ike.build_sa_init(ike.MODERN, 31)
    assert pkt[:8] == spi and pkt[17] == 0x20 and pkt[18] == 34  # IKEv2, IKE_SA_INIT
    assert struct.unpack(">I", pkt[24:28])[0] == len(pkt)
    # responder answers INVALID_KE_PAYLOAD asking for group 19 (P-256)
    notify = struct.pack(">BBH", 0, 0, ike.N_INVALID_KE_PAYLOAD) + struct.pack(">H", 19)
    body = struct.pack(">BBH", 0, 0, 4 + len(notify)) + notify
    resp = spi + b"\x11" * 8 + struct.pack(">BBBBII", ike.PL_NOTIFY, 0x20, 34, 0x20, 0, 28 + len(body)) + body
    parsed = ike.parse_response(resp, spi)
    assert (ike.N_INVALID_KE_PAYLOAD, struct.pack(">H", 19)) in parsed.notify


def test_refuses_closed_port_quietly():
    import socket

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    r = run(Options(targets=[f"127.0.0.1:{port}"]))
    assert not r.assets
