import json
import os
import sys

import pytest

from kvant.artefacts import deps, keys
from kvant.code import engine as code
from kvant.configscan import engine as configscan
from kvant.model import Asset


def A(tmp="x"):
    return Asset(id=f"path:{tmp}", type="repository", name=tmp, source="test")


def test_code_scan(fixtures):
    res = code.scan(fixtures / "repo", A())
    titles = {(f.verdict, f.classification.algorithm.split(" ")[0], f.status) for f in res.findings}
    assert ("weak", "RSA-1024", "counted") in titles
    assert any(f.verdict == "weak" and "MD5" in f.classification.algorithm for f in res.findings)
    assert any(f.status == "informational" for f in res.findings)  # tests/ and vendor/
    traced = [f for f in res.findings if f.evidence[0].data.get("trace")]
    assert traced, "constant tracing produced no trace"
    for f in res.findings:
        assert f.evidence and f.evidence[0].location and f.classification.reason


def test_config_scan(fixtures):
    fs, n = configscan.scan(fixtures / "configs", A())
    assert n > 0 and fs
    assert all(f.evidence[0].kind == "config" for f in fs)


def test_deps(fixtures):
    fs, dl = deps.scan(fixtures / "locks", A())
    by = {f.evidence[0].data["name"]: f.verdict for f in fs}
    assert by["cryptography"] == "vulnerable"  # 41.0.7 predates PQ support
    assert by["@noble/post-quantum"] == "safe"
    assert any(d.name == "go" and d.version == "1.22" for d in dl)


def test_version_compare():
    assert deps.at_least("3.5.1", "3.5.0") is True
    assert deps.at_least("3.4.9", "3.5.0") is False
    assert deps.at_least("2.11.30", ["3.4.2", "2.11.26"]) is True
    assert deps.at_least("latest", "1.0") is None


def test_keys_never_store_material(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    k = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())
    (tmp_path / "server.key").write_bytes(pem)
    e = ec.generate_private_key(ec.SECP256R1())
    (tmp_path / "id_ecdsa.pub").write_text("ecdsa-sha2-nistp256 " + e.public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode().split()[1] + " me@host\n")
    fs = keys.scan(tmp_path, A(str(tmp_path)))
    algs = {f.classification.algorithm for f in fs}
    assert any("RSA-1024" in a for a in algs)
    assert any("P-256" in a for a in algs)
    blob = json.dumps([f.__dict__ for f in fs], default=str)
    body = b"".join(pem.splitlines()[1:-1]).decode()
    assert body[:40] not in blob
    assert "PRIVATE KEY-----" not in blob


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="ELF test binary")
def test_binary_analysis():
    from kvant.artefacts import binaries

    data = open(os.path.realpath(sys.executable), "rb").read()
    info = binaries.analyse(data)
    assert info["format"] == "elf"
