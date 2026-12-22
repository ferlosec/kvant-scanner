import pytest

from kvant.classify import analyse


@pytest.mark.parametrize("name,role,verdict", [
    ("X25519MLKEM768", "kex", "hybrid"),
    ("SecP384r1MLKEM1024", "kex", "hybrid"),
    ("MLKEM1024", "kex", "safe"),
    ("x25519", "kex", "vulnerable"),
    ("ffdhe2048", "kex", "vulnerable"),
    ("mlkem768x25519-sha256", "kex", "hybrid"),
    ("sntrup761x25519-sha512@openssh.com", "kex", "hybrid"),
    ("curve25519-sha256", "kex", "vulnerable"),
    ("diffie-hellman-group1-sha1", "kex", "weak"),
    ("sha1WithRSAEncryption", "signature", "weak"),
    ("sha256WithRSAEncryption", "signature", "vulnerable"),
    ("ssh-rsa", "signature", "weak"),
    ("rsa-sha2-256", "signature", "vulnerable"),
    ("RSA-1024", "signature", "weak"),
    ("ML-DSA-65", "signature", "safe"),
    ("AES-256-GCM", "cipher", "safe"),
    ("des-ede3-cbc", "cipher", "weak"),
    ("RC4", "cipher", "weak"),
    ("MD5", "hash", "weak"),
    ("SHA-256", "hash", "safe"),
    ("TLSv1.0", "protocol", "weak"),
    ("TLSv1.3", "protocol", "safe"),
])
def test_verdicts(name, role, verdict):
    assert analyse(name, role).verdict == verdict


def test_reason_and_sources():
    c = analyse("X25519MLKEM768", "kex").classification
    assert c.reason and c.sources and c.rule
