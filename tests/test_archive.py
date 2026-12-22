import io
import tarfile

from kvant.artefacts.archive import extract_selected, safe_name


def test_safe_name():
    assert safe_name("a/b.txt") == "a/b.txt"
    assert safe_name("/etc/passwd") == "etc/passwd"
    assert safe_name("../../x") in (None, "x")
    assert safe_name("a/../../x") in (None, "x")
    assert safe_name("..") is None


def _tar(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data, kind in members:
            ti = tarfile.TarInfo(name)
            if kind == "sym":
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                t.addfile(ti)
            else:
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode="r")


def test_extract_blocks_traversal_and_links(tmp_path):
    t = _tar([("../evil.txt", b"x", "file"), ("ok/a.txt", b"hi", "file"), ("link", b"", "sym"),
              ("big.bin", b"0" * 2000, "file")])
    dest = tmp_path / "d"
    dest.mkdir()
    written = extract_selected(t, dest, lambda n: True, max_member=1000, max_total=10_000)
    assert not (tmp_path / "evil.txt").exists()
    assert (dest / "ok" / "a.txt").read_bytes() == b"hi"
    assert not (dest / "link").exists()
    assert "big.bin" not in written
