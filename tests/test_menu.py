from kvant import menu
from kvant.output import terminal


def _session(inputs, monkeypatch):
    it = iter(inputs)

    def fake(prompt):
        try:
            return next(it)
        except StopIteration:
            raise EOFError from None

    monkeypatch.setattr(menu, "read_line", fake)
    c = terminal.console(no_color=True)
    return menu.Session(c), c


def test_menu_quit_and_help(monkeypatch, capsys):
    s, _ = _session(["h", "x", "q"], monkeypatch)
    assert s.loop() == 0
    out = capsys.readouterr().out
    assert "[1] Check a website" in out and "[q] Quit" in out
    assert "kvant map example.com" in out
    assert "Choose 1, 2, 3, 4, u, w, h or q." in out


def test_menu_check_code(monkeypatch, capsys, tmp_path):
    (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'x').hexdigest()\n", encoding="utf-8")
    calls = []
    monkeypatch.setattr("kvant.cli.run_scan", lambda targets, c, **kw: calls.append((targets, kw)))
    s, _ = _session(["3", str(tmp_path), "2", "example.com", "", "q"], monkeypatch)
    assert s.loop() == 0
    assert calls[0][0] == [str(tmp_path)]
    assert calls[1] == (["example.com"], {"discover": True, "verbose": 0})


def test_menu_recent_empty(monkeypatch, capsys):
    s, _ = _session(["4", "q"], monkeypatch)
    assert s.loop() == 0
    assert "No recorded scans yet." in capsys.readouterr().out


def test_banner_lines():
    lines = [t.plain for t in terminal.banner_lines("0.1.0")]
    assert lines[2].endswith("Post-Quantum Cryptography Scanner")
    assert lines[3].endswith("Benjamin Ferlauto, v0.1.0")


def test_web_port_helpers():
    from kvant.web import app

    p = app.free_port()
    assert 8787 <= p < 8987
    assert app._probe(p) == ""


def test_unchecked_assets_listed_once(capsys):
    from kvant.model import Asset, ScanResult

    r = ScanResult(tool_version="0", started="2026-12-22T00:00:00+00:00", targets=["example.com"])
    a = Asset(id="dns://mail.example.com", type="domain", name="mail.example.com", source="dns")
    a.scan_status = "partial"
    a.scan_notes = ["mail.example.com:443 not reachable"]
    r.assets.append(a)
    terminal.summary(terminal.console(no_color=True), r)
    out = capsys.readouterr().out
    assert "UNKN" not in out
    assert out.count("mail.example.com:443 not reachable") == 1 and "Not probed" in out
