"""One design system: one strings file, one vocabulary, one colour meaning, a grounded summary."""

from __future__ import annotations

import ast
import io
import json
import re
from pathlib import Path

import pytest

from kvant import present, summary
from kvant import strings as S
from kvant.model import ScanResult
from kvant.output import report, terminal

SRC = Path(__file__).parent.parent / "src" / "kvant"
MIXED = "lab-mixed.kvant.test:24440"


@pytest.fixture()
def lab(fixtures) -> ScanResult:
    """A lab run: the mixed-backend profile and the PQ supported, not preferred profile."""
    return ScanResult.from_json((fixtures / "lab-result.json").read_text(encoding="utf-8"))


def _terminal(r: ScanResult, width: int = 100, **kw) -> str:
    c = terminal.console(no_color=True)
    c.file, c.width = io.StringIO(), width
    terminal.summary(c, r, **kw)
    return c.file.getvalue()


def _pages(r: ScanResult, tmp_path) -> dict[str, str]:
    from starlette.testclient import TestClient

    from kvant.web import app

    f = tmp_path / "r.json"
    f.write_text(r.to_json(), encoding="utf-8")
    app.State.token, app.State.result_file = None, str(f)
    try:
        c = TestClient(app.build_app())
        out = {}
        for path in ("/", "/risks", "/assets", "/map", "/deadlines", "/code", "/history", f"/asset?id=tls://{MIXED}",
                     "/explain?id=KVANT-TLS-KX-CLASSICAL"):
            resp = c.get(path)
            assert resp.status_code == 200, path
            out[path] = resp.text
        return out
    finally:
        app.State.result_file = None


def _visible(html: str) -> str:
    html = re.sub(r"<(style|script|svg)\b.*?</\1>", " ", html, flags=re.S)
    return re.sub(r"<[^>]+>", " ", html)


def test_vocabulary_is_the_only_wording(lab, tmp_path):
    texts = {"terminal": _terminal(lab, verbose=2), "report": _visible(report.html(lab))}
    texts.update({k: _visible(v) for k, v in _pages(lab, tmp_path).items()})
    for where, text in texts.items():
        for word in S.raw("banned"):
            assert not re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", text, re.I), (where, word)
        assert "\u2014" not in text, where
        assert not re.search(r"\[[i!+]\]", text), where


def test_colour_has_one_meaning():
    want = {"pq-required": "green", "pq-negotiated": "green", "pq-unused": "yellow", "classical-only": "red",
            "not-determined": "grey"}
    assert {k: S.colour("key_exchange", k) for k in want} == want
    assert [S.colour("severity", k) for k in ("high", "medium", "low", "info")] == ["red", "yellow", "grey", "grey"]
    assert S.colour("authentication", "mixed") == S.colour("authentication", "classical") == "yellow"
    dark = S.theme()["tokens"]["dark"]
    assert (dark["bg"], dark["green"], dark["yellow"], dark["red"], dark["grey"]) == (
        "#0A0A0A", "#3FB950", "#D29922", "#F85149", "#6E7681")


def test_terminal_sections_in_order_and_within_width(lab):
    out = _terminal(lab)
    assert max(len(x) for x in out.splitlines()) <= 100
    order = ["scan", "services", "not_probed", "clients", "readiness", "deadlines", "findings", "summary"]
    at = [out.index(S.t(f"sections.{k}")) for k in order]
    assert at == sorted(at)
    assert S.t("evidence.static_rsa") in out and S.t("evidence.static_rsa") not in _terminal(lab, brief=True)
    assert "127.0.0.1 PQ NEGOTIATED" in " ".join(out.split()) and "127.0.0.2 CLASSICAL ONLY" in " ".join(out.split())


def test_every_evidence_line_names_its_probe(lab):
    for a in lab.assets:
        if a.type != "tls-endpoint":
            continue
        fs = [f for f in lab.findings if f.asset_id == a.id]
        lines = present.evidence_lines(a, fs)
        assert [x["line"] for x in lines] == [x["line"] for x in a.details["evidence"]]
        assert lines and all(x["probe"] for x in lines), (a.name, [x for x in lines if not x["probe"]])
        ran = {p["id"].split(":")[0] for p in (a.details.get("tls") or {}).get("probes", [])}
        if ran:
            for x in lines:
                for pid in filter(None, (y.strip().split(":")[0] for y in x["probe"].split(","))):
                    assert pid in ran or pid in ("backends", "pq-on-request"), (a.name, x)


def test_verdict_is_the_worst_address(lab):
    s = next(x for x in present.services(lab) if x["name"] == MIXED)
    cells = next(g for g in s["evidence"] if g.get("cells"))["cells"]
    assert {c["address"]: c["verdict"]["label"] for c in cells} == {"127.0.0.1": "PQ NEGOTIATED",
                                                                   "127.0.0.2": "CLASSICAL ONLY"}
    assert s["verdict"]["label"] == "CLASSICAL ONLY" and s["verdict"]["colour"] == "red"


def test_summary_is_grounded(lab):
    out = summary.template(lab, summary.facts(lab))
    assert 1 <= len(out) <= 4 and len(" ".join(out).split()) <= S.raw("summary")["words"]
    text = " ".join(out)
    for want in ("127.0.0.1", "PQ NEGOTIATED", "127.0.0.2", "CLASSICAL ONLY", MIXED):
        assert want in text, want
    assert summary.checked(out, summary.brief(lab)) == out
    # a sentence with a number or a name the result does not hold is dropped before display
    made_up = ["PQ REQUIRED overall, readiness 97.", "Authentication is PQ on 9 of 9 services.",
               "vault.example.org gives clients classical key exchange.", out[0]]
    assert summary.checked(made_up, summary.brief(lab)) == [out[0]]
    assert "AI" not in text.split() and summary.sentences(lab)


def test_summary_from_a_model_is_checked(lab, monkeypatch):
    from kvant.ai import assist

    said = "CLASSICAL ONLY overall, readiness 62. Authentication is CLASSICAL on 4321 of 4321 services."
    monkeypatch.setattr(assist, "chat", lambda *a, **k: said)
    monkeypatch.setattr(assist, "allowed", lambda *a, **k: True)
    lab.summary.pop("sentences", None)
    summary.build(lab, {"enabled": True, "model": "x", "endpoint": "http://127.0.0.1:1/v1"})
    got = summary.sentences(lab)
    assert got and all("4321" not in x for x in got)


def test_report_templates_take_every_word_from_the_strings_file():
    files = [SRC / "templates" / "report.html.j2", SRC / "templates" / "report_parts.html.j2"]
    for f in files:
        text = f.read_text(encoding="utf-8")
        for m in re.finditer(r'\b(placeholder|aria-label|title|alt)="([^"]*)"', text):
            assert not re.search(r"[A-Za-z]", re.sub(r"\{\{.*?\}\}|\{%.*?%\}", "", m.group(2))), (f.name, m.group(0))
        bare = re.sub(r"<style>.*?</style>", " ", text, flags=re.S)
        bare = re.sub(r"\{#.*?#\}|\{%.*?%\}|\{\{.*?\}\}", " ", bare, flags=re.S)
        bare = re.sub(r"<[^>]*>", " ", bare)
        assert not re.findall(r"[A-Za-z]{2,}", bare), (f.name, re.findall(r"[A-Za-z]{2,}[^<\n]*", bare)[:3])


def test_output_code_holds_no_wording():
    """A phrase in the code that draws the terminal or the report belongs in the strings file."""
    for rel in ("output/terminal.py", "output/report.py", "present.py", "summary.py", "gate.py"):
        tree = ast.parse((SRC / rel).read_text(encoding="utf-8"))
        docs = {id(n.body[0].value) for n in ast.walk(tree)
                if isinstance(n, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.body
                and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        for n in ast.walk(tree):
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs:
                assert not re.search(r"[A-Za-z]{3,} [a-z]{3,} [a-z]{2,}", n.value), (rel, n.lineno, n.value)


def test_strings_are_short_and_plain():
    def walk(node, path=""):
        if isinstance(node, dict):
            for k, v in node.items():
                yield from walk(v, f"{path}.{k}" if path else str(k))
        elif isinstance(node, str):
            yield path, node

    doc = S.raw()
    for key, text in walk({k: v for k, v in doc.items() if k not in ("meta", "banned")}):
        if key.startswith("summary.") or key == "notice":
            continue  # sentences held to the word budget, and the authorised-use notice
        assert "\u2014" not in text and not re.search(r"\b(etc\.|e\.g\.)", text), key
        assert not re.match(r"(This|Note that|Please|In order to)\b", text), key
        for word in ("comprehensive", "powerful", "robust", "seamless", "modern", "intelligent", "smart", "easy",
                     "simply", "successfully"):
            assert word not in text.lower().split(), (key, word)
        assert len(text) <= 90, (key, len(text))


def test_findings_carry_no_fix_text(lab):
    from kvant import datastore

    for rid, e in datastore.load("findings.yaml")["findings"].items():
        assert set(e) <= {"title", "means", "why", "source", "example"}, rid
    d = json.loads(lab.to_json())
    assert all("recommendation" not in f for f in d["findings"])
    for x in present.findings(lab, info=True):
        assert x["seen"] and x["why"] and "\n" not in x["seen"] + x["why"], x["id"]


def test_not_probed_says_how_to_enable(lab):
    lab.assets[0].scan_notes = []
    for line in present.not_probed(lab):
        assert "_" not in line and not re.search(r"\b[a-z]+_[a-z_]+\b", line), line
    assert "--third-party" in S.t("not_probed.third_party", name="x")


def test_mark_is_one_flat_path():
    root = SRC.parent.parent
    for name in ("mark.svg", "mark-light.svg", "favicon.svg"):
        svg = (root / "assets" / name).read_text(encoding="utf-8")
        assert svg.count("<path") == 1 and 'stroke-width="2"' in svg and 'viewBox="0 0 24 24"' in svg, name
        for banned in ("gradient", "filter", "circle", "shadow"):
            assert banned not in svg.lower(), (name, banned)
    for name, size in (("social-preview.png", (1280, 640)), ("social-preview-github.png", (1200, 630))):
        head = (root / "assets" / name).read_bytes()[:24]
        assert (int.from_bytes(head[16:20], "big"), int.from_bytes(head[20:24], "big")) == size
    assert (root / "assets" / "favicon.ico").read_bytes()[:4] == b"\x00\x00\x01\x00"
