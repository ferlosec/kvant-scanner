import json

import pytest

from kvant import catalogue, datastore, gate, history
from kvant.output import bundle, cbom, report, sarif, tabular
from kvant.pipeline import Options, run


@pytest.fixture(scope="module")
def result():
    from pathlib import Path

    return run(Options(targets=[str(Path(__file__).parent / "fixtures")]))


def test_scores_have_calculations(result):
    org = result.summary["overall"]
    assert 0 <= org["score"] <= 750 and org["max"] == 750 and org["calculation"]
    for a in result.assets:
        if a.score.get("score") is not None:
            assert a.score["calculation"]
            for d in a.score["dimensions"].values():
                assert d["calculation"]


def test_standards_and_deadlines(result):
    assert result.deadlines
    ids = {d["standard"] for d in result.deadlines}
    assert "asd-ism" in ids and "nist-ir-8547" in ids


def test_catalogue_ids_and_why(result):
    ids = set(catalogue.entries())
    for f in result.findings:
        assert f.rule_id in ids, f.title
        assert f.why
    assert not hasattr(result, "plan")


def test_findings_describe_and_do_not_advise():
    doc = datastore.load("findings.yaml")["findings"]
    for rid, e in doc.items():
        assert set(e) <= {"title", "means", "why", "source", "example"}, rid
        text = (e["means"] + " " + e["why"]).lower()
        for word in ("upgrade", "should ", "recommend", "configure", "enable ", "disable "):
            assert word not in text, (rid, word)


def test_grades_and_severities_from_data(result):
    from kvant import view
    from kvant.model import Classification, Finding

    sc = datastore.load("scoring.yaml")
    for g, e in sc["grades"].items():
        assert view.grade(e["min"]) == g
    assert view.grade(None) == "-"

    def f(verdict, tier="negotiated", status="counted"):
        return Finding(asset_id="a", title="t", dimension="key_exchange", evidence=[], tier=tier, status=status,
                       classification=Classification(algorithm="x", verdict=verdict, reason="", rule=""))

    assert view.severity(f("weak")) == "high" and view.severity(f("weak", "offered")) == "medium"
    assert view.severity(f("vulnerable")) == "medium" and view.severity(f("vulnerable", "offered")) == "low"
    assert view.severity(f("hybrid")) == "pass" and view.severity(f("safe")) == "pass"
    assert view.severity(f("unknown")) == "info" and view.severity(f("weak", status="informational")) == "info"


def test_no_fix_text_in_outputs(result):
    page = report.html(result)
    assert page.index(">Summary<") < page.index(">Services<") and "What to do" not in page and "To do" not in page
    assert "recommendation" not in tabular.findings_csv(result).splitlines()[0]
    assert "What to do" not in catalogue.explain(next(f.rule_id for f in result.findings if f.rule_id))
    assert "recommendation" not in result.to_json()


def test_cbom_valid(result):
    bom = cbom.build(result)
    assert bom["specVersion"] == "1.6"
    try:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        from cyclonedx.validation.xml import XmlValidator
    except ImportError:
        pytest.skip("cyclonedx-python-lib not installed")
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(bom)) is None
    assert XmlValidator(SchemaVersion.V1_6).validate_str(cbom.to_xml(bom)) is None


def test_sarif(result):
    s = sarif.build(result)
    assert s["version"] == "2.1.0" and s["runs"][0]["results"]
    r0 = s["runs"][0]["results"][0]
    assert r0["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def _sarif_location(tmp_path, asset_type, root, location, monkeypatch):
    from kvant.model import Asset, Classification, Evidence, Finding, ScanResult

    monkeypatch.chdir(tmp_path)
    asset = Asset(id=f"path:{root}", type=asset_type, name=root.name, source="test", tags={"root": str(root)})
    finding = Finding(asset_id=asset.id, title="t", dimension="key_exchange",
                      evidence=[Evidence(kind="file", location=location)],
                      classification=Classification(algorithm="RSA-1024", verdict="weak", reason="r", rule="t"))
    s = sarif.build(ScanResult(tool_version="t", started="2026-12-22T00:00:00+00:00", assets=[asset], findings=[finding]))
    return s["runs"][0]["results"][0]["locations"][0]["physicalLocation"]


def test_sarif_keeps_spaces_and_line_in_a_path(monkeypatch, tmp_path):
    loc = _sarif_location(tmp_path, "repository", tmp_path / "sp", "my file.py:3", monkeypatch)
    assert loc["artifactLocation"]["uri"] == "sp/my file.py"
    assert loc["region"]["startLine"] == 3


def test_sarif_single_file_scan_does_not_repeat_the_file_name(monkeypatch, tmp_path):
    target = tmp_path / "code" / "a.py"
    loc = _sarif_location(tmp_path, "file", target, "a.py:3", monkeypatch)
    assert loc["artifactLocation"]["uri"] == "code/a.py"
    assert loc["region"]["startLine"] == 3


def test_reports(result):
    h = report.html(result, org_name="<b>Org</b>")
    assert "<script" not in h and "&lt;b&gt;Org" in h


def test_csv_injection_guard(result):
    result.findings[0].title = "=HYPERLINK(1)"
    assert "'=HYPERLINK" in tabular.findings_csv(result)


def test_bundle_roundtrip(tmp_path):
    f = tmp_path / "a.json"
    f.write_text("{}")
    blob = bundle.seal([f], "correct horse battery")
    out = bundle.open_bundle(blob, "correct horse battery", tmp_path / "o")
    assert out[0].read_text() == "{}"
    with pytest.raises(Exception):
        bundle.open_bundle(blob, "wrong passphrase!!", tmp_path / "p")


def test_history_diff_gate(result):
    sid = history.save(result, "t")
    old = history.get(sid)
    d = history.diff(old, result)
    assert not d["new"] and not d["regressed"]
    ok, reasons = gate.evaluate(result, gate.Rules(fail_on=["high"]))
    assert not ok and reasons
    ok, _ = gate.evaluate(result, gate.Rules(fail_on=["high"], new_only=True), d)
    assert ok


def _f(asset_id, dim, alg, role, tier="negotiated"):
    from kvant.findings import from_name

    f = from_name(asset_id, f"{alg} {tier}", dim, alg, role, [])
    f.tier = tier
    return f


def _scored(a, fs):
    """One asset scored the way a scan scores it: standards mapped, then the score."""
    from kvant import catalogue, scoring, standards
    from kvant.model import ScanResult

    r = ScanResult(tool_version="t", started="2026-12-22T00:00:00+00:00", assets=[a], findings=fs)
    standards.apply(r)
    catalogue.apply(r)
    scoring.apply(r)
    return r


def _endpoint(name, *fs):
    from kvant.model import Asset

    a = Asset(id=f"tls://{name}:443", type="tls-endpoint", name=f"{name}:443", source="test", exposure="internet")
    return a, [_f(a.id, *x) for x in fs]


BASE = (("protocol_hygiene", "TLSv1.3", "protocol"), ("symmetric_hash", "AES_256_GCM_SHA384", "cipher"),
        ("authentication", "RSA-2048", "signature"))


def test_score_is_the_mean_of_standard_scores():
    from kvant import scoring

    a, fs = _endpoint("x", ("key_exchange", "x25519", "kex"), *BASE)
    r = _scored(a, fs)
    s = a.score
    assert s["max"] == scoring.top() == 750 and 0 < s["score"] < 750
    assert s["score"] == round(sum(d["score"] for d in s["standards"].values()) / len(s["standards"]))
    assert "uncapped" not in s and "cap" not in s and s["calculation"]
    for x in s["requirements"]:
        assert 0 < x["weight"] <= 1 and 0 <= x["met"] <= 1 and x["weight_calculation"], x["id"]
    assert s["met"] == sum(1 for x in s["requirements"] if x["met"] >= 1) and s["total"] == len(s["requirements"])
    for d in [*s["dimensions"].values(), *s["standards"].values()]:
        assert 0 <= d["score"] <= 750 and d["met"] <= d["total"] and d["calculation"]
    o = r.summary["overall"]
    assert o["score"] == s["score"] and o["met"] == s["met"] and o["total"] == s["total"]
    assert r.summary["method"] == scoring.cfg()["scale"]["score"]["method"]


def test_pq_key_exchange_scores_above_classical():
    a, fs = _endpoint("c", ("key_exchange", "x25519", "kex"), *BASE)
    b, gs = _endpoint("p", ("key_exchange", "X25519MLKEM768", "kex"), *BASE)
    _scored(a, fs)
    _scored(b, gs)
    assert b.score["score"] > a.score["score"]
    assert b.score["dimensions"]["key_exchange"]["score"] > a.score["dimensions"]["key_exchange"]["score"]


def test_legacy_offer_costs_less_than_what_current_clients_get():
    scores = {}
    for tier in ("none", "offered", "negotiated"):
        extra = () if tier == "none" else (("protocol_hygiene", "TLSv1.0", "protocol", tier),)
        a, fs = _endpoint(tier, ("key_exchange", "X25519MLKEM768", "kex"), *BASE, *extra)
        _scored(a, fs)
        scores[tier] = a.score["score"]
        assert a.score["critical"] == (1 if tier == "negotiated" else 0)
    assert scores["none"] > scores["offered"] > scores["negotiated"]


def test_requirement_weight_follows_action_and_date():
    from datetime import date

    from kvant import scoring

    c, day = scoring.cfg(), date(2026, 12, 22)
    w = lambda **r: scoring.requirement_weight(r, day, c)[0]  # noqa: E731
    assert w(action="disallowed", date="2023-12-31") == 1.0
    assert w(action="disallowed", date="2030-12-31") > w(action="disallowed", date="2033-12-31") >= 0.25
    assert w(action="disallowed", date="2060-01-01") == w(action="disallowed", date=None) == 0.25
    assert w(action="review", date="2023-12-31") == 0.5


def test_a_setting_is_not_an_algorithm():
    """A missing HSTS header is a counted finding, and it fails no requirement about broken algorithms."""
    from kvant.findings import check

    a, fs = _endpoint("h", ("key_exchange", "X25519MLKEM768", "kex"), *BASE)
    _scored(a, fs)
    before = a.score["score"]
    f = check(a.id, "hsts-missing", [])
    _scored(a, [*fs, f])
    assert f.status == "counted" and not f.standards and a.score["score"] == before


def test_a_finding_with_a_verdict_decides_the_asset_verdict():
    from kvant.model import Classification, Finding
    from kvant.scoring import asset_verdict

    def f(dim, verdict):
        return Finding(asset_id="a", title=dim, dimension=dim, evidence=[],
                       classification=Classification(algorithm="x", verdict=verdict, reason="", rule="t"))

    assert asset_verdict([f("key_exchange", "unknown"), f("certificate_chain", "vulnerable")]) == "vulnerable"
    assert asset_verdict([f("key_exchange", "vulnerable"), f("key_exchange", "unknown")]) == "vulnerable"
    assert asset_verdict([f("key_exchange", "unknown")]) == "unknown"


def test_domains():
    from kvant import scoring
    from kvant.model import Asset

    a = Asset(id="tls://www.example.com:443", type="tls-endpoint", name="www.example.com:443", source="test")
    assert scoring.domain_of(a, ["example.com"]) == "example.com"
    assert scoring.domain_of(a, []) == "example.com"
    b = Asset(id="tls://10.0.0.1:443", type="tls-endpoint", name="10.0.0.1:443", source="test")
    assert scoring.domain_of(b, []) == "addresses"


def test_hndl_levels():
    from kvant import risk
    from kvant.model import Asset

    a = Asset(id="tls://z:443", type="tls-endpoint", name="z:443", source="test", exposure="internet")
    f = _f(a.id, "key_exchange", "x25519", "kex")
    f.context.data_carrying = True
    asm = risk.assumptions()
    assert risk.hndl(a, [f], asm)["level"] == "high"
    a.data_class = "health"
    assert risk.hndl(a, [f], asm)["level"] == "critical"
    f.tier = "offered"
    assert risk.hndl(a, [f], asm)["level"] == "medium"
    assert risk.hndl(a, [], asm)["level"] == "none"


def test_explain_lists_standards():
    from kvant import catalogue

    text = catalogue.explain("kvant-tls-kx-classical")
    assert "Why it matters" in text and "NIST IR 8547" in text and "PCI DSS 12.3.3" in text
    assert catalogue.explain("KVANT-NOPE") is None


def test_the_scale_runs_from_nothing_met_to_everything_met():
    """Each profile lands in the grade that names it, and the ends of the scale are reachable."""
    from kvant import scoring

    pq_all = (("key_exchange", "MLKEM1024", "kex"), ("protocol_hygiene", "TLSv1.3", "protocol"),
              ("symmetric_hash", "AES_256_GCM_SHA384", "cipher"), ("authentication", "ML-DSA-87", "signature"))
    profiles = {
        "pq": pq_all,
        "pq_kex": (("key_exchange", "X25519MLKEM768", "kex"), *BASE),
        "classical": (("key_exchange", "x25519", "kex"), *BASE),
        "broken": (("key_exchange", "x25519", "kex"), ("protocol_hygiene", "TLSv1.0", "protocol"),
                   ("symmetric_hash", "DES-CBC3-SHA", "cipher"), ("authentication", "RSA-1024", "signature")),
    }
    got = {}
    for name, fs in profiles.items():
        a, f = _endpoint(name, *fs)
        _scored(a, f)
        got[name] = a.score
    s = {k: v["score"] for k, v in got.items()}
    assert s["pq"] == scoring.top() == 750 and got["pq"]["met"] == got["pq"]["total"], s
    assert s["pq"] > s["pq_kex"] > s["classical"] > s["broken"] >= 0, s
    grades = scoring.cfg()["grades"]
    grade = {k: next(g for g, e in sorted(grades.items(), key=lambda x: -x[1]["min"]) if v >= e["min"])
             for k, v in s.items()}
    assert grade["pq"] == "A" and grade["broken"] == "F", (s, grade)
    assert grade["pq_kex"] < grade["classical"] < grade["broken"], (s, grade)  # a better letter sorts first
    assert scoring.band(s["pq_kex"]) == "On track" and scoring.band(s["classical"]) == "At risk", s
    assert scoring.band(s["broken"]) == "Not ready", s


def test_a_parameter_rule_applies_only_where_the_algorithm_is_used():
    """ISM limits ML-KEM-768 to 2030. An asset without ML-KEM neither meets nor fails that rule, and a
    combined group with ML-KEM-768 fails it once, not also as a traditional algorithm."""
    a, fs = _endpoint("c", ("key_exchange", "x25519", "kex"), *BASE)
    b, gs = _endpoint("p", ("key_exchange", "X25519MLKEM768", "kex"), *BASE)
    _scored(a, fs)
    _scored(b, gs)
    classical = {x["id"]: x for x in a.score["requirements"]}
    combined = {x["id"]: x for x in b.score["requirements"]}
    assert "ism-mlkem768-2030" not in classical and "ism-mldsa65-2030" not in classical
    assert combined["ism-mlkem768-2030"]["met"] == 0 and "ism-mldsa65-2030" not in combined
    kx = [f for f in gs if f.dimension == "key_exchange"][0]
    assert [s["requirement"] for s in kx.standards if s["standard"] == "asd-ism"] == ["ism-mlkem768-2030"]


def test_a_classical_address_behind_a_pq_name_counts_as_key_exchange():
    from kvant.net.findings import classical_backends

    mixed = [{"address": "192.0.2.1", "result": "accepted", "group": "X25519MLKEM768", "pq": True},
             {"address": "192.0.2.2", "result": "accepted", "group": "x25519", "pq": False}]
    got = classical_backends("tls://m:443", mixed)
    assert len(got) == 1 and got[0].dimension == "key_exchange" and got[0].verdict == "vulnerable"
    assert got[0].tier != "offered" and "1 of 2 addresses" in got[0].title
    assert classical_backends("tls://m:443", [dict(b, pq=False, group="x25519") for b in mixed]) == []
    assert classical_backends("tls://m:443", [dict(b, pq=True, group="X25519MLKEM768") for b in mixed]) == []
