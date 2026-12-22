import json
import re

from kvant.cli import main


def test_data_check(capsys):
    assert main(["data", "check"]) == 0
    assert "data ok" in capsys.readouterr().out


def test_init_scope(tmp_path):
    p = tmp_path / "scope.yml"
    assert main(["init-scope", str(p)]) == 0
    from kvant.scope import Scope

    assert Scope.load(p).domains == ["example.com"]


def test_code_command(tmp_path, fixtures, capsys):
    out = tmp_path / "out"
    assert main(["code", "-q", str(fixtures / "repo"), "-f", "json", "-o", str(out)]) == 0
    assert json.loads((out / "kvant-result.json").read_text())["findings"]
    assert main(["code", "-q", str(tmp_path / "absent")]) == 1
    assert "not a folder or a git repository" in capsys.readouterr().err
    assert main(["code", "-q"]) == 1


def test_scan_path_outputs(tmp_path, fixtures):
    out = tmp_path / "out"
    rc = main(["-q", str(fixtures / "repo"), "-f", "json,cbom,sarif", "-o", str(out)])
    assert rc == 0
    r = json.loads((out / "kvant-result.json").read_text())
    assert r["findings"]
    import os
    import stat

    if os.name == "posix":
        assert stat.S_IMODE((out / "kvant-result.json").stat().st_mode) == 0o600


def test_ci_gate(tmp_path, fixtures):
    summary = tmp_path / "summary.md"
    rc = main(["ci", str(fixtures / "repo"), "--sarif", str(tmp_path / "s.sarif"), "--summary", str(summary)])
    assert rc == 2  # the fixture repo has HIGH findings
    text = summary.read_text()
    assert "**FAIL**" in text and "| SEVERITY | ID |" in text and "HIGH" in text
    rc = main(["ci", str(fixtures / "repo"), "--sarif", str(tmp_path / "s.sarif"), "--fail-on", "high,medium",
               "--max-findings", "1000"])
    assert rc == 0
    assert main(["ci", str(fixtures / "repo"), "--sarif", str(tmp_path / "s.sarif"), "--fail-on", "weak"]) == 1
    assert main(["ci", str(fixtures / "repo"), "--sarif", str(tmp_path / "s.sarif"), "--fail-on", "none",
                 "--fail-below", "745"]) == 2
    assert main(["ci", str(fixtures / "repo"), "--sarif", str(tmp_path / "s.sarif"), "--fail-on", "none",
                 "--require", "nonsense"]) == 1


def test_scan_gate_and_formats(tmp_path, fixtures):
    out = tmp_path / "out"
    repo = str(fixtures / "repo")
    assert main(["-q", repo, "-f", "json,jsonl,badge", "-o", str(out), "--fail-below", "0"]) == 0
    assert main(["-q", repo, "--no-history", "--require", "pq"]) == 2
    assert main(["-q", repo, "--no-history", "--fail-below", "750"]) == 2
    assert main(["-q", repo, "--no-history", "--baseline", str(out / "kvant-result.json")]) == 0
    assert main(["-q", repo, "--no-history", "--baseline", str(out / "missing.json")]) == 1
    lines = [json.loads(x) for x in (out / "kvant-result.jsonl").read_text().splitlines()]
    assert lines[0]["record"] == "scan" and {x["record"] for x in lines[1:]} == {"asset", "finding"}
    whole = json.loads((out / "kvant-result.json").read_text())
    assert sum(1 for x in lines if x["record"] == "finding") == len(whole["findings"])
    svg = (out / "kvant-badge.svg").read_text()
    assert svg.startswith("<svg") and f">{whole['summary']['overall']['score']:.0f} / 750<" in svg


def test_gate_inconclusive_is_not_a_pass_or_a_fail():
    from kvant import gate
    from kvant.model import Asset, ScanResult

    r = ScanResult(tool_version="t", started="2026-01-01T00:00:00+00:00")
    assert gate.decide(r, gate.Rules(require="pq-negotiated"))[0] == gate.INCONCLUSIVE
    a = Asset(id="tls://h:443", type="tls-endpoint", name="h:443", source="t")
    a.verdict, a.scan_status, a.score = "unknown", "complete", {"score": 50}
    r.assets.append(a)
    outcome, fails, open_q = gate.decide(r, gate.Rules(require="pq-negotiated"))
    assert outcome == gate.INCONCLUSIVE and not fails and open_q == ["h:443: NOT DETERMINED"]
    a.verdict = "hybrid"
    assert gate.decide(r, gate.Rules(require="pq-negotiated"))[0] == gate.PASS
    a.details["tls"] = {"key_exchange": {"fallback": {"result": "accepted"}}}
    assert gate.decide(r, gate.Rules(require="pq-required"))[0] == gate.FAIL
    a.details["tls"] = {"key_exchange": {"fallback": {"result": "refused"}}}
    assert gate.decide(r, gate.Rules(require="pq-required"))[0] == gate.PASS
    assert [gate.exit_code(x) for x in (gate.PASS, gate.FAIL, gate.INCONCLUSIVE)] == [0, 2, 3]


def test_mcp_server(fixtures, tmp_path):
    import io

    from kvant import mcp
    from kvant.scope import Scope

    def talk(scope, *calls):
        msgs = [{"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"}]
        msgs += [{"jsonrpc": "2.0", "id": i + 1, "method": m, "params": p} for i, (m, p) in enumerate(calls)]
        out = io.StringIO()
        mcp.serve(scope, io.StringIO("\n".join(json.dumps(m) for m in msgs) + "\nnot json\n"), out)
        return [json.loads(x) for x in out.getvalue().splitlines()]

    repo = str(fixtures / "repo")
    scope = Scope.from_targets([repo])
    r = talk(scope, ("tools/list", {}),
             ("tools/call", {"name": "scan_code", "arguments": {"path": repo}}),
             ("tools/call", {"name": "scan_code", "arguments": {"path": str(tmp_path)}}),
             ("tools/call", {"name": "scan_endpoint", "arguments": {"target": "example.com"}}),
             ("tools/call", {"name": "get_cbom", "arguments": {}}),
             ("tools/call", {"name": "nope", "arguments": {}}),
             ("nope", {}))
    assert r[0]["result"]["protocolVersion"] == "2025-06-18" and len(r) == 9  # the notification gets no answer
    assert {t["name"] for t in r[1]["result"]["tools"]} == {"scan_endpoint", "map_domain", "scan_code", "compare",
                                                           "get_cbom"}
    scan = r[2]["result"]
    assert scan["isError"] is False and scan["structuredContent"]["findings"]
    assert all(f["evidence"] for f in scan["structuredContent"]["findings"])
    assert r[3]["result"]["isError"] and "scope" in r[3]["result"]["content"][0]["text"].lower()
    assert r[4]["result"]["isError"] and "scope" in r[4]["result"]["content"][0]["text"].lower()
    assert r[5]["result"]["structuredContent"]["specVersion"] == "1.6"
    assert r[6]["error"]["code"] == -32602 and r[7]["error"]["code"] == -32601 and r[8]["error"]["code"] == -32700
    assert talk(None, ("tools/call", {"name": "scan_code", "arguments": {"path": repo}}))[1]["result"]["isError"]


def test_web_console(fixtures):
    from starlette.testclient import TestClient

    from kvant.web import app

    assert main(["-q", str(fixtures / "repo")]) == 0
    app.State.token = None
    c = TestClient(app.build_app())
    r = c.get("/")
    assert r.status_code == 200 and "default-src 'none'" in r.headers["content-security-policy"]
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert "style=" not in r.text and "<script>" not in r.text
    for path in ("/risks", "/assets", "/map", "/deadlines", "/code", "/history", "/static/kvant.css", "/static/kvant.js"):
        assert c.get(path).status_code == 200, path
    for moved in ("/services", "/findings"):
        assert c.get(moved, follow_redirects=False).status_code == 303, moved
    assert r.text.count("<path") >= 1 and 'href="/risks' in r.text and 'class="gauge"' in r.text
    assert "of 750" in r.text and "requirements met" in r.text
    aid = re.search(r'href="/asset\?id=([^"&]+)', c.get("/assets").text)
    assert aid and c.get(f"/asset?id={aid.group(1)}").status_code == 200
    page = c.get("/code").text
    assert "app/crypto.py:8" in page and "style=" not in page
    rid = re.search(r"/explain\?id=([A-Z0-9-]+)", page)
    assert rid and c.get(f"/explain?id={rid.group(1)}").status_code == 200
    assert c.get("/explain?id=KVANT-NOPE").status_code == 404
    assert c.get("/asset?id=nope").status_code == 404
    app.State.token = "secret-token"
    c2 = TestClient(app.build_app())
    assert c2.get("/", follow_redirects=False).status_code == 303
    b = c2.get("/login").text
    csrf = re.search(r'name="csrf" value="([^"]+)"', b).group(1)
    assert c2.post("/login", data={"csrf": "nope", "token": "secret-token"}).status_code == 403
    assert c2.post("/login", data={"csrf": csrf, "token": "secret-token"}, follow_redirects=False).status_code == 303
    assert c2.get("/__kvant__").json()["app"] == "kvant"
    app.State.token = None


def test_web_console_scan_search_export(fixtures):
    import time

    from starlette.testclient import TestClient

    from kvant.web import app, jobs

    app.State.token, app.State.result_file, app.State.loopback = None, None, True
    c = TestClient(app.build_app())
    # a request that names another host is refused: a page elsewhere cannot drive the console
    assert c.get("/", headers={"host": "evil.example:8787"}).status_code == 403
    form = c.get("/scan").text
    csrf = re.search(r'name="csrf" value="([^"]+)"', form).group(1)
    target = str(fixtures / "repo")
    assert c.post("/scan", data={"csrf": "nope", "targets": target}).status_code == 403
    assert 'name="authorised"' not in c.get("/scan").text
    assert jobs.running() is None
    r = c.post("/scan", data={"csrf": csrf, "targets": target}, follow_redirects=False)
    assert r.status_code == 303 and "/scan/run?id=" in r.headers["location"]
    jid = r.headers["location"].split("id=")[1]
    for _ in range(300):
        j = c.get(f"/api/job?id={jid}").json()
        if j["state"] != "running":
            break
        time.sleep(0.1)
    assert j["state"] == "done" and j["scan_id"], j
    assert c.get(f"/scan/run?id={jid}").status_code == 200
    sid = j["scan_id"]
    page = c.get(f"/?scan={sid}")
    assert page.status_code == 200 and "style=" not in page.text
    items = c.get(f"/api/index?scan={sid}").json()["items"]
    assert {"page", "finding"} <= {i["kind"] for i in items}
    assert json.loads(c.get(f"/export?format=cbom&scan={sid}").text)["bomFormat"] == "CycloneDX"
    assert c.get(f"/export?format=sarif&scan={sid}").headers["content-disposition"].endswith('kvant.sarif"')
    assert c.get(f"/export?format=nope&scan={sid}").status_code == 404
    # a console opened on a file, or beyond this machine, does not start scans
    app.State.token = "t"
    assert not app.State.can_scan()
    app.State.token = None
    assert jobs.parse_targets("a.example, b.example\n--flag a.example") == ["a.example", "b.example"]


def test_asset_verdict_follows_the_classical_backend():
    from kvant.model import Classification, Finding
    from kvant.scoring import asset_verdict

    def f(dim, verdict, rule=""):
        return Finding(asset_id="tls://x:443", title=dim, dimension=dim, rule_id=rule, evidence=[],
                       classification=Classification(algorithm="x", verdict=verdict, reason="", rule="t"))

    hybrid = [f("key_exchange", "hybrid"), f("certificate_chain", "vulnerable")]
    assert asset_verdict(hybrid) == "hybrid"
    assert asset_verdict(hybrid + [f("consistency", "vulnerable", "KVANT-TLS-BACKENDS-INCONSISTENT")]) == "vulnerable"


def test_legacy_migration(tmp_path, monkeypatch):
    from kvant import config

    monkeypatch.delenv("KVANT_CONFIG_DIR", raising=False)
    monkeypatch.delenv("KVANT_HOME", raising=False)
    base = tmp_path / "xdg"
    monkeypatch.setattr(config, "user_config_dir", lambda app, appauthor=False: str(base / "config" / app))
    monkeypatch.setattr(config, "user_data_dir", lambda app, appauthor=False: str(base / "data" / app))
    old = base / "data" / "surt"
    old.mkdir(parents=True)
    (old / "history.db").write_bytes(b"x")
    moved = config.migrate_legacy()
    assert (base / "data" / "kvant" / "history.db").read_bytes() == b"x"
    assert len(moved) == 1
    assert config.migrate_legacy() == []


def test_legacy_migration_prefers_newest_name(tmp_path, monkeypatch):
    from kvant import config

    monkeypatch.delenv("KVANT_CONFIG_DIR", raising=False)
    monkeypatch.delenv("KVANT_HOME", raising=False)
    base = tmp_path / "xdg"
    monkeypatch.setattr(config, "user_config_dir", lambda app, appauthor=False: str(base / "config" / app))
    monkeypatch.setattr(config, "user_data_dir", lambda app, appauthor=False: str(base / "data" / app))
    for app, body in (("surt", b"old"), ("crqc", b"new")):
        (base / "data" / app).mkdir(parents=True)
        (base / "data" / app / "history.db").write_bytes(body)
    config.migrate_legacy()
    assert (base / "data" / "kvant" / "history.db").read_bytes() == b"new"


def test_lab_profiles_and_compose():
    from kvant import lab

    profs = {p["profile"]: p for p in lab.profiles()}
    for name in ("classical-only", "hybrid-preferred", "hybrid-available-not-preferred",
                 "pq-requires-hello-retry-request", "legacy-tls", "private-ca", "mixed-backends", "ssh-pq",
                 "ssh-classical", "starttls-mail"):
        assert name in profs and profs[name]["expect"], name
        assert profs[name]["class"] in lab.spec()["classes"], name
    mixed = profs["mixed-backends"]
    assert len(mixed["listen"]) == 2 and mixed["resolve"] == {"lab-mixed.kvant.test": ["127.0.0.1", "127.0.0.2"]}
    assert profs["starttls-mail"]["target"].startswith("smtp://")
    doc = lab.compose()
    assert "127.0.0.2:24440:4433" in doc and "./starttls.py:/lab/starttls.py:ro" in doc
    import yaml

    for svc in yaml.safe_load(doc)["services"].values():
        assert all(p.startswith("127.0.0.") for p in svc["ports"])  # published on loopback addresses only


def test_url_scheme_names_the_protocol():
    from kvant.pipeline import Scan

    smtp = Scan._scheme_service("smtp", 2525)
    assert smtp["proto"] == "starttls" and smtp["starttls"] == "smtp" and smtp["port"] == 2525
    assert Scan._scheme_service("ssh", None)["port"] == 22
    assert Scan._scheme_service("imap", None)["starttls"] == "imap"
    assert Scan._scheme_service("https", 443) is None  # handled as a URL, not as a named protocol


def test_parse_cache_is_a_faithful_copy(tmp_path, monkeypatch):
    from kvant import datastore

    monkeypatch.setenv("KVANT_HOME", str(tmp_path))
    names = list(datastore.versions())
    monkeypatch.setenv("KVANT_NO_CACHE", "1")
    datastore.clear_cache()
    parsed = {n: datastore.load(n) for n in names}
    monkeypatch.delenv("KVANT_NO_CACHE")
    datastore.clear_cache()
    assert {n: datastore.load(n) for n in names} == parsed  # parses and writes the cache
    assert list((tmp_path / "cache" / "parsed").glob("*.json"))
    datastore.clear_cache()
    assert {n: datastore.load(n) for n in names} == parsed  # read back from the cache
    datastore.clear_cache()


def test_user_directories_match_platformdirs(monkeypatch, tmp_path):
    import platformdirs

    from kvant import paths

    for env in ({}, {"XDG_DATA_HOME": str(tmp_path / "d"), "XDG_CONFIG_HOME": str(tmp_path / "c"),
                     "XDG_CACHE_HOME": str(tmp_path / "k")}, {"XDG_DATA_HOME": " "}):
        for var in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
            monkeypatch.delenv(var, raising=False)
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        for kind in ("data", "config", "cache"):
            assert paths.user_dir(kind, "kvant") == getattr(platformdirs, f"user_{kind}_dir")("kvant", appauthor=False)


def _fresh(code: str, env: dict) -> str:
    import os
    import subprocess
    import sys

    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                         env={**os.environ, **env}, check=False)
    assert out.returncode == 0, out.stderr
    return out.stdout.strip()


def test_a_scan_loads_only_what_it_uses(tmp_path):
    """The start-up budget in docs/performance.md depends on these staying out of a plain scan."""
    env = {"KVANT_HOME": str(tmp_path / "home"), "KVANT_CONFIG_DIR": str(tmp_path / "cfg")}
    code = ("import sys, json\n"
            "from kvant.cli import main\n"
            f"rc = main(['-qq', '--no-history', '-f', 'json', '-o', {str(tmp_path / 'out')!r}, '127.0.0.1:1'])\n"
            "heavy = ('rich', 'jinja2', 'markupsafe', 'yaml', 'starlette', 'uvicorn', 'httpx', 'platformdirs',\n"
            "         'cryptography.x509', 'kvant.output.terminal', 'kvant.output.report', 'kvant.web.app', 'kvant.gate',\n"
            "         'kvant.history', 'kvant.output.sarif')\n"
            "print(json.dumps([rc, sorted(m for m in heavy if m in sys.modules)]))\n")
    _fresh(code, env)  # the first run parses the data files and fills the caches
    import json

    rc, loaded = json.loads(_fresh(code, env).splitlines()[-1])
    assert rc == 0 and loaded == [], loaded
    assert (tmp_path / "out" / "kvant-result.json").is_file()
    assert list((tmp_path / "home" / "cache" / "derived").glob("sigalgs-*.json"))


def test_version_answers_before_the_command_line_loads():
    out = _fresh("import sys\nfrom kvant.entry import main\nrc = main(['--version'])\n"
                 "print(rc, 'argparse' in sys.modules, 'kvant.cli' in sys.modules)", {})
    from kvant import __version__

    assert out.splitlines() == [f"kvant {__version__}", "0 False False"]


def test_silent_scan_prints_nothing_and_keeps_the_gate(tmp_path, capsys):
    from kvant.cli import main

    rc = main(["-qq", "--no-history", "-f", "json", "-o", str(tmp_path), str(tmp_path / "nothing-here")])
    got = capsys.readouterr()
    assert got.out == "" and (tmp_path / "kvant-result.json").is_file()
    assert rc in (0, 1)


def test_phase_timer_reports_in_order(tmp_path):
    marks = tmp_path / "phases.jsonl"
    code = ("import time\nfrom kvant import clock\nclock.mark('a')\nclock.mark('b')\nclock.mark('a')\nclock.report()\n")
    import json
    import time

    _fresh(code, {"KVANT_TIMING": str(marks), "KVANT_T0_NS": str(time.time_ns())})
    phases = json.loads(marks.read_text().splitlines()[-1])["phases"]
    assert [p["phase"] for p in phases] == ["interpreter and package", "a", "b"]
    assert all(p["ms"] >= 0 for p in phases) and phases[-1]["at_ms"] >= phases[0]["at_ms"]
    assert _fresh("from kvant import clock\nclock.mark('a')\nprint(clock.phases())", {"KVANT_TIMING": ""}) == "[]"


def test_limits_come_from_data_and_the_earlier_name_still_reads(tmp_path):
    from kvant import datastore
    from kvant.ratelimit import Limiter
    from kvant.scope import Limits, Scope

    d = datastore.load("discovery.yaml")["limits"]
    lim = Limits()
    assert (lim.per_host_rate, lim.global_rate, lim.concurrency, lim.per_target_concurrency) == (
        d["per_host_rate"]["value"], d["global_rate"]["value"], d["concurrency"]["value"],
        d["per_target_concurrency"]["value"])
    assert lim.per_host_rate > 0 and lim.global_rate >= lim.per_host_rate  # a rate limit is always on
    f = tmp_path / "scope.yml"
    f.write_text("name: t\ndomains: [example.test]\nlimits: {per_host_concurrency: 2, per_host_rate: 5/s}\n")
    s = Scope.load(str(f))
    assert s.limits.per_target_concurrency == 2 and s.limits.per_host_rate == 5 and s.limits.concurrency == lim.concurrency
    # open connections are counted per address and port, the rate per address
    lm = Limiter(5, 50, 8, 2)
    a, b = lm.slot("192.0.2.1", 443), lm.slot("192.0.2.1", 8443)
    assert a.target != b.target and a.host == b.host and len(lm.host_buckets) == 1


def test_token_cache_gives_the_same_answers(tmp_path, monkeypatch):
    from kvant import classify, datastore

    names = ["TLS_AES_256_GCM_SHA384", "X25519MLKEM768", "ecdsa-with-SHA256", "mlkem768x25519-sha256", "RSA-2048"]

    def run() -> list:
        datastore.clear_cache()
        classify.reset_caches()
        return [[(c.alg, c.params, c.span, c.token) for c in classify.tokenize(n)] for n in names]

    monkeypatch.setenv("KVANT_NO_CACHE", "1")
    plain = run()
    monkeypatch.delenv("KVANT_NO_CACHE")
    monkeypatch.setenv("KVANT_HOME", str(tmp_path))
    first = run()
    classify._save_memo()
    assert list((tmp_path / "cache" / "derived").glob("tokens-*.json"))
    assert first == plain and run() == plain  # computed, then read back
    datastore.clear_cache()
    classify.reset_caches()


def test_console_forms_work_from_a_browser():
    """A browser sends Origin with a form. The console's own origin passes, any other is refused, and the
    referrer policy must let the browser send the real origin (no-referrer makes it send "null")."""
    from starlette.testclient import TestClient

    from kvant.web import app

    app.State.token, app.State.result_file, app.State.loopback = None, None, True
    c = TestClient(app.build_app())
    page = c.get("/scan")
    assert page.headers["referrer-policy"] == "same-origin"
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    form = {"csrf": csrf, "targets": ""}
    assert c.post("/scan", data=form, headers={"origin": "http://testserver"}).status_code == 200
    for other in ("null", "http://evil.example", "http://testserver.evil.example"):
        assert c.post("/scan", data=form, headers={"origin": other}).status_code == 403, other
