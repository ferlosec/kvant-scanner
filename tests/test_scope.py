from pathlib import Path

import pytest

from kvant.pipeline import Options, run
from kvant.scope import OutOfScope, Scope


def _scope(tmp_path, text):
    p = tmp_path / "scope.yml"
    p.write_text(text)
    return Scope.load(p)


def test_host_rules(tmp_path):
    s = _scope(tmp_path, "domains: [example.com]\ncidrs: [192.0.2.0/24]\nexclude: ['*.skip.example.com']\n")
    assert s.host_allowed("example.com")
    assert s.host_allowed("www.example.com")
    assert not s.host_allowed("a.skip.example.com")
    assert not s.host_allowed("example.org")
    assert not s.host_allowed("badexample.com")
    assert s.host_allowed("192.0.2.7")
    assert not s.host_allowed("198.51.100.1")
    with pytest.raises(OutOfScope):
        s.check_host("example.net")


def test_subdomains_off(tmp_path):
    s = _scope(tmp_path, "domains: [example.com]\ninclude_subdomains: false\n")
    assert not s.host_allowed("www.example.com")


def test_paths(tmp_path):
    (tmp_path / "in").mkdir()
    s = _scope(tmp_path, "paths: [in]\n")
    assert s.path_allowed(tmp_path / "in" / "x.py")
    assert not s.path_allowed(tmp_path / "in" / ".." / "out")


def test_out_of_scope_targets_refused_without_network(tmp_path):
    p = tmp_path / "scope.yml"
    p.write_text("domains: [example.com]\n")
    r = run(Options(targets=["example.org", "203.0.113.5", str(Path(tmp_path))], scope_file=str(p)))
    reasons = {x["target"] for x in r.refused}
    assert "example.org" in reasons and "203.0.113.5" in reasons and str(tmp_path) in reasons
    assert not r.assets
