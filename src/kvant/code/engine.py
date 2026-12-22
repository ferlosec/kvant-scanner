"""Source code scanning.

Python is parsed with the ast module (code/pyast.py). The other languages use
the per-line patterns in data/rules/<language>.yaml with constant resolution:
an identifier captured where a literal was expected (a key size, an algorithm
name) is looked up in the same file first, then across the repository when the
name has exactly one value. Each resolution step is recorded in the evidence.
"""

from __future__ import annotations

import functools
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kvant import datastore
from kvant.code import context as ctxmod
from kvant.code.walk import iter_files, read_text, sanitise_line
from kvant.findings import from_name
from kvant.model import COUNTED, INFORMATIONAL, Evidence, Finding

_CONST = re.compile(
    r"""^\s*(?:export\s+)?(?:(?:public|private|protected|static|final|const|let|var|val|readonly|internal)\s+)*"""
    r"""(?:[\w<>\[\]]+\s+)?(?P<name>[A-Za-z_][\w]*)\s*(?::\s*[\w<>\[\]]+\s*)?(?::=|=)\s*"""
    r"""(?P<val>\d{2,6}|"[\w/.:-]{1,64}"|'[\w/.:-]{1,64}')\s*;?\s*(?://.*|#.*)?$""")
_DEFINE = re.compile(r"""^\s*#\s*define\s+(?P<name>[A-Za-z_]\w*)\s+(?P<val>\d{2,6}|"[\w/.:-]{1,64}")\s*$""")
_PLACEHOLDER = re.compile(r"\{(\w+)(?:\|([^}]*))?\}")


@functools.cache
def languages() -> dict[str, dict]:
    return datastore.load("rules/languages.yaml")["languages"]


@functools.cache
def ext_map() -> dict[str, str]:
    m = {}
    for lang, spec in languages().items():
        for e in spec["extensions"]:
            m[e] = lang
    return m


@functools.cache
def rules_for(lang: str) -> list[tuple[re.Pattern, dict, re.Pattern | None]]:
    spec = languages()[lang]
    src = spec.get("rules_from", lang)
    out = []
    for r in datastore.load(f"rules/{src}.yaml").get("rules", []):
        flags = re.IGNORECASE if r.get("ignorecase") else 0
        req = re.compile(r["requires_in_file"]) if r.get("requires_in_file") else None
        out.append((re.compile(r["match"], flags), r, req))
    return out


def render(template: str, values: dict[str, Any]) -> str:
    def sub(m):
        v = values.get(m.group(1))
        if v in (None, ""):
            return m.group(2) or ""
        return str(v)

    s = _PLACEHOLDER.sub(sub, template)
    s = re.sub(r"\s+", " ", s)
    s = re.sub(r"[-_ ]+$", "", s).strip(" -_")
    return s.replace("- ", " ").replace(" -", " ")


@dataclass
class ConstIndex:
    by_file: dict[str, dict[str, tuple[str, int]]] = field(default_factory=lambda: defaultdict(dict))
    by_name: dict[str, list[tuple[str, str, int]]] = field(default_factory=lambda: defaultdict(list))

    def add(self, rel: str, name: str, val: str, line: int) -> None:
        val = val.strip("\"'")
        self.by_file[rel].setdefault(name, (val, line))
        self.by_name[name].append((val, rel, line))

    def resolve(self, rel: str, name: str) -> tuple[str | None, str]:
        short = name.split(".")[-1]
        if short in self.by_file.get(rel, {}):
            v, ln = self.by_file[rel][short]
            return v, f"{short} = {v} at {rel}:{ln}"
        cands = self.by_name.get(short, [])
        values = {c[0] for c in cands}
        if len(values) == 1:
            v, f, ln = cands[0]
            return v, f"{short} = {v} at {f}:{ln}"
        if len(values) > 1:
            return None, f"{short} has {len(values)} different values in the repository; not resolved"
        return None, f"{short} not found as a constant"


def index_constants(path: Path, rel: str, text: str, idx: ConstIndex) -> None:
    for i, line in enumerate(text.splitlines(), 1):
        m = _CONST.match(line) or _DEFINE.match(line)
        if m:
            idx.add(rel, m.group("name"), m.group("val"), i)


@dataclass
class CodeScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_by_language: dict[str, int] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)
    hint_files: list[str] = field(default_factory=list)


def scan(root: Path, asset, hint_paths: set[str] | None = None, max_files: int = 200_000) -> CodeScanResult:
    """Scan every source file under root. `hint_paths` (from optional AI
    assistance) only adds files to an extended pass; it never creates findings
    on its own."""
    res = CodeScanResult()
    root = root.resolve()
    files: list[tuple[Path, str, str]] = []
    for p in iter_files(root, max_files=max_files):
        lang = ext_map().get(p.suffix.lower())
        if not lang:
            continue
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        files.append((p, rel, lang))
    consts = ConstIndex()
    texts: dict[str, str] = {}
    for p, rel, lang in files:
        t = read_text(p)
        if t is None:
            res.skipped.append(rel)
            continue
        texts[rel] = t
        if languages()[lang]["engine"] == "pattern":
            index_constants(p, rel, t, consts)
    py = {rel: texts[rel] for _, rel, lang in files if lang == "python" and rel in texts}
    if py:
        from kvant.code import pyast

        for hit in pyast.scan_modules(py):
            res.findings.append(_finding(asset, hit["rel"], hit["line"], py[hit["rel"]].splitlines(), hit))
    for _p, rel, lang in files:
        if lang == "python" or rel not in texts:
            continue
        res.files_by_language[lang] = res.files_by_language.get(lang, 0) + 1
        lines = texts[rel].splitlines()
        comments = tuple(languages()[lang].get("comment", []))
        seen: set[tuple[int, int]] = set()
        named: set[tuple[int, str]] = set()
        full = texts[rel]
        for i, line in enumerate(lines):
            if len(line) > 2000 or (comments and line.lstrip().startswith(comments)):
                continue
            for rx, rule, req in rules_for(lang):
                if req is not None and not req.search(full):
                    continue
                for m in rx.finditer(line):
                    key = (i, m.start())
                    if key in seen:
                        continue
                    seen.add(key)
                    groups = {k: v for k, v in m.groupdict().items() if v}
                    if rule.get("map"):
                        groups = {k: rule["map"].get(v, v) for k, v in groups.items()}
                    trace = []
                    for g in rule.get("resolve", []) or []:
                        v = groups.get(g)
                        if v and not re.fullmatch(r"\d+|[\w-]+[-/][\w/-]+", v) and re.match(r"[A-Za-z_]", v):
                            val, step = consts.resolve(rel, v)
                            trace.append(step)
                            groups[g] = val if val is not None else ""
                    name = render(rule["alg"], groups)
                    if not name or (i, name) in named:
                        continue
                    named.add((i, name))
                    hit = {"rel": rel, "line": i + 1, "name": name, "role": rule["role"],
                           "dimension": rule["dimension"], "rule": f"{lang}:{rule['id']}", "language": lang,
                           "trace": trace, "note": rule.get("note", ""), "agility": rule.get("agility", "code")}
                    res.findings.append(_finding(asset, rel, i + 1, lines, hit))
    res.files_scanned = len(texts)
    res.files_by_language["python"] = len(py)
    if hint_paths:
        res.hint_files = sorted(hint_paths & set(texts))
    return res


def _finding(asset, rel: str, line: int, lines: list[str], hit: dict[str, Any]) -> Finding:
    ctx = ctxmod.grade(rel, hit["name"], lines, line - 1)
    excerpt = sanitise_line(lines[line - 1]) if 0 < line <= len(lines) else ""
    data = {"rule": hit["rule"], "language": hit.get("language", "python")}
    if hit.get("trace"):
        data["trace"] = hit["trace"]
    if hit.get("note"):
        data["note"] = hit["note"]
    ev = Evidence(kind="file", location=f"{rel}:{line}", data=data, excerpt=excerpt)
    status = COUNTED
    if ctx.environment in ("test", "example", "vendored") or ctx.use == "non-security":
        status = INFORMATIONAL
    f = from_name(asset.id, f"{hit['name']} in {rel}:{line}", hit["dimension"], hit["name"], hit["role"], [ev], ctx,
                  status=status, agility=hit.get("agility", "code"))
    if f.classification.rule == "tokens:none":
        f.status = INFORMATIONAL
    return f
