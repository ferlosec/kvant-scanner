"""Dependencies from lock files, manifests and SBOMs, matched against the
cryptographic libraries in data/deps.yaml."""

from __future__ import annotations

import functools
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as ET

from kvant import datastore
from kvant.code import context as ctxmod
from kvant.code.walk import iter_files, read_text
from kvant.findings import from_classification
from kvant.model import COUNTED, INFORMATIONAL, Classification, Context, Evidence, Finding


@dataclass
class Dep:
    ecosystem: str
    name: str
    version: str
    file: str
    line: int = 0


def vtuple(v: str) -> tuple:
    parts = re.findall(r"\d+|[a-z]+", str(v).lower())
    out = []
    for p in parts[:6]:
        out.append((0, int(p)) if p.isdigit() else (-1, p))
    return tuple(out)


def at_least(version: str, minimum: Any) -> bool | None:
    """True/False, or None when the version cannot be compared."""
    if not version or not re.match(r"\d", str(version)):
        return None
    mins = minimum if isinstance(minimum, list) else [minimum]
    v = vtuple(version)
    majors = {vtuple(m)[0]: m for m in mins}
    if len(mins) > 1:
        if v[0] in majors:
            return v >= vtuple(majors[v[0]])
        return v[0] > max(majors)
    return v >= vtuple(mins[0])


# ------------------------------------------------------------------ parsers
def _lines(text: str, rx: re.Pattern, eco: str, rel: str, name_g="name", ver_g="version") -> list[Dep]:
    out = []
    for i, line in enumerate(text.splitlines(), 1):
        m = rx.search(line)
        if m:
            out.append(Dep(eco, m.group(name_g).strip(), m.group(ver_g).strip(), rel, i))
    return out


def _toml_packages(text: str, eco: str, rel: str) -> list[Dep]:
    out = []
    for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
        out.append(Dep(eco, m.group(1), m.group(2), rel, text.count("\n", 0, m.start()) + 2))
    return out


def parse(rel: str, text: str) -> list[Dep]:
    name = rel.rsplit("/", 1)[-1].lower()
    try:
        if re.match(r"requirements.*\.txt$|constraints.*\.txt$", name):
            return _lines(text, re.compile(r"^\s*(?P<name>[A-Za-z0-9_.\-\[\]]+?)(?:\[.*\])?\s*==\s*(?P<version>[\w.+-]+)"),
                          "pypi", rel)
        if name in ("poetry.lock", "uv.lock", "pdm.lock"):
            return _toml_packages(text, "pypi", rel)
        if name == "cargo.lock":
            return _toml_packages(text, "cargo", rel)
        if name == "pipfile.lock":
            d = json.loads(text)
            return [Dep("pypi", k, str(v.get("version", "")).lstrip("="), rel)
                    for sec in ("default", "develop") for k, v in (d.get(sec) or {}).items()]
        if name == "package-lock.json" or name == "npm-shrinkwrap.json":
            d = json.loads(text)
            out = []
            for k, v in (d.get("packages") or {}).items():
                if k and "node_modules/" in k:
                    out.append(Dep("npm", k.split("node_modules/")[-1], str(v.get("version", "")), rel))
            for k, v in (d.get("dependencies") or {}).items():
                out.append(Dep("npm", k, str(v.get("version", "")), rel))
            return out
        if name == "yarn.lock":
            out = []
            cur = None
            for i, line in enumerate(text.splitlines(), 1):
                m = re.match(r'^"?(@?[^@\s"]+)@', line)
                if m and not line.startswith(" "):
                    cur = m.group(1)
                mv = re.match(r'^\s+version:?\s+"?([\w.+-]+)"?', line)
                if mv and cur:
                    out.append(Dep("npm", cur, mv.group(1), rel, i))
                    cur = None
            return out
        if name == "pnpm-lock.yaml":
            return _lines(text, re.compile(r"^\s+'?/?(?P<name>@?[^@\s']+)@(?P<version>\d[\w.+-]*)"), "npm", rel)
        if name == "go.mod":
            out = [Dep("go", "go", m.group(1), rel, text.count("\n", 0, m.start()) + 1)
                   for m in re.finditer(r"(?m)^go\s+(\d[\w.]*)\s*$", text)]
            out += _lines(text, re.compile(r"^\s*(?:require\s+)?(?P<name>[\w.\-]+\.[\w.\-/]+)\s+v(?P<version>[\w.+-]+)"),
                          "go", rel)
            return out
        if name == "gemfile.lock":
            return _lines(text, re.compile(r"^\s{4}(?P<name>[\w.-]+)\s\((?P<version>[\w.]+)\)"), "rubygems", rel)
        if name == "composer.lock":
            d = json.loads(text)
            return [Dep("composer", p["name"], str(p.get("version", "")).lstrip("v"), rel)
                    for sec in ("packages", "packages-dev") for p in d.get(sec, []) or []]
        if name == "packages.lock.json":
            d = json.loads(text)
            return [Dep("nuget", k, str(v.get("resolved", "")), rel)
                    for tfm in (d.get("dependencies") or {}).values() for k, v in tfm.items()]
        if name.endswith(".csproj"):
            return _lines(text, re.compile(r'PackageReference\s+Include="(?P<name>[^"]+)"\s+Version="(?P<version>[^"]+)"'),
                          "nuget", rel)
        if name == "gradle.lockfile":
            return _lines(text, re.compile(r"^(?P<name>[\w.\-]+:[\w.\-]+):(?P<version>[\w.\-]+)="), "maven", rel)
        if name in ("build.gradle", "build.gradle.kts"):
            return _lines(text, re.compile(r"""['"](?P<name>[\w.\-]+:[\w.\-]+):(?P<version>[\w.\-]+)['"]"""), "maven", rel)
        if name == "pom.xml":
            return _pom(text, rel)
        if name.endswith((".cdx.json", "bom.json", "sbom.json")) or name.endswith(".spdx.json"):
            return _sbom(text, rel)
    except (ValueError, KeyError, TypeError, AttributeError, ET.ParseError):
        return []
    return []


def _pom(text: str, rel: str) -> list[Dep]:
    root = ET.fromstring(text.encode())
    ns = re.match(r"\{.*\}", root.tag)
    n = ns.group(0) if ns else ""
    props = {}
    pe = root.find(f"{n}properties")
    if pe is not None:
        for c in pe:
            props[c.tag.replace(n, "")] = (c.text or "").strip()
    out = []
    for dep in root.iter(f"{n}dependency"):
        g = (dep.findtext(f"{n}groupId") or "").strip()
        a = (dep.findtext(f"{n}artifactId") or "").strip()
        v = (dep.findtext(f"{n}version") or "").strip()
        m = re.fullmatch(r"\$\{(.+)\}", v)
        if m:
            v = props.get(m.group(1), v)
        out.append(Dep("maven", f"{g}:{a}", v, rel))
    return out


def _sbom(text: str, rel: str) -> list[Dep]:
    d = json.loads(text)
    out = []
    eco_map = {"pypi": "pypi", "npm": "npm", "maven": "maven", "golang": "go", "cargo": "cargo", "nuget": "nuget",
               "composer": "composer", "gem": "rubygems", "deb": "os", "apk": "os", "rpm": "os"}
    for c in d.get("components", []) or []:
        purl = c.get("purl", "")
        m = re.match(r"pkg:([\w-]+)/", purl)
        eco = eco_map.get(m.group(1), m.group(1)) if m else "unknown"
        name = c.get("name", "")
        if eco == "maven" and c.get("group"):
            name = f"{c['group']}:{name}"
        out.append(Dep(eco, name, str(c.get("version", "")), rel))
    for p in d.get("packages", []) or []:
        eco = "unknown"
        for ref in p.get("externalRefs", []) or []:
            m = re.match(r"pkg:([\w-]+)/", ref.get("referenceLocator", ""))
            if m:
                eco = eco_map.get(m.group(1), m.group(1))
        out.append(Dep(eco, p.get("name", ""), str(p.get("versionInfo", "")), rel))
    return out


LOCKFILES = re.compile(r"(requirements.*\.txt|constraints.*\.txt|poetry\.lock|uv\.lock|pdm\.lock|pipfile\.lock|"
                       r"package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|go\.mod|cargo\.lock|"
                       r"gemfile\.lock|composer\.lock|packages\.lock\.json|.*\.csproj|gradle\.lockfile|build\.gradle|"
                       r"build\.gradle\.kts|pom\.xml|.*\.cdx\.json|bom\.json|sbom\.json|.*\.spdx\.json)$", re.I)


@functools.cache
def catalogue() -> dict[tuple[str, str], dict]:
    return {(e["ecosystem"], e["name"].lower()): e for e in datastore.load("deps.yaml")["libraries"]}


def lookup(eco: str, name: str) -> dict | None:
    c = catalogue()
    return c.get((eco, name.lower())) or (c.get(("os", name.lower())) if eco in ("os", "unknown") else None)


def classify_dep(d: Dep, lib: dict) -> Classification:
    kind = lib.get("kind")
    srcs = datastore.entry_sources(lib)
    note = lib.get("note", "")
    if kind == "pq-library":
        return Classification(algorithm=f"{d.name} {d.version}".strip(), verdict="safe",
                              reason=f"Post-quantum library. {note}".strip(), rule="deps:pq-library", sources=srcs,
                              params={"ecosystem": d.ecosystem})
    pq = lib.get("pq_since")
    if pq is None:
        return Classification(algorithm=f"{d.name} {d.version}".strip(), verdict="vulnerable",
                              reason=f"No post-quantum key exchange or signature support recorded in data/deps.yaml. {note}".strip(),
                              rule="deps:no-pq", sources=srcs, params={"ecosystem": d.ecosystem})
    ok = at_least(d.version, pq)
    pq_s = ", ".join(pq) if isinstance(pq, list) else str(pq)
    if ok:
        return Classification(algorithm=f"{d.name} {d.version}", verdict="safe",
                              reason=f"Version supports post-quantum algorithms (from {pq_s}); configuration decides "
                                     f"whether they are used. {note}".strip(),
                              rule="deps:pq-capable", sources=srcs, params={"pq_since": pq, "ecosystem": d.ecosystem})
    if ok is None:
        return Classification(algorithm=f"{d.name} {d.version}".strip(), verdict="unknown",
                              reason=f"Version '{d.version}' not comparable; post-quantum support from {pq_s}.",
                              rule="deps:version-unknown", sources=srcs, params={"pq_since": pq})
    return Classification(algorithm=f"{d.name} {d.version}", verdict="vulnerable",
                          reason=f"Version predates post-quantum support, which starts at {pq_s}. {note}".strip(),
                          rule="deps:predates-pq", sources=srcs, params={"pq_since": pq, "ecosystem": d.ecosystem})


def findings_for(asset, deps: list[Dep], base_context: Context | None = None) -> list[Finding]:
    out = []
    seen = set()
    for d in deps:
        lib = lookup(d.ecosystem, d.name)
        if not lib:
            continue
        key = (d.ecosystem, d.name.lower(), d.version, d.file)
        if key in seen:
            continue
        seen.add(key)
        env, env_reason = ctxmod.environment(d.file)
        ctx = base_context or Context(use="security", environment=env, reasons=[env_reason, "dependency manifest"])
        c = classify_dep(d, lib)
        ev = Evidence(kind="dependency", location=f"{d.file}:{d.line}" if d.line else d.file,
                      data={"ecosystem": d.ecosystem, "name": d.name, "version": d.version, "kind": lib.get("kind")},
                      excerpt=f"{d.name} {d.version}")
        status = INFORMATIONAL if ctx.environment in ("test", "example", "vendored") else COUNTED
        out.append(from_classification(asset.id, f"Dependency {d.name} {d.version}", "crypto_agility", c, [ev], ctx,
                                       status=status, agility="library"))
    return out


def scan(root: Path, asset, max_files: int = 200_000) -> tuple[list[Finding], list[Dep]]:
    root = root.resolve()
    deps: list[Dep] = []
    for p in iter_files(root, max_files=max_files, include_vendored=False):
        if not LOCKFILES.match(p.name):
            continue
        t = read_text(p, max_bytes=20 * 1024 * 1024)
        if t is None:
            continue
        rel = p.relative_to(root).as_posix() if root.is_dir() else p.name
        deps.extend(parse(rel, t))
    return findings_for(asset, deps), deps
