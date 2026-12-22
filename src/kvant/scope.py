"""Scope: what KVANT may touch.

A scope file lists the domains, CIDRs, paths, repositories, images and cloud
accounts the user owns or is authorised to test. Every network connection and
every file read goes through `Scope.check_*`; anything outside is refused and
recorded in the scan result.

Without a scope file, the scope is exactly the targets given on the command
line (and subdomains of a given domain).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class OutOfScope(Exception):
    pass


def _rate(v: Any, default: float) -> float:
    if v is None:
        return default
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip().lower()
    if s.endswith("/s"):
        s = s[:-2]
    elif s.endswith("/m"):
        return float(s[:-2]) / 60.0
    return float(s)


def _default(key: str) -> Any:
    from kvant import datastore

    return datastore.load("discovery.yaml")["limits"][key]["value"]


@dataclass
class Limits:
    """Defaults come from data/discovery.yaml (limits)."""

    per_host_rate: float = field(default_factory=lambda: float(_default("per_host_rate")))  # per second, per address
    global_rate: float = field(default_factory=lambda: float(_default("global_rate")))
    concurrency: int = field(default_factory=lambda: int(_default("concurrency")))
    per_target_concurrency: int = field(default_factory=lambda: int(_default("per_target_concurrency")))
    timeout: float = field(default_factory=lambda: float(_default("timeout")))
    retries: int = field(default_factory=lambda: int(_default("retries")))


@dataclass
class Scope:
    name: str = ""
    authorised_by: str = ""
    domains: list[str] = field(default_factory=list)
    include_subdomains: bool = True
    cidrs: list[ipaddress._BaseNetwork] = field(default_factory=list)
    paths: list[Path] = field(default_factory=list)
    repos: list[str] = field(default_factory=list)
    images: list[str] = field(default_factory=list)
    cloud: dict[str, Any] = field(default_factory=dict)
    exclude: list[str] = field(default_factory=list)
    ports: list[int] = field(default_factory=list)
    enumerate: bool = False
    discover: bool = False
    third_party_handshake: bool = False
    limits: Limits = field(default_factory=Limits)
    systems: dict[str, Any] = field(default_factory=dict)
    assumptions: dict[str, Any] = field(default_factory=dict)
    file: str = ""
    implicit: bool = False

    # ---- construction ----
    @classmethod
    def load(cls, path: str | os.PathLike) -> Scope:
        p = Path(path)
        import yaml

        doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not isinstance(doc, dict):
            raise ValueError(f"{p}: scope file must be a mapping")
        base = p.parent
        s = cls(file=str(p))
        s.name = str(doc.get("name", ""))
        s.authorised_by = str(doc.get("authorised_by", ""))
        s.domains = [str(d).lower().rstrip(".") for d in doc.get("domains", []) or []]
        s.include_subdomains = bool(doc.get("include_subdomains", True))
        s.cidrs = [ipaddress.ip_network(str(c), strict=False) for c in doc.get("cidrs", []) or []]
        s.paths = [(base / str(x)).resolve() if not Path(str(x)).is_absolute() else Path(str(x)).resolve()
                   for x in doc.get("paths", []) or []]
        s.repos = [str(r) for r in doc.get("repos", []) or []]
        s.images = [str(i) for i in doc.get("images", []) or []]
        s.cloud = doc.get("cloud", {}) or {}
        s.exclude = [str(e).lower() for e in doc.get("exclude", []) or []]
        s.ports = [int(x) for x in doc.get("ports", []) or []]
        s.enumerate = bool(doc.get("enumerate", False))
        s.discover = bool(doc.get("discover", False))
        s.third_party_handshake = bool(doc.get("third_party_handshake", False))
        s.systems = doc.get("systems", {}) or {}
        s.assumptions = doc.get("assumptions", {}) or {}
        lim = doc.get("limits", {}) or {}
        d = Limits()
        per_target = lim.get("per_target_concurrency", lim.get("per_host_concurrency"))  # the earlier name still reads
        s.limits = Limits(
            per_host_rate=_rate(lim.get("per_host_rate"), d.per_host_rate),
            global_rate=_rate(lim.get("global_rate"), d.global_rate),
            concurrency=int(lim.get("concurrency", d.concurrency)),
            per_target_concurrency=int(per_target if per_target is not None else d.per_target_concurrency),
            timeout=float(lim.get("timeout", d.timeout)),
            retries=int(lim.get("retries", d.retries)),
        )
        return s

    @classmethod
    def from_targets(cls, targets: list[str]) -> Scope:
        """Implicit scope: exactly what the user named."""
        from kvant.targets import classify_target

        s = cls(implicit=True)
        for t in targets:
            kind, value = classify_target(t)
            if kind in ("domain", "host", "url"):
                host = value.split(":")[0] if kind != "url" else value
                if kind == "url":
                    from urllib.parse import urlsplit

                    host = urlsplit(value).hostname or ""
                try:
                    s.cidrs.append(ipaddress.ip_network(host))
                except ValueError:
                    s.domains.append(host.lower().rstrip("."))
            elif kind == "cidr":
                s.cidrs.append(ipaddress.ip_network(value, strict=False))
            elif kind == "path":
                s.paths.append(Path(value).resolve())
            elif kind == "repo":
                s.repos.append(value)
            elif kind == "image":
                s.images.append(value)
        return s

    # ---- checks ----
    def _excluded(self, value: str) -> bool:
        v = value.lower()
        return any(fnmatch.fnmatch(v, e) for e in self.exclude)

    def host_allowed(self, host: str) -> bool:
        h = host.lower().rstrip(".").strip("[]")
        if self._excluded(h):
            return False
        try:
            ip = ipaddress.ip_address(h)
        except ValueError:
            ip = None
        if ip is not None:
            return any(ip in n for n in self.cidrs)
        for d in self.domains:
            if d.startswith("*."):
                if h.endswith(d[1:]):
                    return True
                continue
            if h == d or (self.include_subdomains and h.endswith("." + d)):
                return True
        return False

    def ip_allowed(self, ip: str) -> bool:
        """A resolved address: refused if excluded; allowed when no CIDRs are
        listed (the hostname was in scope) or when inside a listed CIDR."""
        if self._excluded(ip):
            return False
        if not self.cidrs or self.implicit:
            return True
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in self.cidrs) or bool(self.domains)

    def check_host(self, host: str) -> None:
        if not self.host_allowed(host):
            raise OutOfScope(f"{host} is outside the scope")

    def path_allowed(self, path: str | os.PathLike) -> bool:
        p = Path(path).resolve()
        if self._excluded(str(p)):
            return False
        for base in self.paths:
            try:
                p.relative_to(base)
                return True
            except ValueError:
                continue
        return False

    def check_path(self, path) -> None:
        if not self.path_allowed(path):
            raise OutOfScope(f"{path} is outside the scope")

    def repo_allowed(self, url: str) -> bool:
        u = url.rstrip("/").removesuffix(".git").lower()
        return any(fnmatch.fnmatch(u, r.rstrip("/").removesuffix(".git").lower()) for r in self.repos)

    def image_allowed(self, ref: str) -> bool:
        return any(fnmatch.fnmatch(ref.lower(), i.lower()) for i in self.images)

    def describe(self) -> dict[str, Any]:
        return {
            "file": self.file or "(targets given on the command line)",
            "name": self.name,
            "authorised_by": self.authorised_by,
            "domains": self.domains,
            "cidrs": [str(c) for c in self.cidrs],
            "paths": [str(p) for p in self.paths],
            "repos": self.repos,
            "images": self.images,
            "enumerate": self.enumerate,
            "discover": self.discover,
            "third_party_handshake": self.third_party_handshake,
            "limits": vars(self.limits),
        }


SCOPE_TEMPLATE = """\
# KVANT scope file. Scan only what you own or are authorised to test.
name: Example organisation
authorised_by: "Name, role, date of written authorisation"

domains:            # exact names; subdomains included unless include_subdomains: false
  - example.com
include_subdomains: true
cidrs: []           # e.g. 203.0.113.0/24
paths: []           # local directories and files
repos: []           # git URLs; wildcards allowed
images: []          # container image references; wildcards allowed
exclude: []         # glob patterns for hosts, IPs or paths never to touch
ports: []           # override the service port list from data/ports.yaml
cloud: {}           # read-only key inventories, opt-in, e.g.
#  aws: {profiles: [default], regions: [eu-west-1]}
#  azure-kv: [my-vault]
#  gcp-kms: [projects/p/locations/global/keyRings/r]
#  vault: [transit]
#  k8s: [default]

enumerate: false              # true: same as --full (every group and version alone, cipher suite enumeration)
discover: false               # true: look up in-scope names in certificate transparency (sends the domain to crt.sh) and DNS SRV
third_party_handshake: false  # true allows standard TLS handshakes to provider hosts found via CNAME/MX

limits: {}          # optional; what is left out keeps the default in data/discovery.yaml (limits), e.g.
#  per_host_rate: 10/s          # new connections per second to one address
#  global_rate: 100/s           # new connections per second in all
#  concurrency: 64              # connections open at once in all
#  per_target_concurrency: 2    # connections open at once to one address and port
#  timeout: 8
#  retries: 1

systems: {}         # optional, e.g.
#  payments:
#    assets: ["*.pay.example.com", "services/payments*"]
#    data_class: financial   # sets shelf life (data/risk.yaml)
#    environment: prod
assumptions: {}     # optional: overrides for data/risk.yaml (shelf life, migration time, threat window)
"""
