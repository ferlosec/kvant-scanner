"""Recognise what a command-line target is."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})*\.?$", re.I)


def classify_target(t: str) -> tuple[str, str]:
    """Return (kind, value). Kinds: url, repo, path, image, cidr, host, domain, cloud, list."""
    t = t.strip()
    if t.startswith("@"):
        return "list", t[1:]
    low = t.lower()
    if low.startswith(("image:", "docker-archive:", "oci:")):
        return "image", t.split(":", 1)[1] if low.startswith("image:") else t
    if low.startswith(("aws:", "aws://", "azure-kv:", "gcp-kms:", "vault:", "k8s:")):
        return "cloud", t
    if low.startswith("git@") or low.endswith(".git") or low.startswith(("git+", "ssh://git@")):
        return "repo", t.removeprefix("git+")
    if re.match(r"^https?://(github\.com|gitlab\.com|bitbucket\.org)/[^/]+/[^/]+/?$", low):
        return "repo", t
    if "://" in t:
        return "url", t
    p = Path(t).expanduser()
    if p.exists():
        return "path", str(p)
    if "/" in t:
        try:
            ipaddress.ip_network(t, strict=False)
            return "cidr", t
        except ValueError:
            pass
    if t.startswith("[") and "]:" in t:
        h6, _, port = t[1:].partition("]:")
        try:
            ipaddress.ip_address(h6)
            if port.isdigit():
                return "host", f"[{h6}]:{port}"
        except ValueError:
            pass
    host, _, port = t.rpartition(":") if t.count(":") == 1 else (t, "", "")
    if port and port.isdigit():
        return "host", f"{host}:{port}"
    try:
        ipaddress.ip_address(t.strip("[]"))
        return "host", t.strip("[]")
    except ValueError:
        pass
    if _HOST.match(t):
        return "domain", t.lower().rstrip(".")
    if t.startswith((".", "/", "~")) or "\\" in t:
        return "path", t
    return "unknown", t


def read_list(path: str) -> list[str]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out
