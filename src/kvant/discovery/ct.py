"""Certificate transparency: names seen in public CT logs for a domain."""

from __future__ import annotations

import json

from kvant import __version__, datastore


def parse_crtsh(raw: bytes, domain: str) -> list[str]:
    try:
        rows = json.loads(raw)
    except json.JSONDecodeError:
        return []
    names: set[str] = set()
    d = domain.lower()
    for row in rows if isinstance(rows, list) else []:
        for field in ("name_value", "common_name"):
            for n in str(row.get(field, "")).split("\n"):
                n = n.strip().lower().lstrip("*.").rstrip(".")
                if n and (n == d or n.endswith("." + d)) and " " not in n and "@" not in n:
                    names.add(n)
    return sorted(names)


async def names_for(domain: str) -> tuple[list[str], str]:
    import httpx  # imported here: it is slow to load and only this lookup needs it

    cfg = datastore.load("discovery.yaml")["ct_logs"]["crtsh"]
    url = cfg["url"].format(domain=domain)
    headers = {"User-Agent": f"kvant-scanner/{__version__}"}
    try:
        async with httpx.AsyncClient(timeout=cfg["timeout"], headers=headers, follow_redirects=True) as c:
            async with c.stream("GET", url) as r:
                r.raise_for_status()
                buf = bytearray()
                async for chunk in r.aiter_bytes():
                    buf.extend(chunk)
                    if len(buf) > cfg["max_bytes"]:
                        return [], "CT response exceeded size limit"
        return parse_crtsh(bytes(buf), domain), ""
    except httpx.HTTPError as e:
        return [], f"CT lookup failed: {type(e).__name__}"
