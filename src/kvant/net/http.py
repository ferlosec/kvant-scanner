"""One HTTPS request per web endpoint: security headers and server software."""

from __future__ import annotations

from typing import Any

from kvant import __version__
from kvant.ratelimit import Limiter


async def headers(host: str, port: int, address: str, limiter: Limiter, timeout: float) -> dict[str, Any]:
    import httpx  # imported here: it is slow to load and only this request needs it

    url = f"https://{host}:{port}/" if port != 443 else f"https://{host}/"
    out: dict[str, Any] = {"url": url}
    try:
        async with limiter.slot(address):
            # verify=False: KVANT inventories the certificate separately; the
            # request only reads headers and never sends credentials.
            async with httpx.AsyncClient(verify=False, timeout=timeout, follow_redirects=False,  # noqa: S501  # nosec B501
                                         headers={"User-Agent": f"kvant-scanner/{__version__}"}) as c:
                r = await c.get(url)
        out["status"] = r.status_code
        for h in ("strict-transport-security", "server", "alt-svc", "x-powered-by", "via"):
            if h in r.headers:
                out[h] = r.headers[h][:300]
    except httpx.HTTPError as e:
        out["error"] = type(e).__name__
    return out


def parse_hsts(value: str | None) -> dict[str, Any]:
    if not value:
        return {"present": False}
    d: dict[str, Any] = {"present": True, "raw": value}
    for part in value.split(";"):
        p = part.strip().lower()
        if p.startswith("max-age="):
            try:
                d["max_age"] = int(p.split("=", 1)[1].strip('"'))
            except ValueError:
                d["max_age"] = None
        elif p == "includesubdomains":
            d["include_subdomains"] = True
        elif p == "preload":
            d["preload"] = True
    return d
