"""Webhook notifications for regressions (continuous mode).

Payloads carry finding titles, verdicts and locations; never evidence data or
credentials. HTTPS only. With a secret set (KVANT_WEBHOOK_SECRET or config),
each request carries an HMAC-SHA256 signature header.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

import httpx

from kvant import __version__
from kvant.config import secret


def send(urls: list[str], event: dict[str, Any], timeout: float = 10.0) -> list[str]:
    errors = []
    body = json.dumps(event, default=str).encode()
    headers = {"Content-Type": "application/json", "User-Agent": f"kvant-scanner/{__version__}"}
    key = secret("webhook_secret")
    if key:
        headers["X-KVANT-Signature"] = "sha256=" + hmac.new(key.encode(), body, hashlib.sha256).hexdigest()
    for u in urls:
        if not u.startswith("https://"):
            errors.append(f"{u.split('?')[0]}: refused, webhooks must use https")
            continue
        try:
            httpx.post(u, content=body, headers=headers, timeout=timeout).raise_for_status()
        except httpx.HTTPError as e:
            errors.append(f"{u.split('?')[0]}: {type(e).__name__}")
    return errors
