"""Optional AI assistance. Off by default.

What it does: given the list of source file paths in a scanned tree (and, in
local mode only, the first lines of each file), a language model suggests
files that may implement cryptography. KVANT then reports, for each suggested
file, whether its deterministic rules found anything there. A suggestion is
never a finding: findings come only from the deterministic analysis.

Endpoint: any OpenAI-compatible chat completions API you configure (for
example a local Ollama or llama.cpp server). Sensitive mode (the default when
AI is on) refuses any endpoint that is not on this machine, so nothing leaves
it.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

from kvant.code.engine import ext_map
from kvant.code.walk import iter_files, read_text, sanitise_line
from kvant.config import secret

MAX_PATHS = 2000
SNIPPET_LINES = 15


class AIError(Exception):
    pass


def is_local(url: str) -> bool:
    host = urlsplit(url).hostname or ""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def allowed(settings: dict[str, Any]) -> bool:
    """A model and an endpoint are set, and sensitive mode does not rule the endpoint out."""
    url = endpoint(settings)
    if not url or not settings.get("model"):
        return False
    return is_local(url) or not settings.get("sensitive", True)


def endpoint(settings: dict[str, Any]) -> str:
    """The configured endpoint, or the local default from data/context.yaml (model)."""
    from kvant import datastore

    return settings.get("endpoint") or (datastore.load("context.yaml").get("model") or {}).get("endpoint", {}).get("value", "")


def is_anthropic(url: str) -> bool:
    return (urlsplit(url).hostname or "").endswith("anthropic.com")


def chat(prompt: str, settings: dict[str, Any], checked: bool = False) -> str | None:
    """One prompt, one text answer, or None when the model is not allowed or the request fails.

    An endpoint on anthropic.com goes through the Anthropic SDK (pip install anthropic); any other
    endpoint is taken as OpenAI-compatible chat completions, which Ollama and OpenAI both serve."""
    if not checked and not allowed(settings):
        return None
    url, model = endpoint(settings), settings.get("model", "")
    if is_anthropic(url):
        return _anthropic(prompt, model)
    headers = {"Content-Type": "application/json"}
    key = secret("ai_api_key")
    if key:
        headers["Authorization"] = f"Bearer {key}"
    try:
        r = httpx.post(url.rstrip("/") + "/chat/completions", headers=headers, timeout=120,
                       json={"model": model, "temperature": 0,
                             "messages": [{"role": "user", "content": prompt}]})
        r.raise_for_status()
        return str(r.json()["choices"][0]["message"]["content"])
    except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError):
        return None


def _anthropic(prompt: str, model: str) -> str | None:
    """The Messages API through the official SDK. A refusal or an error gives None, and the caller's
    own fallback (the template) is used."""
    try:
        import anthropic
    except ImportError:
        return None
    key = secret("ai_api_key")
    try:
        client = anthropic.Anthropic(api_key=key) if key else anthropic.Anthropic()
        response = client.messages.create(model=model, max_tokens=16000,
                                          messages=[{"role": "user", "content": prompt}])
    except anthropic.APIError:
        return None
    if response.stop_reason == "refusal":
        return None
    return "".join(b.text for b in response.content if b.type == "text") or None


def hint_files(root: Path, settings: dict[str, Any]) -> tuple[set[str], dict[str, Any]]:
    url = endpoint(settings)
    model = settings.get("model", "")
    sensitive = settings.get("sensitive", True)
    meta: dict[str, Any] = {"endpoint": urlsplit(url).netloc, "model": model, "sensitive": sensitive,
                            "role": "suggests files to look at; never creates findings"}
    if not url or not model:
        meta["error"] = "AI enabled but no endpoint or model configured"
        return set(), meta
    local = is_local(url)
    if sensitive and not local:
        meta["error"] = "sensitive mode refuses a remote endpoint"
        return set(), meta
    root = root.resolve()
    exts = ext_map()
    files = [p for p in iter_files(root) if p.suffix.lower() in exts][:MAX_PATHS]
    rels = [p.relative_to(root).as_posix() if root.is_dir() else p.name for p in files]
    lines = []
    for p, rel in zip(files, rels, strict=True):
        if local:
            t = read_text(p, 200_000) or ""
            head = " | ".join(sanitise_line(x, 120) for x in t.splitlines()[:SNIPPET_LINES] if x.strip())
            lines.append(f"{rel}: {head[:600]}")
        else:
            lines.append(rel)
    prompt = ("List the files below that are likely to implement or call cryptography (key exchange, "
              "signatures, encryption, hashing, TLS or SSH configuration). Answer with a JSON array of paths "
              "only.\n\n" + "\n".join(lines))
    text = chat(prompt, settings, checked=True)
    if text is None:
        meta["error"] = "AI request failed"
        return set(), meta
    m = re.search(r"\[.*\]", text, re.S)
    try:
        suggested = {str(x) for x in json.loads(m.group(0))} if m else set()
    except ValueError:
        suggested = set()
    known = set(rels)
    hints = suggested & known
    meta.update({"files_sent": len(rels), "content_sent": local, "suggested": sorted(hints)[:500],
                 "ignored_unknown_paths": len(suggested - known)})
    return hints, meta
