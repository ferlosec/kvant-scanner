"""User configuration and credentials.

Credentials come from environment variables or an owner-only config file
(config.yaml in the user config directory). KVANT refuses a config file that
other users can read. Credentials are never logged or written to results.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Any


def user_config_dir(app: str, appauthor: bool = False) -> str:
    from kvant import paths

    return paths.user_dir("config", app)


def user_data_dir(app: str, appauthor: bool = False) -> str:
    from kvant import paths

    return paths.user_dir("data", app)

SECRET_KEYS = ("github_token", "registry_token", "webhook_secret", "ai_api_key", "azure_token", "gcp_token",
               "vault_token", "k8s_token")
# environment variable names, not values
ENV = {"github_token": "KVANT_GITHUB_TOKEN", "registry_token": "KVANT_REGISTRY_TOKEN",  # nosec B105
       "webhook_secret": "KVANT_WEBHOOK_SECRET", "ai_api_key": "KVANT_AI_API_KEY",  # nosec B105
       "azure_token": "KVANT_AZURE_TOKEN", "gcp_token": "KVANT_GCP_TOKEN", "vault_token": "KVANT_VAULT_TOKEN",  # nosec B105
       "k8s_token": "KVANT_K8S_TOKEN"}  # nosec B105
# Standard variable names read when the KVANT_ one is unset.
ALT_ENV = {"vault_token": "VAULT_TOKEN", "gcp_token": "GOOGLE_OAUTH_ACCESS_TOKEN"}  # nosec B105


class ConfigError(Exception):
    pass


def config_dir() -> Path:
    return Path(os.environ.get("KVANT_CONFIG_DIR") or user_config_dir("kvant", appauthor=False))


def data_dir() -> Path:
    d = Path(os.environ.get("KVANT_HOME") or user_data_dir("kvant", appauthor=False))
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    return d


LEGACY_APPS = ("crqc", "surt")  # earlier names, newest first; config, data and history move over once


def migrate_legacy() -> list[str]:
    """Copy the config and data directories of an earlier name to the KVANT ones on first run.

    Only when no override is set and the new directory does not exist yet. The newest
    earlier name that has data wins. The old directories are left as they were.
    Returns what was copied."""
    moved = []
    kinds = []
    if not os.environ.get("KVANT_CONFIG_DIR"):
        kinds.append(user_config_dir)
    if not os.environ.get("KVANT_HOME"):
        kinds.append(user_data_dir)
    for where in kinds:
        new = Path(where("kvant", appauthor=False))
        if new.exists():
            continue
        for app in LEGACY_APPS:
            old = Path(where(app, appauthor=False))
            if old.is_dir() and any(old.iterdir()):
                new.parent.mkdir(parents=True, exist_ok=True)
                import shutil

                shutil.copytree(old, new, symlinks=True)
                if os.name == "posix":
                    os.chmod(new, 0o700)
                moved.append(f"{old} -> {new}")
                break
    return moved


def load() -> dict[str, Any]:
    p = config_dir() / "config.yaml"
    if not p.is_file():
        return {}
    if os.name == "posix":
        mode = p.stat().st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise ConfigError(f"{p} is readable by other users; run: chmod 600 {p}")
    import yaml

    doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    if not isinstance(doc, dict):
        raise ConfigError(f"{p}: must be a mapping")
    return doc


def secret(name: str) -> str | None:
    v = os.environ.get(ENV[name]) or (os.environ.get(ALT_ENV[name]) if name in ALT_ENV else None)
    if v:
        return v
    try:
        return load().get(name)
    except ConfigError:
        raise


def redact(d: Any) -> Any:
    if isinstance(d, dict):
        return {k: ("***" if k in SECRET_KEYS or "token" in k.lower() or "secret" in k.lower() or "password" in k.lower()
                    else redact(v)) for k, v in d.items()}
    if isinstance(d, list):
        return [redact(x) for x in d]
    return d
