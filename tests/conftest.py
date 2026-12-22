import os
import sys
from pathlib import Path

import pytest

FIX = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("KVANT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("KVANT_CONFIG_DIR", str(tmp_path / "cfg"))
    monkeypatch.setenv("KVANT_DATA_DIR", str(tmp_path / "data"))
    from kvant import datastore

    datastore.clear_cache()
    yield


@pytest.fixture
def fixtures():
    return FIX


def pytest_configure(config):
    sys.path.insert(0, str(Path(__file__).parent))
    os.environ.setdefault("NO_COLOR", "1")
