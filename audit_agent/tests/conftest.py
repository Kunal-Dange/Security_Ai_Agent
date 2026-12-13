import os

os.environ.setdefault("ALLOWED_HOSTS", "127.0.0.1,localhost,testserver")

import pytest

from app import config


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    # Never call Claude or write to the real database from unit tests.
    monkeypatch.setattr(config, "AI_EVALUATION", "off")
    monkeypatch.setattr(config, "AI_PROVIDER", "off")
    import app.store as store
    monkeypatch.setattr(store, "DATABASE_PATH", str(tmp_path / "audits.db"))
