import os
import shutil

import pytest

from tests.fixtures import build


@pytest.fixture()
def host(tmp_path, monkeypatch):
    root = tmp_path / "host"
    expect = build(str(root))
    data = tmp_path / "data"
    monkeypatch.setenv("NOSI_DB", str(data / "nosi.db"))
    monkeypatch.setenv("NOSI_VAULT", str(data / "vault"))
    monkeypatch.setenv("NOSI_ROOT", str(root))
    monkeypatch.setenv("NOSI_ALLOWED_HOSTS", "testserver")
    monkeypatch.delenv("NOSI_TOKEN", raising=False)
    monkeypatch.delenv("NOSI_READ_ONLY", raising=False)
    # re-import modules so env vars take effect
    import importlib
    import app.db, app.actions, app.main
    app.db._local.__dict__.clear()
    importlib.reload(app.db)
    importlib.reload(app.actions)
    importlib.reload(app.main)
    yield str(root), expect
    shutil.rmtree(tmp_path, ignore_errors=True)
