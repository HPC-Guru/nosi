import os
import shutil

import pytest

from tests.fixtures import build


@pytest.fixture()
def host(tmp_path, monkeypatch):
    root = tmp_path / "host"
    expect = build(str(root))
    data = tmp_path / "data"
    monkeypatch.setenv("AEGIS_DB", str(data / "aegis.db"))
    monkeypatch.setenv("AEGIS_VAULT", str(data / "vault"))
    monkeypatch.setenv("AEGIS_ROOT", str(root))
    monkeypatch.setenv("AEGIS_ALLOWED_HOSTS", "testserver")
    monkeypatch.delenv("AEGIS_TOKEN", raising=False)
    monkeypatch.delenv("AEGIS_READ_ONLY", raising=False)
    # re-import modules so env vars take effect
    import importlib
    import app.db, app.actions, app.main
    app.db._local.__dict__.clear()
    importlib.reload(app.db)
    importlib.reload(app.actions)
    importlib.reload(app.main)
    yield str(root), expect
    shutil.rmtree(tmp_path, ignore_errors=True)
