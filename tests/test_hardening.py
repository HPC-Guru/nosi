"""Regression tests for the safety and security properties AEGIS promises."""
import errno
import os
import shutil
import sqlite3
import subprocess
import sys

import pytest

from tests.test_api import by_path, client, wait_scan  # noqa: F401  (client is a fixture)

OLLAMA_BLOB = "sha256-6a0746a1ec1aef3e7ec53868f220ff6e389f6f8ef87a01d77c96807de94ca2aa"


# ------------------------------------------------------------ API surface
def test_rejects_unknown_host_and_cross_origin(client):
    c, _ = client
    assert c.get("/api/health", headers={"host": "evil.example"}).status_code == 400
    assert c.post("/api/scan/cancel", headers={"origin": "http://evil.example"}).status_code == 403
    assert c.post("/api/scan/cancel", headers={"origin": "http://testserver"}).status_code == 200


def test_token_and_read_only(client, monkeypatch):
    import app.main
    c, _ = client
    f = by_path(c, "chroma.sqlite3")
    monkeypatch.setattr(app.main, "TOKEN", "s3cret")
    assert c.get("/api/findings").status_code == 401
    assert c.get("/api/findings", headers={"X-AEGIS-Token": "wrong"}).status_code == 401
    assert c.get("/api/findings", headers={"X-AEGIS-Token": "s3cret"}).status_code == 200
    assert c.get("/api/health").status_code == 200  # stays open for the container healthcheck
    monkeypatch.setattr(app.main, "TOKEN", "")
    monkeypatch.setattr(app.main, "READ_ONLY", True)
    assert c.post("/api/action", json={"ids": [f["id"]], "action": "quarantine"}).status_code == 403
    assert c.post("/api/killswitch", json={"confirm": "NEUTRALIZE"}).status_code == 403


def test_docs_ui_disabled_but_schema_served(client):
    c, _ = client
    assert c.get("/api/docs").status_code == 404
    assert c.get("/api/openapi.json").json()["info"]["title"].startswith("AEGIS")


def test_input_validation(client):
    c, _ = client
    assert c.get("/api/blocklist/export", params={"fmt": "x\r\nSet-Cookie: a=b"}).status_code == 400
    assert c.get("/api/report?fmt=xml").status_code == 400
    assert c.post("/api/action", json={"ids": [], "action": "explode"}).status_code == 400
    assert c.post("/api/killswitch", json={"confirm": "NEUTRALIZE", "min_severity": "bogus"}).status_code == 400
    assert c.post("/api/scan", json={"subpath": "../../etc"}).status_code == 400
    r = c.post("/api/action", json={"ids": ["nope"], "action": "quarantine"}).json()
    assert r["ok"] == 0 and r["failed"] == 1


def test_actions_refused_while_scanning(client, monkeypatch):
    import app.main
    c, _ = client
    f = by_path(c, "chroma.sqlite3")

    class Busy:
        def is_alive(self):
            return True
    monkeypatch.setitem(app.main._state, "thread", Busy())
    assert c.post("/api/action", json={"ids": [f["id"]], "action": "quarantine"}).status_code == 409
    assert c.post("/api/killswitch", json={"confirm": "NEUTRALIZE"}).status_code == 409
    assert c.post("/api/scan", json={}).status_code == 409


def test_csv_export_neutralises_formulas():
    import app.main
    assert app.main._csv_safe("=cmd|' /C calc'!A0").startswith("'=")
    assert app.main._csv_safe("/home/zack/model.gguf") == "/home/zack/model.gguf"
    assert app.main._csv_safe(42) == 42


def test_every_finding_explains_itself_and_offers_a_fix(client):
    from app import signatures as S
    from app.guidance import _BY_CATEGORY
    c, _ = client
    assert set(_BY_CATEGORY) == set(S.CATEGORIES)
    fs = c.get("/api/findings").json()["findings"]
    assert len(fs) > 10
    for f in fs:
        assert len(f["what"]) > 40 and f["impact"], f["title"]
        fix = f["fix"]
        assert fix["summary"] and len(fix["steps"]) >= 2, f["title"]
        assert fix["action"] is None or fix["action"] in f["actions"] + ["delete"], f["title"]
    cred = by_path(c, "rag-app/.env")
    assert "Revoke" in cred["fix"]["summary"] and cred["fix"]["action"] == "quarantine"
    assert by_path(c, "ollama.service")["fix"]["action"] == "disable"
    assert "recommended_fix" in c.get("/api/report?fmt=csv").text.splitlines()[0]


def test_guidance_for_live_findings():
    from app.guidance import explain
    proc = explain({"category": "process", "kind": "process", "pid": 42, "size": 2 << 30, "product": "ollama",
                    "actions": ["kill", "ignore"], "evidence": ["Model weights loaded by this process: /m.gguf"]})
    assert proc["fix"]["action"] == "kill" and any("model loaded" in i for i in proc["impact"])
    port = explain({"category": "network", "kind": "port", "port": 11434, "pid": None, "path": "port:11434",
                    "title": "Ollama API listening on :11434", "actions": ["kill", "ignore"], "confidence": 90,
                    "evidence": ["Bound to all interfaces — reachable from the network, not just localhost"]})
    assert port["fix"]["action"] == "ignore" and any("other devices" in i for i in port["impact"])
    assert "not visible" in port["fix"]["steps"][0]
    big = explain({"category": "ai_cache", "kind": "dir", "size": 40 << 30, "product": "Ollama",
                   "actions": ["quarantine", "disable", "ignore"], "evidence": []})
    assert big["fix"]["action"] == "disable"


# ------------------------------------------------------------ state stays truthful
def test_restore_reactivates_finding(client):
    c, _ = client
    f = by_path(c, "report_final.pdf")
    c.post("/api/action", json={"ids": [f["id"]], "action": "quarantine"})
    assert by_path(c, "report_final.pdf")["status"] == "quarantined"
    vid = c.get("/api/vault").json()["items"][0]["id"]
    assert c.post(f"/api/vault/{vid}/restore").status_code == 200
    assert by_path(c, "report_final.pdf")["status"] == "active"
    assert c.post(f"/api/vault/{vid}/restore").status_code == 400  # already released


def test_allow_list_roundtrip(client):
    c, _ = client
    f = by_path(c, "chroma.sqlite3")
    assert c.post("/api/action", json={"ids": [f["id"]], "action": "ignore"}).json()["ok"] == 1
    assert f["id"] not in [x["id"] for x in c.get("/api/findings").json()["findings"]]
    items = c.get("/api/ignores").json()["items"]
    assert len(items) == 1 and items[0]["display_path"].endswith("chroma.sqlite3")
    assert c.post("/api/ignores/remove", json={"path": items[0]["path"]}).status_code == 200
    assert by_path(c, "chroma.sqlite3")["status"] == "active"
    assert c.post("/api/ignores/remove", json={"path": items[0]["path"]}).status_code == 404


def test_audit_log_is_append_only_and_history_is_pruned(client, monkeypatch):
    import app.db
    c, _ = client
    with pytest.raises(sqlite3.DatabaseError):
        app.db.write("DELETE FROM audit")
    with pytest.raises(sqlite3.DatabaseError):
        app.db.write("UPDATE audit SET result='tampered'")
    monkeypatch.setattr(app.db, "KEEP_SCANS", 1)
    c.post("/api/scan", json={"include_processes": False, "include_network": False})
    assert wait_scan(c)["phase"] == "complete"
    assert len(app.db.query("SELECT id FROM scans")) == 1
    assert len(app.db.query("SELECT DISTINCT scan_id FROM findings")) == 1


# ------------------------------------------------------------ destructive paths
def _force_cross_device(monkeypatch):
    """Host and vault are different filesystems in a real deployment: rename() fails with EXDEV."""
    def exdev(*a, **k):
        raise OSError(errno.EXDEV, "Invalid cross-device link")
    monkeypatch.setattr(os, "rename", exdev)


def test_directory_quarantine_is_faithful_and_never_follows_symlinks(client, monkeypatch):
    c, (root, expect) = client
    home = os.path.join(root, "home/zack")
    victim = os.path.join(home, "Documents/thesis.txt")
    with open(victim, "w") as fh:
        fh.write("important")
    os.chmod(victim, 0o640)
    key = os.path.join(home, ".ollama/id_ed25519")
    os.chmod(key, 0o600)
    os.symlink(victim, os.path.join(home, ".ollama/link-to-thesis"))
    _force_cross_device(monkeypatch)

    f = by_path(c, "/home/zack/.ollama")
    assert c.post("/api/action", json={"ids": [f["id"]], "action": "quarantine"}).json()["ok"] == 1
    assert not os.path.exists(os.path.join(home, ".ollama"))
    # the link's target lives outside the artifact: untouched
    assert os.stat(victim).st_mode & 0o777 == 0o640 and open(victim).read() == "important"
    # findings that lived inside the directory went with it
    assert by_path(c, OLLAMA_BLOB)["status"] == "quarantined"

    item = c.get("/api/vault").json()["items"][0]
    assert os.stat(os.path.join(item["vault_path"], "id_ed25519")).st_mode & 0o777 == 0
    assert c.post(f"/api/vault/{item['id']}/restore").status_code == 200
    assert os.stat(key).st_mode & 0o777 == 0o600                       # exact modes come back
    assert os.path.islink(os.path.join(home, ".ollama/link-to-thesis"))
    with open(expect["ollama_blob"], "rb") as fh:
        assert fh.read(4) == b"GGUF"
    assert by_path(c, "/home/zack/.ollama")["status"] == "active"
    assert by_path(c, OLLAMA_BLOB)["status"] == "active"
    assert not os.path.exists(os.path.dirname(item["vault_path"]))


def test_failed_quarantine_leaves_source_intact(client, monkeypatch):
    import app.actions
    c, (root, expect) = client
    _force_cross_device(monkeypatch)

    def boom(*a, **k):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(shutil, "copy2", boom)
    f = by_path(c, "report_final.pdf")
    r = c.post("/api/action", json={"ids": [f["id"]], "action": "quarantine"}).json()
    assert r["ok"] == 0 and "No space" in r["results"][0]["error"]
    assert os.path.exists(expect["masquerade_pdf"])
    assert c.get("/api/vault").json()["items"] == []
    assert os.listdir(app.actions.VAULT_DIR) == []  # no orphaned partial payload
    assert by_path(c, "report_final.pdf")["status"] == "active"


def test_quarantine_refused_when_vault_is_full(client, monkeypatch):
    from collections import namedtuple
    c, (root, expect) = client
    _force_cross_device(monkeypatch)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: namedtuple("U", "total used free")(10, 10, 0))
    f = by_path(c, "report_final.pdf")
    r = c.post("/api/action", json={"ids": [f["id"]], "action": "quarantine"}).json()
    assert r["ok"] == 0 and "Not enough free space" in r["results"][0]["error"]
    assert os.path.exists(expect["masquerade_pdf"])


def test_delete_does_not_overwrite_through_links(client):
    c, (root, _) = client
    home = os.path.join(root, "home/zack")
    victim = os.path.join(home, "Documents/taxes.txt")
    with open(victim, "w") as fh:
        fh.write("keep me")
    os.symlink(victim, os.path.join(home, ".autogpt/workspace/soft"))
    os.link(victim, os.path.join(home, ".autogpt/workspace/hard"))
    f = by_path(c, "/home/zack/.autogpt")
    r = c.post("/api/action", json={"ids": [f["id"]], "action": "delete", "confirm": "DELETE"}).json()
    assert r["ok"] == 1 and not os.path.exists(os.path.join(home, ".autogpt"))
    assert open(victim).read() == "keep me"


def test_disable_directory_roundtrip(client):
    c, (root, _) = client
    home = os.path.join(root, "home/zack")
    os.chmod(os.path.join(home, ".cursor/mcp.json"), 0o640)
    f = by_path(c, "/home/zack/.cursor")
    assert c.post("/api/action", json={"ids": [f["id"]], "action": "disable"}).json()["ok"] == 1
    assert os.path.isdir(os.path.join(home, ".cursor.aegis-disabled")) and not os.path.exists(os.path.join(home, ".cursor"))
    vid = [i for i in c.get("/api/vault").json()["items"] if i["kind"] == "disabled"][0]["id"]
    assert c.post(f"/api/vault/{vid}/restore").status_code == 200
    assert os.stat(os.path.join(home, ".cursor/mcp.json")).st_mode & 0o777 == 0o640


def test_kill_refuses_recycled_pid(host):
    import psutil
    from app.actions import ActionError, Actions
    root, _ = host
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        started = psutil.Process(proc.pid).create_time()
        a = Actions(root)
        with pytest.raises(ActionError, match="different process"):
            a.kill({"pid": proc.pid, "mtime": started - 3600})
        assert proc.poll() is None
        assert a.kill({"pid": proc.pid, "mtime": started}, grace=3)["killed"] == proc.pid
        proc.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()


def test_process_patterns_need_word_boundaries():
    from app import signatures as S
    for benign in ("trojan-scan", "realms", "raider"):
        assert not S.AI_PROCESS_PATTERNS.search(benign), benign
    for ai in ("ollama", "jan", "lms", "aider", "llama-server"):
        assert S.AI_PROCESS_PATTERNS.search(ai), ai
