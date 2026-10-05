import os
import time

import pytest
from fastapi.testclient import TestClient


def wait_scan(c, timeout=30):
    t = time.time()
    while time.time() - t < timeout:
        p = c.get("/api/status").json()["progress"]
        if p["phase"] in ("complete", "cancelled") or p["phase"].startswith("error"):
            return p
        time.sleep(0.1)
    raise AssertionError("scan timeout")


@pytest.fixture()
def client(host):
    import app.main
    c = TestClient(app.main.app)
    r = c.post("/api/scan", json={"include_processes": False, "include_network": False})
    assert r.status_code == 200
    assert wait_scan(c)["phase"] == "complete"
    return c, host


def by_path(c, suffix):
    for f in c.get("/api/findings").json()["findings"]:
        if f["display_path"].endswith(suffix):
            return f
    raise AssertionError(suffix)


def test_dashboard_served(client):
    c, _ = client
    r = c.get("/")
    assert r.status_code == 200 and "AEGIS" in r.text
    assert "Content-Security-Policy" in r.headers


def test_summary(client):
    c, _ = client
    s = c.get("/api/summary").json()["summary"]
    assert s["severity"]["critical"] >= 4 and s["ghosts"] == 3 and s["risk"] > 50


def test_quarantine_restore_roundtrip(client):
    c, (root, expect) = client
    f = by_path(c, "libgl.so.cache")
    original = open(expect["tmp_ghost"], "rb").read()
    r = c.post("/api/action", json={"ids": [f["id"]], "action": "quarantine"}).json()
    assert r["ok"] == 1, r
    assert not os.path.exists(expect["tmp_ghost"])
    item = c.get("/api/vault").json()["items"][0]
    assert item["state"] == "quarantined" and len(item["sha256"]) == 64
    assert os.stat(item["vault_path"]).st_mode & 0o777 == 0  # locked down
    assert c.post(f"/api/vault/{item['id']}/restore").status_code == 200
    assert open(expect["tmp_ghost"], "rb").read() == original


def test_purge_requires_confirmation(client):
    c, (root, expect) = client
    f = by_path(c, "report_final.pdf")
    c.post("/api/action", json={"ids": [f["id"]], "action": "quarantine"})
    vid = c.get("/api/vault").json()["items"][0]["id"]
    assert c.post(f"/api/vault/{vid}/purge", json={"confirm": "nope"}).status_code == 400
    r = c.post(f"/api/vault/{vid}/purge", json={"confirm": "DELETE"})
    assert r.status_code == 200 and r.json()["bytes"] > 0
    assert c.get("/api/vault").json()["items"][0]["state"] == "purged"


def test_delete_requires_confirmation(client):
    c, (root, expect) = client
    f = by_path(c, "chroma.sqlite3")
    assert c.post("/api/action", json={"ids": [f["id"]], "action": "delete"}).status_code == 400
    r = c.post("/api/action", json={"ids": [f["id"]], "action": "delete", "confirm": "DELETE"}).json()
    assert r["ok"] == 1 and not os.path.exists(expect["chroma"])


def test_disable_persistence(client):
    c, (root, expect) = client
    f = by_path(c, "ollama.service")
    r = c.post("/api/action", json={"ids": [f["id"]], "action": "disable"}).json()
    assert r["ok"] == 1
    assert os.path.exists(expect["systemd"] + ".aegis-disabled") and not os.path.exists(expect["systemd"])


def test_guard_rails(host):
    from app.actions import Actions, ActionError
    root, _ = host
    a = Actions(root)  # no scan has run: home directories must still be recognised
    for target in (root, os.path.join(root, "etc"), os.path.join(root, "home/zack"), "/etc/passwd"):
        with pytest.raises(ActionError):
            a.quarantine({"path": target, "id": "x"})


def test_blocklist_apply_and_remove(client):
    c, (root, _) = client
    r = c.post("/api/blocklist", json={"providers": ["OpenAI", "Anthropic"]})
    assert r.status_code == 200, r.text
    hosts = open(os.path.join(root, "etc/hosts")).read()
    assert "0.0.0.0 api.openai.com" in hosts and "127.0.0.1 localhost" in hosts
    assert set(c.get("/api/blocklist").json()["active"]) == {"OpenAI", "Anthropic"}
    c.post("/api/blocklist", json={"providers": []})
    hosts = open(os.path.join(root, "etc/hosts")).read()
    assert "api.openai.com" not in hosts and "127.0.0.1 localhost" in hosts


def test_killswitch(client):
    c, (root, expect) = client
    assert c.post("/api/killswitch", json={"confirm": "yes"}).status_code == 400
    r = c.post("/api/killswitch", json={"confirm": "NEUTRALIZE", "min_severity": "high"}).json()
    assert r["quarantined"] >= 6 and r["disabled"] == 2 and r["blocked"] >= 40, r
    for k in ("tmp_ghost", "masquerade_ghost", "masquerade_pdf", "ollama_blob", "env_secrets"):
        assert not os.path.exists(expect[k]), k
    # medium-and-below are untouched
    assert os.path.exists(expect["chroma"])
    s = c.get("/api/summary").json()["summary"]
    assert s["severity"]["critical"] == 0 and s["severity"]["high"] == 0
    audit = [e["action"] for e in c.get("/api/audit").json()["entries"]]
    assert "killswitch.engage" in audit and "killswitch.complete" in audit


def test_reports(client):
    c, _ = client
    assert c.get("/api/report?fmt=csv").text.startswith("severity,")
    assert c.get("/api/report").json()["summary"]["total"] > 10


def test_crontab_disable_is_line_level(client):
    c, (root, expect) = client
    with open(expect["cron"], "ab") as fh:
        fh.write(b"0 3 * * * /usr/local/bin/backup.sh\n")
    f = by_path(c, "crontabs/zack")
    r = c.post("/api/action", json={"ids": [f["id"]], "action": "disable"}).json()
    assert r["ok"] == 1, r
    text = open(expect["cron"]).read()
    assert "# AEGIS-DISABLED: @reboot" in text and "\n0 3 * * * /usr/local/bin/backup.sh" in text
    vid = [i for i in c.get("/api/vault").json()["items"] if i["kind"] == "lines"][0]["id"]
    assert c.post(f"/api/vault/{vid}/restore").status_code == 200
    assert open(expect["cron"]).read().startswith("@reboot")


def test_rescan_ignores_neutralized(client):
    c, (root, expect) = client
    f = by_path(c, "ollama.service")
    c.post("/api/action", json={"ids": [f["id"]], "action": "disable"})
    c.post("/api/scan", json={"include_processes": False, "include_network": False})
    wait_scan(c)
    paths = [x["display_path"] for x in c.get("/api/findings").json()["findings"]]
    assert not any(p.endswith(".aegis-disabled") for p in paths)
