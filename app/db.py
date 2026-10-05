"""
AEGIS persistence layer — SQLite (WAL) for scans, findings, vault manifest and
an append-only audit log. One connection per thread; writes are serialized.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time

_local = threading.local()
_write_lock = threading.Lock()
DB_PATH = os.environ.get("AEGIS_DB", "/data/aegis.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY, started REAL, finished REAL, root TEXT, phase TEXT,
  files INTEGER, dirs INTEGER, bytes INTEGER, errors INTEGER, findings INTEGER, summary TEXT
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT, scan_id TEXT, severity TEXT, category TEXT, status TEXT, data TEXT,
  PRIMARY KEY (id, scan_id)
);
CREATE INDEX IF NOT EXISTS ix_findings_scan ON findings(scan_id);
CREATE TABLE IF NOT EXISTS vault (
  id TEXT PRIMARY KEY, finding_id TEXT, original_path TEXT, display_path TEXT,
  vault_path TEXT, kind TEXT, size INTEGER, sha256 TEXT, mode INTEGER, uid INTEGER, gid INTEGER,
  category TEXT, title TEXT, quarantined REAL, state TEXT
);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, actor TEXT, action TEXT,
  target TEXT, result TEXT, detail TEXT
);
CREATE TABLE IF NOT EXISTS ignores (path TEXT PRIMARY KEY, added REAL, reason TEXT);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
"""

# Scan history kept on disk; older scans (and their findings) are pruned.
KEEP_SCANS = max(1, int(os.environ.get("AEGIS_KEEP_SCANS", "20") or 20))


def conn() -> sqlite3.Connection:
    c = getattr(_local, "conn", None)
    if c is None:
        os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
        c = sqlite3.connect(DB_PATH, timeout=30, check_same_thread=False)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.executescript(SCHEMA)
        _local.conn = c
    return c


def write(sql: str, args: tuple = ()):
    with _write_lock:
        c = conn()
        with c:  # commit, or roll back on error so a failed write never holds the write lock
            c.execute(sql, args)


def many(sql: str, rows: list[tuple]):
    with _write_lock:
        c = conn()
        with c:
            c.executemany(sql, rows)


def query(sql: str, args: tuple = ()) -> list[dict]:
    return [dict(r) for r in conn().execute(sql, args).fetchall()]


def audit(action: str, target: str, result: str, detail: str = "", actor: str = "operator"):
    write("INSERT INTO audit (ts, actor, action, target, result, detail) VALUES (?,?,?,?,?,?)",
          (time.time(), actor, action, target, result, detail))


def save_scan(progress: dict, root: str, findings: list[dict], summary: dict):
    with _write_lock:
        c = conn()
        with c:  # one transaction: a scan is never visible without its findings
            c.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                      (progress["scan_id"], progress["started"], progress["finished"], root, progress["phase"],
                       progress["files"], progress["dirs"], progress["bytes_seen"], progress["errors"],
                       len(findings), json.dumps(summary)))
            c.executemany("INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?)",
                          [(f["id"], progress["scan_id"], f["severity"], f["category"], f["status"], json.dumps(f))
                           for f in findings])
            old = [r[0] for r in c.execute("SELECT id FROM scans ORDER BY started DESC LIMIT -1 OFFSET ?", (KEEP_SCANS,))]
            for sid in old:
                c.execute("DELETE FROM findings WHERE scan_id=?", (sid,))
                c.execute("DELETE FROM scans WHERE id=?", (sid,))


def set_status_under(scan_id: str, path: str, status: str, only: set[str] | None = None):
    """Set the status of the finding at `path` and of every finding beneath it."""
    prefix = path.rstrip("/") + "/"
    for f in findings_for(scan_id):
        fp = f.get("path") or ""
        if (fp == path or fp.startswith(prefix)) and (only is None or f.get("status") in only):
            update_finding_status(f["id"], scan_id, status)


def update_finding_status(finding_id: str, scan_id: str, status: str):
    rows = query("SELECT data FROM findings WHERE id=? AND scan_id=?", (finding_id, scan_id))
    if not rows:
        return
    data = json.loads(rows[0]["data"])
    data["status"] = status
    write("UPDATE findings SET status=?, data=? WHERE id=? AND scan_id=?",
          (status, json.dumps(data), finding_id, scan_id))


def latest_scan() -> dict | None:
    r = query("SELECT * FROM scans ORDER BY started DESC LIMIT 1")
    return r[0] if r else None


def findings_for(scan_id: str) -> list[dict]:
    return [json.loads(r["data"]) for r in query("SELECT data FROM findings WHERE scan_id=?", (scan_id,))]


def ignored_paths() -> set[str]:
    return {r["path"] for r in query("SELECT path FROM ignores")}
