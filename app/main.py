"""
AEGIS API server — FastAPI backend + static dashboard.

Run:  uvicorn app.main:app --host 0.0.0.0 --port 8765
"""
from __future__ import annotations

import csv
import hmac
import io
import json
import logging
import math
import os
import threading
import time
import uuid
from collections import Counter
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import db
from . import signatures as S
from .actions import ActionError, Actions
from .guidance import explain
from .scanner import ScanConfig, ScanProgress, Scanner

VERSION = "1.0.0"
ROOT = os.path.abspath(os.environ.get("AEGIS_ROOT", "/host"))
TOKEN = os.environ.get("AEGIS_TOKEN", "")
READ_ONLY = os.environ.get("AEGIS_READ_ONLY", "0") == "1"
# Host names this API answers to. Anything else is rejected, which stops DNS-rebinding
# attacks (a web page pointing its own domain at 127.0.0.1 to reach this API).
ALLOWED_HOSTS = {h.strip().lower() for h in
                 os.environ.get("AEGIS_ALLOWED_HOSTS", "").split(",") if h.strip()} or {"127.0.0.1", "localhost", "[::1]"}
STATIC = os.path.join(os.path.dirname(__file__), "static")
RUNNING_PHASES = ("starting", "filesystem", "ghost-copies", "processes", "network")

logging.basicConfig(level=os.environ.get("AEGIS_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("aegis")

# The interactive docs UI is disabled: it loads scripts from a CDN, which AEGIS never does.
app = FastAPI(title="AEGIS — AI Artifact Neutralizer", version=VERSION,
              docs_url=None, redoc_url=None, openapi_url="/api/openapi.json")
app.mount("/static", StaticFiles(directory=STATIC), name="static")

_state = {"progress": ScanProgress(), "scanner": None, "thread": None, "live": []}
_lock = threading.Lock()
_action_lock = threading.Lock()   # one destructive operation at a time


# --------------------------------------------------------------------------- #
def auth(x_aegis_token: str | None = Header(default=None)):
    if TOKEN and not hmac.compare_digest((x_aegis_token or "").encode(), TOKEN.encode()):
        raise HTTPException(401, "Invalid or missing X-AEGIS-Token")


def writable():
    if READ_ONLY:
        raise HTTPException(403, "AEGIS is running in read-only mode (AEGIS_READ_ONLY=1)")


def scan_running() -> bool:
    t = _state.get("thread")
    return bool(t and t.is_alive())


def idle():
    if scan_running():
        raise HTTPException(409, "A scan is running. Wait for it to finish, or cancel it, before taking action")


def _hostname(netloc: str) -> str:
    netloc = netloc.lower()
    if netloc.startswith("["):
        return netloc[:netloc.find("]") + 1]
    return netloc.split(":")[0]


@app.middleware("http")
async def request_guard(request: Request, call_next):
    host = request.headers.get("host", "")
    if "*" not in ALLOWED_HOSTS and _hostname(host) not in ALLOWED_HOSTS:
        return JSONResponse({"detail": "Host not allowed. Add it to AEGIS_ALLOWED_HOSTS"}, status_code=400)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc.lower() != host.lower():
            return JSONResponse({"detail": "Cross-origin request refused"}, status_code=403)
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    if request.url.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    elif request.url.path.startswith("/static/") and not request.url.path.startswith("/static/fonts/"):
        resp.headers["Cache-Control"] = "no-cache"  # revalidate, so an upgraded image never serves a stale dashboard
    return resp


def _actions() -> Actions:
    sc = _state.get("scanner")
    return Actions(ROOT, sc.homes if sc else [])


def capabilities() -> dict:
    pid_host = False
    try:
        with open("/proc/1/cmdline", "rb") as fh:
            init = os.path.basename(fh.read().split(b"\0")[0].decode(errors="replace"))
        # In a private PID namespace PID 1 is our own entrypoint, not the host's init.
        pid_host = bool(init) and not init.startswith(("uvicorn", "python", "tini", "dumb-init", "docker-init", "sh", "bash", "pytest"))
    except OSError:
        pass
    return {
        "root": ROOT,
        "root_exists": os.path.isdir(ROOT),
        "root_writable": os.access(ROOT, os.W_OK),
        "pid_namespace_host": pid_host,
        "read_only_mode": READ_ONLY,
        "token_required": bool(TOKEN),
        "version": VERSION,
    }


def risk_score(findings: list[dict]) -> int:
    w = {"critical": 25, "high": 8, "medium": 2, "low": 0.5, "info": 0}
    x = sum(w[f["severity"]] for f in findings if f.get("status") == "active")
    return int(round(100 * (1 - math.exp(-x / 60))))


def summarize(findings: list[dict]) -> dict:
    active = [f for f in findings if f.get("status") == "active"]
    sev = Counter(f["severity"] for f in active)
    cat = Counter(f["category"] for f in active)
    cat_bytes = Counter()
    for f in active:
        if f["kind"] in ("file", "dir"):
            cat_bytes[f["category"]] += f.get("size", 0)
    products = Counter(f["product"] for f in active if f.get("product"))
    dirs = [f["path"].rstrip("/") + "/" for f in active if f["kind"] == "dir"]
    disk = sum(f.get("size", 0) for f in active if f["kind"] == "dir")
    disk += sum(f.get("size", 0) for f in active
                if f["kind"] in ("file", "persistence") and not any(f["path"].startswith(d) for d in dirs))
    return {
        "total": len(findings),
        "active": len(active),
        "neutralized": len(findings) - len(active),
        "severity": {k: sev.get(k, 0) for k in S.SEVERITY_ORDER},
        "category": {k: cat.get(k, 0) for k in S.CATEGORIES},
        "category_bytes": dict(cat_bytes),
        "bytes": disk,
        "ghosts": cat.get("ghost_copy", 0),
        "masquerades": sum(1 for f in active if f.get("disguised")),
        "processes": cat.get("process", 0),
        "listeners": cat.get("network", 0),
        "credentials": cat.get("credential", 0),
        "persistence": cat.get("persistence", 0),
        "products": products.most_common(8),
        "risk": risk_score(findings),
    }


def current_findings() -> tuple[str | None, list[dict]]:
    ignored = db.ignored_paths()
    if scan_running():
        scan_id, fs = _state["progress"].scan_id, [dict(f) for f in list(_state["live"])]
    else:
        last = db.latest_scan()
        if not last:
            return None, []
        scan_id, fs = last["id"], db.findings_for(last["id"])
    fs = [f for f in fs if f.get("path") not in ignored]
    for f in fs:
        f.update(explain(f))  # plain-language details, impact and recommended fix
    return scan_id, fs


# --------------------------------------------------------------------------- #
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(os.path.join(STATIC, "index.html"), headers={"Cache-Control": "no-cache"})


@app.get("/api/health")
def health():
    try:
        db.query("SELECT 1")
    except Exception as exc:
        raise HTTPException(503, f"Database unavailable: {exc}")
    return {"ok": True, "version": VERSION}


@app.get("/api/status", dependencies=[Depends(auth)])
def status():
    return {"progress": _state["progress"].to_dict(), "capabilities": capabilities()}


class ScanRequest(BaseModel):
    include_processes: bool = True
    include_network: bool = True
    include_secrets: bool = True
    include_metadata: bool = True
    verify_duplicates: bool = True
    resolve_endpoints: bool = False
    subpath: str = Field(default="", max_length=4096)


@app.post("/api/scan", dependencies=[Depends(auth)])
def start_scan(req: ScanRequest):
    with _lock:
        if scan_running():
            raise HTTPException(409, "A scan is already running")
        if not os.path.isdir(ROOT):
            raise HTTPException(400, f"Host root {ROOT} is not mounted. Start the container with -v <host path>:{ROOT}")
        root = os.path.normpath(os.path.join(ROOT, req.subpath.replace("\\", "/").lstrip("/"))) if req.subpath.strip() else ROOT
        if os.path.commonpath([root, ROOT]) != ROOT or not os.path.isdir(root) or \
                os.path.commonpath([os.path.realpath(root), os.path.realpath(ROOT)]) != os.path.realpath(ROOT):
            raise HTTPException(400, "Sub-path must be an existing directory under the host root")
        progress = ScanProgress(scan_id=uuid.uuid4().hex[:12], phase="starting", started=time.time())
        _state["progress"] = progress
        live: list[dict] = []
        _state["live"] = live
        cfg = ScanConfig(root=root, include_processes=req.include_processes, include_network=req.include_network,
                         include_secrets=req.include_secrets, include_metadata=req.include_metadata,
                         verify_duplicates=req.verify_duplicates, resolve_endpoints=req.resolve_endpoints,
                         exclude_paths=tuple(p for p in (os.environ.get("AEGIS_EXCLUDE", "")).split(":") if p))
        scanner = Scanner(cfg, progress, on_finding=lambda f: live.append(f.to_dict()))
        # When scanning a sub-path, keep displaying paths relative to the host root
        scanner.display = lambda p, _r=ROOT: p if _r == "/" else "/" + os.path.relpath(p, _r).replace(os.sep, "/").lstrip(".")
        _state["scanner"] = scanner

        def run():
            try:
                db.audit("scan.start", scanner.display(root), "ok", json.dumps(req.model_dump()))
                results = [f.to_dict() for f in scanner.run()]
                db.save_scan(progress.to_dict(), root, results, summarize(results))
                db.audit("scan.finish", scanner.display(root), progress.phase,
                         f"files={progress.files} findings={len(results)} elapsed={progress.to_dict()['elapsed']}s")
            except Exception as exc:
                log.exception("scan failed")
                progress.phase = f"error: {exc}"
                progress.finished = progress.finished or time.time()
                try:
                    db.audit("scan.finish", root, "error", str(exc))
                except Exception:
                    log.exception("could not record scan failure")

        t = threading.Thread(target=run, name="aegis-scan", daemon=True)
        _state["thread"] = t
        t.start()
        return {"scan_id": progress.scan_id, "root": scanner.display(root)}


@app.post("/api/scan/cancel", dependencies=[Depends(auth)])
def cancel_scan():
    if not scan_running():
        return {"cancelled": False}
    _state["progress"].cancelled = True
    db.audit("scan.cancel", ROOT, "ok")
    return {"cancelled": True}


@app.get("/api/findings", dependencies=[Depends(auth)])
def get_findings():
    scan_id, fs = current_findings()
    fs.sort(key=lambda f: (-S.SEVERITY_ORDER[f["severity"]], -(f.get("size") or 0)))
    return {"scan_id": scan_id, "findings": fs}


@app.get("/api/summary", dependencies=[Depends(auth)])
def get_summary():
    scan_id, fs = current_findings()
    last = db.latest_scan()
    return {"scan_id": scan_id, "summary": summarize(fs), "last_scan": last,
            "history": db.query("SELECT id, started, finished, files, findings, phase FROM scans ORDER BY started DESC LIMIT 12")}


class ActionRequest(BaseModel):
    ids: list[str] = Field(default_factory=list, max_length=10000)
    action: str
    confirm: str = ""
    shred: bool = True


def _do(action: str, f: dict, shred: bool, act: Actions) -> dict:
    if action == "quarantine":
        return act.quarantine(f)
    if action == "disable":
        return act.disable(f)
    if action == "delete":
        return act.delete(f, shred)
    if action == "kill":
        return act.kill(f)
    if action == "ignore":
        db.write("INSERT OR REPLACE INTO ignores VALUES (?,?,?)", (f["path"], time.time(), f.get("display_path") or f["path"]))
        db.audit("ignore", f.get("display_path") or f["path"], "ok")
        return {"ignored": f.get("display_path") or f["path"]}
    raise ActionError(f"Unknown action '{action}'")


STATUS_FOR = {"quarantine": "quarantined", "disable": "disabled", "delete": "deleted", "kill": "killed", "ignore": "ignored"}


@app.post("/api/action", dependencies=[Depends(auth), Depends(writable), Depends(idle)])
def act(req: ActionRequest):
    if req.action not in STATUS_FOR:
        raise HTTPException(400, f"Unknown action '{req.action}'. Use one of: {', '.join(STATUS_FOR)}")
    if req.action == "delete" and req.confirm != "DELETE":
        raise HTTPException(400, "Permanent deletion requires confirm='DELETE'")
    with _action_lock:
        scan_id, fs = current_findings()
        by_id = {f["id"]: f for f in fs}
        act_ = _actions()
        results = []
        for fid in dict.fromkeys(req.ids):
            f = by_id.get(fid)
            if f is None:
                results.append({"id": fid, "ok": False, "error": "not found in the latest scan"})
                continue
            if f.get("status") != "active":
                results.append({"id": fid, "ok": False, "error": f"already {f.get('status')}"})
                continue
            try:
                r = _do(req.action, f, req.shred, act_)
                db.update_finding_status(fid, scan_id, STATUS_FOR[req.action])
                if req.action in ("quarantine", "disable", "delete") and f["kind"] == "dir":
                    # findings inside a moved/removed directory went with it
                    db.set_status_under(scan_id, f["path"], STATUS_FOR[req.action], only={"active"})
                results.append({"id": fid, "ok": True, **r})
            except (ActionError, OSError) as exc:
                db.audit(req.action, f.get("display_path") or f.get("path"), "failed", str(exc))
                results.append({"id": fid, "ok": False, "error": str(exc)})
    return {"results": results, "ok": sum(r["ok"] for r in results), "failed": sum(not r["ok"] for r in results)}


class KillSwitchRequest(BaseModel):
    confirm: str
    min_severity: str = "high"
    kill_processes: bool = True
    quarantine_files: bool = True
    disable_persistence: bool = True
    block_network: bool = True


@app.post("/api/killswitch", dependencies=[Depends(auth), Depends(writable), Depends(idle)])
def killswitch(req: KillSwitchRequest):
    if req.confirm != "NEUTRALIZE":
        raise HTTPException(400, "Kill switch requires confirm='NEUTRALIZE'")
    if req.min_severity not in S.SEVERITY_ORDER:
        raise HTTPException(400, f"min_severity must be one of: {', '.join(S.SEVERITY_ORDER)}")
    floor = S.SEVERITY_ORDER[req.min_severity]
    with _action_lock:
        scan_id, fs = current_findings()
        targets = [f for f in fs if f.get("status") == "active" and S.SEVERITY_ORDER[f["severity"]] >= floor]
        act_ = _actions()
        log_ = {"killed": 0, "quarantined": 0, "disabled": 0, "failed": 0, "errors": [], "blocked": 0}
        db.audit("killswitch.engage", ROOT, "ok", f"targets={len(targets)} floor={req.min_severity}")
        # Order matters: stop processes first (releases file locks, prevents respawn),
        # then cut persistence, then quarantine data, then block the network.
        order = (("process", "kill"), ("network", "kill"), ("persistence", "disable"))
        done_pids = set()
        for cat, action in order:
            if (action == "kill" and not req.kill_processes) or (action == "disable" and not req.disable_persistence):
                continue
            for f in [t for t in targets if t["category"] == cat]:
                if action == "kill" and not f.get("pid"):
                    continue
                if action == "kill" and f["pid"] in done_pids:
                    db.update_finding_status(f["id"], scan_id, "killed")  # same process, already stopped
                    continue
                try:
                    _do(action, f, True, act_)
                    done_pids.add(f.get("pid"))
                    db.update_finding_status(f["id"], scan_id, STATUS_FOR[action])
                    log_["killed" if action == "kill" else "disabled"] += 1
                except (ActionError, OSError) as exc:
                    log_["failed"] += 1
                    log_["errors"].append(f"{f['title']}: {exc}")
                    db.audit(action, f.get("display_path") or f.get("path"), "failed", str(exc))
        if req.quarantine_files:
            files = [t for t in targets if t["kind"] in ("file", "dir") and t["category"] not in ("process", "network", "persistence")]
            # quarantine directories first, then any files not already inside a moved dir
            files.sort(key=lambda f: (0 if f["kind"] == "dir" else 1, len(f["path"])))
            moved: list[str] = []
            for f in files:
                if any(f["path"].startswith(m.rstrip("/") + "/") for m in moved):
                    db.update_finding_status(f["id"], scan_id, "quarantined")
                    log_["quarantined"] += 1
                    continue
                try:
                    act_.quarantine(f)
                    if f["kind"] == "dir":
                        moved.append(f["path"])
                        db.set_status_under(scan_id, f["path"], "quarantined", only={"active"})
                    db.update_finding_status(f["id"], scan_id, "quarantined")
                    log_["quarantined"] += 1
                except (ActionError, OSError) as exc:
                    log_["failed"] += 1
                    log_["errors"].append(f"{f['display_path']}: {exc}")
                    db.audit("quarantine", f.get("display_path") or f.get("path"), "failed", str(exc))
        if req.block_network:
            try:
                r = act_.apply_blocklist(list(S.AI_ENDPOINTS.keys()))
                log_["blocked"] = r["domains"]
            except (ActionError, OSError) as exc:
                log_["errors"].append(f"Network block: {exc}")
        db.audit("killswitch.complete", ROOT, "ok" if not log_["errors"] else "partial",
                 json.dumps({k: v for k, v in log_.items() if k != "errors"}))
    return log_


@app.get("/api/vault", dependencies=[Depends(auth)])
def vault():
    rows = db.query("SELECT * FROM vault ORDER BY quarantined DESC")
    return {"items": rows, "bytes": sum(r["size"] or 0 for r in rows if r["state"] == "quarantined")}


class VaultRequest(BaseModel):
    confirm: str = ""
    shred: bool = True


def _sync_findings(path: str, status: str):
    """Reflect a vault restore/purge in the latest scan so the dashboard stays truthful."""
    last = db.latest_scan()
    if last:
        db.set_status_under(last["id"], path, status, only={"quarantined", "disabled"})


@app.post("/api/vault/{vid}/restore", dependencies=[Depends(auth), Depends(writable), Depends(idle)])
def vault_restore(vid: str):
    try:
        with _action_lock:
            r = _actions().restore(vid)
            _sync_findings(r.pop("path"), "active")
            return r
    except (ActionError, OSError) as exc:
        raise HTTPException(400, str(exc))


@app.post("/api/vault/{vid}/purge", dependencies=[Depends(auth), Depends(writable), Depends(idle)])
def vault_purge(vid: str, req: VaultRequest):
    if req.confirm != "DELETE":
        raise HTTPException(400, "Purge requires confirm='DELETE'")
    try:
        with _action_lock:
            r = _actions().purge(vid, req.shred)
            _sync_findings(r.pop("path"), "deleted")
            return r
    except (ActionError, OSError) as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/ignores", dependencies=[Depends(auth)])
def ignores():
    return {"items": [{"path": r["path"], "display_path": r["reason"] or r["path"], "added": r["added"]}
                      for r in db.query("SELECT * FROM ignores ORDER BY added DESC")]}


class IgnoreRequest(BaseModel):
    path: str


@app.post("/api/ignores/remove", dependencies=[Depends(auth), Depends(writable)])
def unignore(req: IgnoreRequest):
    rows = db.query("SELECT * FROM ignores WHERE path=?", (req.path,))
    if not rows:
        raise HTTPException(404, "Path is not on the allow list")
    db.write("DELETE FROM ignores WHERE path=?", (req.path,))
    last = db.latest_scan()
    if last:
        for f in db.findings_for(last["id"]):
            if f.get("path") == req.path and f.get("status") == "ignored":
                db.update_finding_status(f["id"], last["id"], "active")
    db.audit("unignore", rows[0]["reason"] or req.path, "ok")
    return {"removed": rows[0]["reason"] or req.path}


@app.get("/api/blocklist", dependencies=[Depends(auth)])
def blocklist():
    return _actions().blocklist_state()


class BlockRequest(BaseModel):
    providers: list[str]


@app.post("/api/blocklist", dependencies=[Depends(auth), Depends(writable)])
def set_blocklist(req: BlockRequest):
    bad = [p for p in req.providers if p not in S.AI_ENDPOINTS]
    if bad:
        raise HTTPException(400, f"Unknown providers: {bad}")
    try:
        with _action_lock:
            return _actions().apply_blocklist(list(dict.fromkeys(req.providers)))
    except (ActionError, OSError) as exc:
        raise HTTPException(400, str(exc))


@app.get("/api/blocklist/export", dependencies=[Depends(auth)])
def export_blocklist(fmt: str = "hosts"):
    if fmt not in ("hosts", "dnsmasq", "pihole"):
        raise HTTPException(400, "fmt must be hosts, dnsmasq or pihole")
    return PlainTextResponse(Actions.render_blocklist(list(S.AI_ENDPOINTS.keys()), fmt),
                             headers={"Content-Disposition": f"attachment; filename=aegis-blocklist.{fmt}.txt"})


@app.get("/api/audit", dependencies=[Depends(auth)])
def audit_log(limit: int = 300):
    return {"entries": db.query("SELECT * FROM audit ORDER BY seq DESC LIMIT ?", (max(1, min(limit, 5000)),))}


def _csv_safe(v):
    """Neutralize spreadsheet formula injection: file names are attacker-controlled."""
    return "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


@app.get("/api/report", dependencies=[Depends(auth)])
def report(fmt: str = "json"):
    if fmt not in ("json", "csv"):
        raise HTTPException(400, "fmt must be json or csv")
    scan_id, fs = current_findings()
    fs.sort(key=lambda f: (-S.SEVERITY_ORDER[f["severity"]], -(f.get("size") or 0)))
    if fmt == "csv":
        buf = io.StringIO()
        cols = ["severity", "category_label", "title", "display_path", "size", "confidence", "product",
                "framework", "hidden", "sha256", "status", "evidence", "what_it_is", "effect_on_this_machine",
                "recommended_fix"]
        w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for f in fs:
            row = dict(f)
            row["evidence"] = " | ".join(f.get("evidence", []))
            row["what_it_is"] = f.get("what", "")
            row["effect_on_this_machine"] = " ".join(f.get("impact", []))
            row["recommended_fix"] = " ".join([f["fix"]["summary"]] + [f"{i}. {s}" for i, s in enumerate(f["fix"]["steps"], 1)])
            w.writerow({k: _csv_safe(row.get(k, "")) for k in cols})
        return Response(buf.getvalue(), media_type="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=aegis-report-{scan_id}.csv"})
    return JSONResponse({"generator": f"AEGIS {VERSION}", "scan_id": scan_id, "generated": time.time(),
                         "summary": summarize(fs), "findings": fs},
                        headers={"Content-Disposition": f"attachment; filename=aegis-report-{scan_id}.json"})


@app.get("/api/signatures", dependencies=[Depends(auth)])
def signatures():
    return {
        "model_formats": [f.__dict__ for f in S.MODEL_FORMATS],
        "known_dirs": len(S.KNOWN_AI_DIRS) + len(S.KNOWN_SYSTEM_DIRS),
        "secret_patterns": [s.provider for s in S.SECRET_SIGNATURES],
        "ports": S.AI_PORTS,
        "endpoints": sum(len(v) for v in S.AI_ENDPOINTS.values()),
        "marker_files": len(S.AI_MARKER_FILES),
    }
