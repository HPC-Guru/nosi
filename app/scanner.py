"""
AEGIS scan engine.

Walks a mounted host filesystem (default /host), inspects file *content* (not
just names) to identify AI model weights, disguised model files, ghost copies,
caches, vector stores, agent configs, credentials, persistence hooks, and
optionally live processes and network listeners on the host.

Design notes
- Never follows symlinks (prevents loops and double counting HF cache links).
- Hard links are de-duplicated by (st_dev, st_ino).
- Reads at most a few KB per file for header checks; secrets are only grepped
  in small text-like files; values are always redacted.
- Thread pool is used only for hashing (I/O bound); the walk itself is a single
  iterative scandir loop, which is the fastest option in CPython.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import stat
import struct
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Callable, Iterable

from . import signatures as S

try:
    import psutil  # optional at import time for unit tests
except Exception:  # pragma: no cover
    psutil = None


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    category: str
    severity: str
    title: str
    path: str = ""                 # path inside the container (/host/...)
    display_path: str = ""         # path as it exists on the host
    kind: str = "file"             # file | dir | process | port | persistence
    size: int = 0
    confidence: int = 50           # 0-100
    product: str = ""
    framework: str = ""
    hidden: bool = False
    disguised: bool = False
    mtime: float = 0.0
    sha256: str = ""
    fingerprint: str = ""
    pid: int | None = None
    port: int | None = None
    evidence: list[str] = field(default_factory=list)
    related: list[str] = field(default_factory=list)
    status: str = "active"
    id: str = ""

    def bump(self, severity: str, confidence: int | None = None, evidence: str | None = None):
        if S.SEVERITY_ORDER[severity] > S.SEVERITY_ORDER[self.severity]:
            self.severity = severity
        if confidence is not None:
            self.confidence = max(self.confidence, confidence)
        if evidence and evidence not in self.evidence:
            self.evidence.append(evidence)

    @property
    def actions(self) -> list[str]:
        if self.kind == "process":
            return ["kill", "ignore"]
        if self.kind == "port":
            return ["kill", "ignore"]
        if self.kind == "persistence":
            return ["disable", "quarantine", "ignore"]
        if self.category == "credential":
            return ["quarantine", "ignore"]
        return ["quarantine", "disable", "ignore"]

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["actions"] = self.actions
        d["category_label"] = S.CATEGORIES.get(self.category, self.category)
        return d


@dataclass
class ScanConfig:
    root: str = "/host"
    include_processes: bool = True
    include_network: bool = True
    include_secrets: bool = True
    include_metadata: bool = True
    verify_duplicates: bool = True       # full SHA-256 on suspected ghost copies
    max_depth: int = 64
    exclude_paths: tuple[str, ...] = ()  # absolute container paths
    hash_threads: int = 4
    resolve_endpoints: bool = False      # DNS-resolve AI endpoints to match live connections


@dataclass
class ScanProgress:
    scan_id: str = ""
    phase: str = "idle"
    started: float = 0.0
    finished: float = 0.0
    files: int = 0
    dirs: int = 0
    bytes_seen: int = 0
    errors: int = 0
    findings: int = 0
    current: str = ""
    cancelled: bool = False

    def to_dict(self):
        d = self.__dict__.copy()
        end = self.finished or time.time()
        d["elapsed"] = round(end - self.started, 2) if self.started else 0
        d["rate"] = round(self.files / d["elapsed"], 1) if d["elapsed"] else 0
        return d


# --------------------------------------------------------------------------- #
# Header inspection helpers (pure functions, unit-tested)
# --------------------------------------------------------------------------- #
def read_head(path: str, n: int = 4096) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read(n)
    except OSError:
        return b""


def detect_safetensors(path: str, size: int, head: bytes) -> bool:
    if len(head) < 10 or size < 16:
        return False
    (hlen,) = struct.unpack("<Q", head[:8])
    if hlen <= 1 or hlen > 100 * 1024 * 1024 or hlen + 8 > size:
        return False
    body = head[8:8 + min(hlen, len(head) - 8)]
    if not body.lstrip().startswith(b"{"):
        return False
    if len(body) < hlen and hlen < 256 * 1024:
        body = read_head(path, 8 + hlen)[8:]
    return b'"dtype"' in body or b'"data_offsets"' in body or b'"__metadata__"' in body


def detect_pytorch_zip(path: str, head: bytes, size: int) -> bool:
    if not head.startswith(S.ZIP_MAGIC):
        return False
    # filenames appear in local headers; also check the central directory at EOF
    if any(m in head for m in (b"data.pkl", b"/data/0")):
        return True
    try:
        with open(path, "rb") as fh:
            fh.seek(max(0, size - 65536))
            tail = fh.read(65536)
        return b"data.pkl" in tail and (b"/data/" in tail or b"version" in tail)
    except OSError:
        return False


def detect_format(path: str, size: int, ext: str) -> tuple[str | None, str]:
    """Return (format_key, how) where how describes the proof."""
    head = read_head(path, 4096)
    if not head:
        return None, ""
    for sig in S.MAGIC_SIGNATURES:
        if head[sig.offset:sig.offset + len(sig.magic)] == sig.magic:
            if sig.key == "pickle" and ext not in S.AMBIGUOUS_EXTENSIONS | {".pt", ".pth", ".ckpt"}:
                continue
            if sig.key == "numpy" and ext not in {".npy", ".npz", ".bin"}:
                continue
            if sig.key == "keras" and ext not in {".h5", ".hdf5", ".keras"}:
                continue
            return sig.key, f"magic bytes '{sig.label}' at offset {sig.offset}"
    if detect_safetensors(path, size, head):
        return "safetensors", "valid SafeTensors JSON header with tensor dtype/offset table"
    if detect_pytorch_zip(path, head, size):
        return "pytorch", "ZIP archive containing PyTorch 'data.pkl' tensor layout"
    if ext in (".onnx", ".ort") and sum(m in head for m in S.ONNX_MARKERS) >= 1:
        return "onnx", "ONNX protobuf producer/IR markers"
    return None, ""


def png_ai_metadata(head: bytes) -> str | None:
    if not head.startswith(b"\x89PNG"):
        return None
    for key, label in ((b"tEXtparameters", "Stable Diffusion generation parameters"),
                       (b"tEXtprompt", "ComfyUI prompt graph"),
                       (b"tEXtworkflow", "ComfyUI workflow"),
                       (b"iTXtparameters", "Stable Diffusion generation parameters")):
        if key in head:
            return label
    return None


def c2pa_metadata(head: bytes) -> str | None:
    if b"c2pa" in head and (b"jumb" in head or b"caBX" in head or b"jumd" in head):
        return "C2PA content credentials (AI provenance manifest)"
    if b"trainedAlgorithmicMedia" in head or b"compositeWithTrainedAlgorithmicMedia" in head:
        return "IPTC DigitalSourceType = AI-generated"
    return None


def redact(secret: bytes) -> str:
    s = secret.decode("utf-8", "replace")
    if "=" in s or ":" in s:
        k, _, v = s.partition("=") if "=" in s else s.partition(":")
        v = v.strip().strip("'\"")
        return f"{k.strip()}={v[:4]}…{v[-4:]}" if len(v) > 10 else f"{k.strip()}=****"
    return f"{s[:7]}…{s[-4:]}" if len(s) > 14 else "****"


def fingerprint(path: str, size: int) -> str:
    """Fast identity: size + first/last 1 MiB. Collisions are confirmed with full SHA-256."""
    h = hashlib.blake2b(digest_size=16)
    h.update(str(size).encode())
    try:
        with open(path, "rb") as fh:
            h.update(fh.read(1 << 20))
            if size > 2 << 20:
                fh.seek(size - (1 << 20))
                h.update(fh.read(1 << 20))
    except OSError:
        return ""
    return h.hexdigest()


def sha256_file(path: str, cancel: Callable[[], bool] | None = None) -> str:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            while chunk := fh.read(8 << 20):
                if cancel and cancel():
                    return ""
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def _s(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)


def discover_homes(root: str) -> list[str]:
    """User home directories under a mounted host root (Linux, macOS, Windows layouts)."""
    homes = []
    for base in ("home", "Users"):
        try:
            for e in os.scandir(os.path.join(root, base)):
                if e.is_dir(follow_symlinks=False):
                    homes.append(e.path)
        except OSError:
            pass
    for extra in ("root", "var/root"):
        ep = os.path.join(root, extra)
        if os.path.isdir(ep):
            homes.append(ep)
    return homes


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
class Scanner:
    def __init__(self, config: ScanConfig, progress: ScanProgress | None = None,
                 on_finding: Callable[[Finding], None] | None = None):
        self.cfg = config
        self.root = os.path.abspath(config.root)
        self.p = progress or ScanProgress()
        self.on_finding = on_finding
        self.findings: dict[str, Finding] = {}
        self._lock = threading.Lock()
        self._seen_inodes: set[tuple[int, int]] = set()
        self._model_files: list[Finding] = []
        self._excludes = {os.path.join(self.root, e) for e in S.DEFAULT_EXCLUDES}
        self._excludes |= {os.path.abspath(e) for e in config.exclude_paths}
        self.homes = self._discover_homes()
        self._dir_sigs = self._build_dir_index()
        self._persist_dirs = self._build_persistence_index()
        self._temp_markers = ("/tmp/", "/var/tmp/", "/AppData/Local/Temp/", "/.Trash", "/$Recycle.Bin/")

    # ---- setup ---------------------------------------------------------- #
    def _discover_homes(self) -> list[str]:
        return [self.root] + discover_homes(self.root)

    def _build_dir_index(self) -> dict[str, S.DirSig]:
        idx = {}
        for h in self.homes:
            for sig in S.KNOWN_AI_DIRS:
                idx[os.path.normpath(os.path.join(h, sig.rel))] = sig
        for sig in S.KNOWN_SYSTEM_DIRS:
            idx[os.path.normpath(os.path.join(self.root, sig.rel))] = sig
        return idx

    def _build_persistence_index(self) -> dict[str, str]:
        idx = {}
        for rel, label in S.PERSISTENCE_LOCATIONS:
            idx[os.path.normpath(os.path.join(self.root, rel))] = label
        for h in self.homes:
            for rel, label in S.USER_PERSISTENCE_LOCATIONS:
                idx[os.path.normpath(os.path.join(h, rel))] = label
        return idx

    # ---- helpers -------------------------------------------------------- #
    def display(self, path: str) -> str:
        if self.root == "/":
            return path
        rel = os.path.relpath(path, self.root)
        return "/" if rel == "." else "/" + rel.replace(os.sep, "/")

    def _is_hidden(self, path: str) -> bool:
        rel = os.path.relpath(path, self.root)
        return any(part.startswith(".") and part not in (".", "..") for part in PurePosixPath(rel).parts)

    def _add(self, f: Finding) -> Finding:
        key = f"{f.kind}:{f.path or f.pid or f.port}"
        with self._lock:
            existing = self.findings.get(key)
            if existing:
                existing.bump(f.severity, f.confidence)
                for e in f.evidence:
                    if e not in existing.evidence:
                        existing.evidence.append(e)
                if f.category != existing.category and S.SEVERITY_ORDER[f.severity] > S.SEVERITY_ORDER[existing.severity]:
                    existing.category = f.category
                    existing.title = f.title
                return existing
            f.id = hashlib.sha1(key.encode()).hexdigest()[:16]
            if f.path and not f.display_path:
                f.display_path = self.display(f.path)
            self.findings[key] = f
            self.p.findings = len(self.findings)
        if self.on_finding:
            self.on_finding(f)
        return f

    def cancelled(self) -> bool:
        return self.p.cancelled

    # ---- main entry ----------------------------------------------------- #
    def run(self) -> list[Finding]:
        self.p.scan_id = self.p.scan_id or uuid.uuid4().hex[:12]
        self.p.started = time.time()
        try:
            self.p.phase = "filesystem"
            self._walk()
            if not self.cancelled():
                self.p.phase = "ghost-copies"
                self._ghost_copies()
            if self.cfg.include_processes and not self.cancelled():
                self.p.phase = "processes"
                self._scan_processes()
            if self.cfg.include_network and not self.cancelled():
                self.p.phase = "network"
                self._scan_network()
            self.p.phase = "cancelled" if self.cancelled() else "complete"
        except Exception as exc:  # pragma: no cover - surfaced in UI
            self.p.phase = f"error: {exc}"
            raise
        finally:
            self.p.finished = time.time()
            self.p.current = ""
        return sorted(self.findings.values(), key=lambda f: (-S.SEVERITY_ORDER[f.severity], -f.size))

    # ---- filesystem walk ------------------------------------------------ #
    def _walk(self):
        # stack entries: (path, depth, [active known-dir findings], persistence_label)
        stack: list[tuple[str, int, tuple[Finding, ...], str | None]] = [(self.root, 0, (), None)]
        while stack:
            if self.cancelled():
                return
            path, depth, ctx, persist = stack.pop()
            self.p.dirs += 1
            self.p.current = self.display(path)
            try:
                it = os.scandir(path)
            except OSError:
                self.p.errors += 1
                continue
            with it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            ep = entry.path
                            if ep in self._excludes or entry.name in S.SKIP_DIR_NAMES or depth >= self.cfg.max_depth:
                                continue
                            new_ctx = ctx
                            sig = self._dir_sigs.get(ep)
                            if sig:
                                df = self._add(Finding(
                                    category=sig.category, severity=sig.severity, kind="dir",
                                    title=f"{sig.product} data directory", path=ep, product=sig.product,
                                    confidence=90, hidden=self._is_hidden(ep),
                                    evidence=[f"Known {sig.product} location" + (f": {sig.note}" if sig.note else "")],
                                    mtime=entry.stat(follow_symlinks=False).st_mtime))
                                new_ctx = ctx + (df,)
                            stack.append((ep, depth + 1, new_ctx, self._persist_dirs.get(ep, persist)))
                        elif entry.is_file(follow_symlinks=False):
                            self._inspect_file(entry, ctx, persist)
                    except OSError:
                        self.p.errors += 1
        # persistence files that are single files (e.g. etc/crontab, rc.local)
        for p, label in self._persist_dirs.items():
            if os.path.isfile(p):
                self._check_persistence_file(p, label)

    def _inspect_file(self, entry: os.DirEntry, ctx: tuple[Finding, ...], persist: str | None):
        st = entry.stat(follow_symlinks=False)
        ino = (st.st_dev, st.st_ino)
        if st.st_nlink > 1:
            if ino in self._seen_inodes:
                return
            self._seen_inodes.add(ino)
        size = st.st_size
        self.p.files += 1
        self.p.bytes_seen += size
        for d in ctx:
            d.size += size
        name = entry.name
        if name.endswith(".aegis-disabled"):
            return  # already neutralized by AEGIS
        path = entry.path
        lname = name.lower()
        ext = os.path.splitext(lname)[1]
        hidden = self._is_hidden(path)
        in_ai_dir = bool(ctx)

        # 1) persistence
        if persist:
            self._check_persistence_file(path, persist)

        # 2) model weights / disguised models
        expected = S.EXT_TO_FORMAT.get(ext)
        check_header = expected is not None or ext in S.AMBIGUOUS_EXTENSIONS or size >= S.MODEL_MIN_BYTES or (in_ai_dir and size > 0)
        fmt, how = (detect_format(path, size, ext) if check_header and size >= 8 else (None, ""))
        model_fmt = fmt if fmt in {"gguf", "ggml", "safetensors", "pytorch", "onnx", "tflite", "keras", "pickle", "numpy"} else None

        if model_fmt and model_fmt not in ("pickle", "numpy") or (model_fmt in ("pickle", "numpy") and (in_ai_dir or size >= S.MODEL_MIN_BYTES)):
            fsig = next((f for f in S.MODEL_FORMATS if f.key == model_fmt), None)
            label = fsig.label if fsig else model_fmt.upper()
            big = size >= S.MODEL_MIN_BYTES
            sev = "high" if big else "low"
            if model_fmt in ("pickle", "numpy"):
                sev = "medium" if big else "low"
            f = Finding(category="model_weights", severity=sev, title=f"{label} model file", path=path,
                        size=size, confidence=95, framework=fsig.framework if fsig else "", hidden=hidden,
                        mtime=st.st_mtime, product=ctx[-1].product if ctx else "",
                        evidence=[f"Format proven by content: {how}"])
            # Content-addressed blob stores (Ollama, HF) legitimately use extensionless names.
            disguised = (expected is None and ext not in S.AMBIGUOUS_EXTENSIONS and model_fmt not in ("pickle", "numpy")
                         and not (ext == "" and in_ai_dir))
            if expected and expected.key != model_fmt and not (expected.key == "pytorch" and model_fmt == "pickle"):
                disguised = True
            if disguised:
                f.category, f.title, f.disguised = "masquerade", f"Disguised {label} model (named '{name}')", True
                f.bump("critical", 99, f"Extension '{ext or '(none)'}' does not match real format {label} — file is masquerading")
            if model_fmt == "pickle":
                f.evidence.append("Pickle payloads can execute arbitrary code when loaded")
            if hidden and not in_ai_dir:
                f.bump("critical" if big else "medium", None, "Stored in a hidden directory outside any known AI tool location")
            if any(m in self.display(path) + "/" for m in self._temp_markers):
                f.bump("critical" if big else "medium", None, "Stored in a temp/trash location (possible staging or leftover copy)")
            if pf := self._add(f):
                if big:
                    self._model_files.append(pf)
            return
        elif expected and size > 0:
            # name says model but content doesn't prove it
            self._add(Finding(category="model_weights", severity="low", title=f"Possible {expected.label} file (unverified)",
                              path=path, size=size, confidence=35, framework=expected.framework, hidden=hidden,
                              mtime=st.st_mtime, evidence=[f"Extension '{ext}' matches {expected.label}; header not confirmed"]))
            return

        # 3) partial downloads
        if lname.endswith(S.PARTIAL_SUFFIXES) and (in_ai_dir or any(k in lname for k in (".gguf", ".safetensors", ".bin", ".pt", ".onnx", "blob", "sha256"))):
            self._add(Finding(category="partial_download", severity="medium" if size >= S.MODEL_MIN_BYTES else "low",
                              title="Orphaned partial model download", path=path, size=size, confidence=75, hidden=hidden,
                              mtime=st.st_mtime, product=ctx[-1].product if ctx else "",
                              evidence=["Interrupted/in-flight download fragment" + (f" inside {ctx[-1].product} data" if ctx else "")]))
            return

        # 4) marker files
        marker = S.AI_MARKER_FILES.get(name)
        if marker:
            cat, sev, desc = marker
            self._add(Finding(category=cat, severity=sev, title=desc, path=path, size=size, confidence=80,
                              hidden=hidden, mtime=st.st_mtime, evidence=[f"Known AI artifact filename '{name}'"]))
        elif lname == "config.json" and size < 256 * 1024:
            try:
                data = json.loads(read_head(path, 256 * 1024) or b"{}")
                hits = [k for k in S.HF_CONFIG_KEYS if isinstance(data, dict) and k in data]
                if len(hits) >= 2:
                    self._add(Finding(category="metadata", severity="low", title="Transformer model config",
                                      path=path, size=size, confidence=85, hidden=hidden, mtime=st.st_mtime,
                                      framework="Hugging Face Transformers",
                                      evidence=[f"Model architecture keys: {', '.join(hits)}"]))
            except Exception:
                pass

        # 5) secrets
        if self.cfg.include_secrets and size <= S.SECRET_SCAN_MAX_BYTES and size > 0 and (
            lname in S.SECRET_SCAN_NAMES or ext in S.SECRET_SCAN_EXTS and (in_ai_dir or hidden or lname.startswith(".env"))):
            self._check_secrets(path, size, hidden, st.st_mtime, ctx)

        # 6) AI generation metadata in media
        if self.cfg.include_metadata and ext in (".png", ".jpg", ".jpeg", ".webp") and size < 64 * 1024 * 1024:
            head = read_head(path, 65536)
            label = png_ai_metadata(head) or c2pa_metadata(head)
            if label:
                self._add(Finding(category="metadata", severity="info", title="AI-generated media metadata",
                                  path=path, size=size, confidence=90, hidden=hidden, mtime=st.st_mtime,
                                  evidence=[label]))

    def _check_secrets(self, path, size, hidden, mtime, ctx):
        data = read_head(path, S.SECRET_SCAN_MAX_BYTES)
        hits = []
        spans: list[tuple[int, int]] = []
        sev = "info"
        for sig in S.SECRET_SIGNATURES:
            for m in sig.pattern.finditer(data):
                if sig.key == "env_assign" and any(a < m.end() and m.start() < b for a, b in spans):
                    continue  # already reported by a provider-specific rule
                spans.append(m.span())
                hits.append(f"{sig.provider} credential ({redact(m.group(0))})")
                if S.SEVERITY_ORDER[sig.severity] > S.SEVERITY_ORDER[sev]:
                    sev = sig.severity
                if len(hits) > 6:
                    break
        if hits:
            f = Finding(category="credential", severity=sev, title=f"AI API credential{'s' if len(hits) > 1 else ''} in plaintext",
                        path=path, size=size, confidence=90, hidden=hidden, mtime=mtime,
                        product=ctx[-1].product if ctx else "", evidence=list(dict.fromkeys(hits)))
            f.evidence.append("Values redacted; rotate the key at the provider before or after removal")
            self._add(f)

    def _check_persistence_file(self, path: str, label: str):
        try:
            if os.path.getsize(path) > 256 * 1024:
                return
            data = read_head(path, 256 * 1024)
        except OSError:
            return
        m = next((mm for ln in data.splitlines() if not ln.lstrip().startswith(b"#")
                  for mm in [S.AI_LAUNCHER_PATTERN.search(ln)] if mm), None)
        if m:
            line = next((ln for ln in data.splitlines() if m.group(0) in ln), m.group(0))[:160]
            self._add(Finding(category="persistence", severity="high", kind="persistence",
                              title=f"AI auto-start via {label}", path=path, size=len(data), confidence=85,
                              hidden=self._is_hidden(path), mtime=os.path.getmtime(path),
                              evidence=[f"Launches AI workload on boot/schedule: `{line.decode('utf-8', 'replace').strip()}`"]))

    # ---- ghost copies --------------------------------------------------- #
    def _ghost_copies(self):
        files = [f for f in self._model_files if f.category in ("model_weights", "masquerade")]
        with ThreadPoolExecutor(max_workers=self.cfg.hash_threads) as pool:
            futs = {pool.submit(fingerprint, f.path, f.size): f for f in files}
            for fut in as_completed(futs):
                futs[fut].fingerprint = fut.result()
        groups: dict[str, list[Finding]] = {}
        for f in files:
            if f.fingerprint:
                groups.setdefault(f.fingerprint, []).append(f)
        dupes = [g for g in groups.values() if len(g) > 1]
        if self.cfg.verify_duplicates and dupes:
            todo = [f for g in dupes for f in g]
            with ThreadPoolExecutor(max_workers=self.cfg.hash_threads) as pool:
                futs = {pool.submit(sha256_file, f.path, self.cancelled): f for f in todo}
                for fut in as_completed(futs):
                    futs[fut].sha256 = fut.result()
                    self.p.current = f"hashing {futs[fut].display_path}"
        for g in dupes:
            by_hash: dict[str, list[Finding]] = {}
            for f in g:
                by_hash.setdefault(f.sha256 or f.fingerprint, []).append(f)
            for same in by_hash.values():
                if len(same) < 2:
                    continue
                # The copy inside a known AI dir and/or oldest is the "primary".
                same.sort(key=lambda f: (0 if f.product else 1, f.hidden, f.mtime))
                primary = same[0]
                for ghost in same[1:]:
                    was_masq = ghost.category == "masquerade"
                    ghost.category = "ghost_copy"
                    ghost.title = "Ghost copy of model weights" + (" (disguised)" if was_masq else "")
                    ghost.related.append(primary.id)
                    ghost.bump("critical" if ghost.hidden or was_masq else "high", 97,
                               f"Byte-identical duplicate of {primary.display_path}"
                               + (" (SHA-256 verified)" if ghost.sha256 else " (fingerprint match)"))
                    primary.related.append(ghost.id)
                primary.evidence.append(f"{len(same) - 1} additional identical cop{'y' if len(same) == 2 else 'ies'} found on disk")

    # ---- processes ------------------------------------------------------ #
    def _scan_processes(self):
        if psutil is None:
            return
        me = os.getpid()
        for proc in psutil.process_iter(["pid", "name", "cmdline", "exe", "username", "create_time", "memory_info"]):
            if self.cancelled():
                return
            try:
                info = proc.info
                if info["pid"] in (me, os.getppid()):
                    continue
                name = info.get("name") or ""
                cmd = " ".join(info.get("cmdline") or [])[:400]
                if S.PROCESS_ALLOWLIST.match(name) or "app.main" in cmd or "aegis" in cmd.lower():
                    continue
                argv = info.get("cmdline") or []
                name_hit = S.AI_PROCESS_PATTERNS.search(name)
                # interpreter-hosted tools (python autogpt.py, node claude, …): judge the script, not the interpreter
                if not name_hit and len(argv) > 1 and re.match(r"(python[\d.]*|node|bun|deno|ruby|java)$", name):
                    script = next((a for a in argv[1:] if not a.startswith("-")), "")
                    name_hit = S.AI_PROCESS_PATTERNS.search(os.path.basename(script))
                exe = info.get("exe") or ""
                cmd_hit = S.AI_PROCESS_PATTERNS.search(os.path.basename(exe)) or S.AI_LAUNCHER_PATTERN.search(cmd.encode())
                if not (name_hit or cmd_hit):
                    continue
                rss = getattr(info.get("memory_info"), "rss", 0) or 0
                f = Finding(category="process", severity="high" if name_hit else "medium", kind="process",
                            title=f"AI process: {_s((name_hit or cmd_hit).group(0))}", pid=info["pid"], size=rss,
                            confidence=85 if name_hit else 60,
                            product=_s((name_hit or cmd_hit).group(0)), path=f"pid:{info['pid']}",
                            display_path=cmd or name, mtime=info.get("create_time") or 0,
                            evidence=[f"PID {info['pid']} user={info.get('username')} RSS={human(rss)}"])
                loaded = self._open_model_files(info["pid"])
                if loaded:
                    f.bump("critical", 98, "Model weights loaded by this process: " + ", ".join(loaded[:3]))
                self._add(f)
            except Exception:
                continue

    @staticmethod
    def _open_model_files(pid: int) -> list[str]:
        """Read /proc/<pid>/fd directly: works for host processes whose paths
        don't exist inside the container (psutil.open_files filters those out)."""
        out = []
        fd_dir = f"/proc/{pid}/fd"
        try:
            for fd in os.listdir(fd_dir):
                try:
                    target = os.readlink(os.path.join(fd_dir, fd))
                except OSError:
                    continue
                if os.path.splitext(target.lower().replace(" (deleted)", ""))[1] in S.EXT_TO_FORMAT:
                    out.append(target)
        except OSError:
            pass
        return sorted(set(out))

    @staticmethod
    def _host_listeners() -> list[tuple[str, int, int | None]]:
        """Parse the *host* network namespace's socket tables via /proc/1/net
        (visible when the container shares the host PID namespace). Returns
        (ip, port, pid) for LISTEN sockets."""
        socks: dict[str, tuple[str, int]] = {}
        for fname, v6 in (("/proc/1/net/tcp", False), ("/proc/1/net/tcp6", True)):
            try:
                with open(fname) as fh:
                    lines = fh.read().splitlines()[1:]
            except OSError:
                continue
            for ln in lines:
                parts = ln.split()
                if len(parts) < 10 or parts[3] != "0A":
                    continue
                hexip, hexport = parts[1].split(":")
                port = int(hexport, 16)
                if port not in S.AI_PORTS:
                    continue
                if v6:
                    ip = "::" if set(hexip) == {"0"} else ("::1" if hexip.endswith("01000000") and set(hexip[:24]) == {"0"} else "ipv6")
                else:
                    ip = socket.inet_ntoa(bytes.fromhex(hexip)[::-1])
                socks[parts[9]] = (ip, port)
        if not socks:
            return []
        owners: dict[str, int] = {}
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                for fd in os.listdir(f"/proc/{pid}/fd"):
                    try:
                        link = os.readlink(f"/proc/{pid}/fd/{fd}")
                    except OSError:
                        continue
                    if link.startswith("socket:[") and link[8:-1] in socks:
                        owners[link[8:-1]] = int(pid)
            except OSError:
                continue
        return [(ip, port, owners.get(inode)) for inode, (ip, port) in socks.items()]

    # ---- network -------------------------------------------------------- #
    def _scan_network(self):
        if psutil is None:
            return
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception as exc:
            self.p.errors += 1
            return
        pid_info: dict[int, tuple[str, float]] = {}
        def pinfo(pid) -> tuple[str, float]:
            if pid is None:
                return "unknown", 0.0
            if pid not in pid_info:
                try:
                    proc = psutil.Process(pid)
                    pid_info[pid] = (proc.name(), proc.create_time())
                except Exception:
                    pid_info[pid] = ("unknown", 0.0)
            return pid_info[pid]

        def pname(pid) -> str:
            return pinfo(pid)[0]

        endpoint_ips: dict[str, str] = {}
        if self.cfg.resolve_endpoints:
            socket.setdefaulttimeout(2)
            for provider, hosts in S.AI_ENDPOINTS.items():
                for h in hosts:
                    try:
                        for ip in socket.gethostbyname_ex(h)[2]:
                            endpoint_ips[ip] = f"{h} ({provider})"
                    except OSError:
                        pass

        from collections import namedtuple
        _A = namedtuple("_A", "ip port")
        _C = namedtuple("_C", "status laddr raddr pid")
        # Merge the host namespace's listeners (deduplicated by port in _add).
        try:
            conns = list(conns) + [_C("LISTEN", _A(ip, port), None, pid) for ip, port, pid in self._host_listeners()]
        except OSError:
            pass
        for c in conns:
            if c.status == "LISTEN" and c.laddr and c.laddr.port in S.AI_PORTS:
                port = c.laddr.port
                proc = pname(c.pid)
                if proc == "unknown" and c.pid is None:
                    proc = "process outside this namespace"
                ai_proc = bool(S.AI_PROCESS_PATTERNS.search(proc))
                if not ai_proc and c.pid:
                    try:
                        ai_proc = bool(S.AI_PROCESS_PATTERNS.search(" ".join(psutil.Process(c.pid).cmdline()[:3])))
                    except Exception:
                        pass
                if port in S.AMBIGUOUS_PORTS and not ai_proc:
                    sev, conf = "low", 30
                else:
                    sev, conf = ("high", 90) if ai_proc else ("medium", 60)
                exposed = c.laddr.ip in ("0.0.0.0", "::")
                f = Finding(category="network", severity=sev, kind="port", port=port, pid=c.pid,
                            title=f"{S.AI_PORTS[port]} listening on :{port}", path=f"port:{port}",
                            display_path=f"{c.laddr.ip}:{port} ← {proc} (pid {c.pid})", confidence=conf,
                            mtime=pinfo(c.pid)[1],  # owner start time: lets kill() detect PID reuse
                            evidence=[f"Default port for {S.AI_PORTS[port]}; owning process '{proc}'"])
                if exposed:
                    f.bump("critical" if ai_proc else sev, None, "Bound to all interfaces — reachable from the network, not just localhost")
                self._add(f)
            elif c.status == "ESTABLISHED" and c.raddr and c.raddr.ip in endpoint_ips:
                proc = pname(c.pid)
                self._add(Finding(category="network", severity="medium", kind="port", pid=c.pid,
                                  title=f"Live connection to {endpoint_ips[c.raddr.ip]}",
                                  path=f"conn:{c.pid}:{c.raddr.ip}:{c.raddr.port}",
                                  display_path=f"{proc} (pid {c.pid}) → {c.raddr.ip}:{c.raddr.port}",
                                  mtime=pinfo(c.pid)[1],
                                  confidence=80, evidence=[f"Process '{proc}' is talking to an AI service endpoint"]))
