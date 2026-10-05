"""
AEGIS response actions.

Every destructive operation is reversible by default:
  quarantine -> moves the artifact into the vault (chmod 000), restorable
  disable    -> renames in place with a .aegis-disabled suffix + chmod 000
  purge      -> permanent removal from the vault (overwrite + unlink)
  delete     -> permanent removal in place (requires explicit confirmation)
  kill       -> SIGTERM, then SIGKILL after a grace period
  block      -> managed block in the host's hosts file (backed up first)

Guard rails refuse to touch the scan root, home directories themselves, OS
directories, or anything outside the mounted host root. Symlinks are never
followed: permissions, ownership and overwrites only ever apply to the
artifact's own files, not to whatever a link inside it points at.
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import shutil
import signal
import stat
import time
import uuid

from . import db
from . import signatures as S
from .scanner import discover_homes, human

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

VAULT_DIR = os.environ.get("AEGIS_VAULT", "/data/vault")
DISABLED_SUFFIX = ".aegis-disabled"
LINE_MARK = b"# AEGIS-DISABLED: "
MANIFEST = "manifest.json"
BLOCK_BEGIN = "# >>> AEGIS AI BLOCKLIST >>> (managed — do not edit inside this block)"
BLOCK_END = "# <<< AEGIS AI BLOCKLIST <<<"

PROTECTED_RELATIVE = {
    "", "bin", "boot", "dev", "etc", "home", "lib", "lib64", "opt", "proc", "root", "run", "sbin",
    "srv", "sys", "tmp", "usr", "var", "Users", "Applications", "Library", "System", "Windows",
    "Program Files", "Program Files (x86)", "ProgramData", "usr/bin", "usr/lib", "usr/local",
    "usr/share", "var/lib", "etc/systemd/system", "etc/cron.d", "Library/LaunchAgents",
    "Library/LaunchDaemons",
}


class ActionError(Exception):
    pass


class Actions:
    def __init__(self, root: str, homes: list[str] | None = None):
        self.root = os.path.abspath(root)
        # Discovered independently of any scan so the guard survives a restart.
        self.homes = {os.path.abspath(h) for h in (homes or [])} | {os.path.abspath(h) for h in discover_homes(self.root)}
        os.makedirs(VAULT_DIR, exist_ok=True)
        os.chmod(VAULT_DIR, 0o700)

    # ---------------------------------------------------------------- guards
    def _guard(self, path: str) -> str:
        if not path or path.startswith(("pid:", "port:", "conn:")):
            raise ActionError("Not a filesystem target")
        p = os.path.abspath(path)
        if os.path.commonpath([p, self.root]) != self.root:
            raise ActionError("Refusing: target is outside the mounted host root")
        rel = os.path.relpath(p, self.root).replace(os.sep, "/")
        if rel in PROTECTED_RELATIVE or rel == "." or p in self.homes:
            raise ActionError(f"Refusing: '{rel or '/'}' is a protected system/home directory")
        if os.path.commonpath([p, os.path.abspath(VAULT_DIR)]) == os.path.abspath(VAULT_DIR):
            raise ActionError("Refusing: target is inside the AEGIS vault")
        if not os.path.lexists(p):
            raise ActionError("Target no longer exists")
        if os.path.islink(p):
            raise ActionError("Refusing: target is a symbolic link")
        return p

    @staticmethod
    def _sha256(path: str) -> str:
        if os.path.isdir(path):
            return ""
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            while chunk := fh.read(8 << 20):
                h.update(chunk)
        return h.hexdigest()

    # ------------------------------------------------- permissions / ownership
    @staticmethod
    def _snapshot(path: str) -> dict[str, list[int]]:
        """Record mode/uid/gid of everything under `path` (relative keys, '.' = path itself)
        so a restore can put them back exactly. Symlinks are recorded for ownership only."""
        snap: dict[str, list[int]] = {}

        def note(p: str, rel: str):
            try:
                st = os.lstat(p)
                snap[rel] = [-1 if stat.S_ISLNK(st.st_mode) else stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid]
            except OSError:
                pass

        note(path, ".")
        if os.path.isdir(path) and not os.path.islink(path):
            for dp, dns, fns in os.walk(path):
                for n in dns + fns:
                    fp = os.path.join(dp, n)
                    note(fp, os.path.relpath(fp, path).replace(os.sep, "/"))
        return snap

    @staticmethod
    def _apply_snapshot(path: str, snap: dict[str, list[int]], modes: bool = True, owners: bool = True):
        # parents before children so directories are traversable when their contents are fixed up
        for rel in sorted(snap, key=lambda r: r.count("/")):
            mode, uid, gid = snap[rel]
            p = path if rel == "." else os.path.join(path, rel)
            try:
                if owners:
                    os.chown(p, uid, gid, follow_symlinks=False)
                if modes and mode >= 0:
                    os.chmod(p, mode)
            except (OSError, NotImplementedError):
                pass

    @staticmethod
    def _save_manifest(vid: str, snap: dict):
        vdir = os.path.join(VAULT_DIR, vid)
        os.makedirs(vdir, mode=0o700, exist_ok=True)
        with open(os.path.join(vdir, MANIFEST), "w") as fh:
            json.dump(snap, fh)

    @staticmethod
    def _load_manifest(vid: str) -> dict | None:
        try:
            with open(os.path.join(VAULT_DIR, vid, MANIFEST)) as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    @staticmethod
    def _lock_down(path: str):
        """Strip all permissions so nothing can read/execute the payload."""
        if os.path.islink(path):
            return
        if os.path.isdir(path):
            for dp, dns, fns in os.walk(path, topdown=False):
                for n, mode in [(n, 0) for n in fns] + [(n, 0o700) for n in dns]:
                    fp = os.path.join(dp, n)
                    try:
                        if not os.path.islink(fp):
                            os.chmod(fp, mode)
                    except OSError:
                        pass
        else:
            try:
                os.chmod(path, 0)
            except OSError:
                pass

    @staticmethod
    def _unlock(path: str, mode: int | None):
        """Fallback when no manifest was recorded: make the payload readable again."""
        if os.path.isdir(path) and not os.path.islink(path):
            for dp, dns, fns in os.walk(path):
                for n in fns:
                    fp = os.path.join(dp, n)
                    try:
                        if not os.path.islink(fp):
                            os.chmod(fp, 0o644)
                    except OSError:
                        pass
        if mode is not None:
            try:
                os.chmod(path, stat.S_IMODE(mode))
            except OSError:
                pass

    @staticmethod
    def _rm(path: str):
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        else:
            os.unlink(path)

    @classmethod
    def _move(cls, src: str, dest: str, size: int = 0) -> str:
        """Move src to dest without ever leaving a half-moved artifact behind.

        Host and vault are normally different filesystems, so this is a copy followed by
        removal. If the copy fails the partial copy is discarded and the source is intact.
        Returns a warning string when the copy succeeded but the source could not be
        fully removed (the vault copy is then the complete one)."""
        try:
            os.rename(src, dest)
            return ""
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise
        free = shutil.disk_usage(os.path.dirname(dest)).free
        if size > free:
            raise ActionError(f"Not enough free space at the destination ({human(free)} free, {human(size)} needed). "
                              "'Disable in place' neutralizes an item without copying it")
        try:
            if os.path.isdir(src) and not os.path.islink(src):
                shutil.copytree(src, dest, symlinks=True)
            else:
                shutil.copy2(src, dest, follow_symlinks=False)
        except BaseException:
            try:
                if os.path.lexists(dest):
                    cls._rm(dest)
            except OSError:
                pass
            raise
        try:
            cls._rm(src)
        except OSError as exc:
            return f"copied, but the source could not be fully removed: {exc}"
        return ""

    def _vault_row(self, vault_id: str) -> dict:
        rows = db.query("SELECT * FROM vault WHERE id=?", (vault_id,))
        if not rows or rows[0]["state"] != "quarantined":
            raise ActionError("Vault item not found or already released")
        return rows[0]

    # ------------------------------------------------------------ quarantine
    def quarantine(self, finding: dict) -> dict:
        src = self._guard(finding["path"])
        st = os.lstat(src)
        size = finding.get("size") or st.st_size
        vid = uuid.uuid4().hex[:16]
        vdir = os.path.join(VAULT_DIR, vid)
        os.makedirs(vdir, mode=0o700)
        dest = os.path.join(vdir, "payload")
        try:
            digest = self._sha256(src) if os.path.isfile(src) and st.st_size < 64 << 30 else ""
            self._save_manifest(vid, self._snapshot(src))
            warning = self._move(src, dest, size)
        except BaseException:
            shutil.rmtree(vdir, ignore_errors=True)
            raise
        self._lock_down(dest)
        db.write("INSERT INTO vault VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (vid, finding.get("id"), src, finding.get("display_path") or src, dest,
                  "dir" if os.path.isdir(dest) else "file", size, digest,
                  st.st_mode, st.st_uid, st.st_gid, finding.get("category"), finding.get("title"),
                  time.time(), "quarantined"))
        db.audit("quarantine", finding.get("display_path") or src, "ok",
                 f"vault={vid} sha256={digest[:16]}" + (f" warning: {warning}" if warning else ""))
        return {"vault_id": vid, "sha256": digest, **({"warning": warning} if warning else {})}

    def restore(self, vault_id: str) -> dict:
        v = self._vault_row(vault_id)
        if v["kind"] == "lines":
            return self._restore_lines(v)
        if os.path.lexists(v["original_path"]):
            raise ActionError("Original location is occupied; move that file first")
        if not os.path.lexists(v["vault_path"]):
            raise ActionError("Payload is missing from the vault")
        snap = self._load_manifest(vault_id)
        if v["kind"] == "disabled":
            os.rename(v["vault_path"], v["original_path"])
            if snap:
                self._apply_snapshot(v["original_path"], snap, owners=False)
            else:
                self._unlock(v["original_path"], v["mode"])
            shutil.rmtree(os.path.join(VAULT_DIR, vault_id), ignore_errors=True)
            db.write("UPDATE vault SET state='restored' WHERE id=?", (vault_id,))
            db.audit("re-enable", v["display_path"], "ok")
            return {"restored": v["display_path"], "path": v["original_path"]}
        os.makedirs(os.path.dirname(v["original_path"]), exist_ok=True)
        if snap:
            self._apply_snapshot(v["vault_path"], snap, owners=False)
        else:
            self._unlock(v["vault_path"], v["mode"])
        try:
            self._move(v["vault_path"], v["original_path"], v["size"] or 0)
        except BaseException:
            self._lock_down(v["vault_path"])
            raise
        if snap:
            self._apply_snapshot(v["original_path"], snap)
        else:
            try:
                os.chown(v["original_path"], v["uid"], v["gid"])
            except OSError:
                pass
        shutil.rmtree(os.path.dirname(v["vault_path"]), ignore_errors=True)
        db.write("UPDATE vault SET state='restored' WHERE id=?", (vault_id,))
        db.audit("restore", v["display_path"], "ok", f"vault={vault_id}")
        return {"restored": v["display_path"], "path": v["original_path"]}

    def purge(self, vault_id: str, shred: bool = True) -> dict:
        v = self._vault_row(vault_id)
        if v["kind"] == "lines":
            raise ActionError("Line-level disables have nothing to purge; the AI lines are already commented out")
        freed = 0
        if os.path.lexists(v["vault_path"]):
            self._unlock(v["vault_path"], 0o700 if os.path.isdir(v["vault_path"]) else 0o600)
            freed = self._destroy(v["vault_path"], shred)
        shutil.rmtree(os.path.join(VAULT_DIR, vault_id), ignore_errors=True)
        db.write("UPDATE vault SET state='purged' WHERE id=?", (vault_id,))
        db.audit("purge", v["display_path"], "ok", f"vault={vault_id} bytes={freed} shred={shred}")
        return {"purged": v["display_path"], "bytes": freed, "path": v["original_path"]}

    def delete(self, finding: dict, shred: bool = True) -> dict:
        src = self._guard(finding["path"])
        freed = self._destroy(src, shred)
        db.audit("delete", finding.get("display_path") or src, "ok", f"bytes={freed} shred={shred}")
        return {"deleted": finding.get("display_path") or src, "bytes": freed}

    @staticmethod
    def _shred_file(path: str, st: os.stat_result):
        # One zero pass. NOTE: on SSDs / copy-on-write filesystems overwrite does
        # not guarantee physical erasure — full-disk encryption + TRIM is the real
        # guarantee. Files > 4 GiB are unlinked without overwrite for speed.
        # Only regular files with a single link are overwritten: writing through a
        # symlink or a hard link would destroy data that lives outside the artifact.
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1 or st.st_size > 4 << 30:
            return
        try:
            os.chmod(path, 0o600)
            with open(path, "r+b", buffering=0) as fh:
                block = b"\0" * (1 << 20)
                remaining = st.st_size
                while remaining > 0:
                    n = min(remaining, len(block))
                    fh.write(block[:n])
                    remaining -= n
                os.fsync(fh.fileno())
        except OSError:
            pass

    def _destroy(self, path: str, shred: bool) -> int:
        total = 0
        if os.path.isdir(path) and not os.path.islink(path):
            for dp, dns, fns in os.walk(path):
                for n in dns:
                    try:
                        dpn = os.path.join(dp, n)
                        if not os.path.islink(dpn):
                            os.chmod(dpn, 0o700)  # locked-down trees must be traversable to remove
                    except OSError:
                        pass
                for n in fns:
                    fp = os.path.join(dp, n)
                    try:
                        st = os.lstat(fp)
                        total += st.st_size
                        if shred:
                            self._shred_file(fp, st)
                    except OSError:
                        pass
            shutil.rmtree(path)
        else:
            st = os.lstat(path)
            total += st.st_size
            if shred:
                self._shred_file(path, st)
            os.unlink(path)
        return total

    # --------------------------------------------------------------- disable
    @staticmethod
    def _is_line_oriented(path: str) -> bool:
        """Crontabs / rc scripts hold unrelated entries too: disable only the AI lines."""
        p = path.replace(os.sep, "/")
        return "/cron" in p or os.path.basename(p) in ("crontab", "rc.local") or p.endswith(
            (".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile"))

    def _disable_lines(self, src: str, finding: dict) -> dict:
        with open(src, "rb") as fh:
            data = fh.read()
        lines = data.splitlines(keepends=True)
        hits = 0
        out = []
        for ln in lines:
            if not ln.lstrip().startswith(b"#") and S.AI_LAUNCHER_PATTERN.search(ln):
                out.append(LINE_MARK + ln)
                hits += 1
            else:
                out.append(ln)
        if not hits:
            raise ActionError("No active AI launcher lines found in this file")
        vid = "l-" + hashlib.sha1(src.encode()).hexdigest()[:14]
        vdir = os.path.join(VAULT_DIR, vid)
        os.makedirs(vdir, mode=0o700, exist_ok=True)
        backup = os.path.join(vdir, "original")
        with open(backup, "wb") as fh:
            fh.write(data)
        st = os.lstat(src)
        with open(src, "wb") as fh:          # in place: keeps owner, mode and inode
            fh.write(b"".join(out))
        db.write("INSERT OR REPLACE INTO vault VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (vid, finding.get("id"), src, finding.get("display_path") or src, backup, "lines",
                  st.st_size, hashlib.sha256(data).hexdigest(), st.st_mode, st.st_uid, st.st_gid,
                  finding.get("category"), finding.get("title"), time.time(), "quarantined"))
        db.audit("disable", finding.get("display_path") or src, "ok", f"commented out {hits} line(s); other entries untouched")
        return {"disabled": finding.get("display_path"), "lines": hits}

    def _restore_lines(self, v: dict) -> dict:
        """Uncomment the lines AEGIS disabled. Edits made to the file since then are kept."""
        try:
            with open(v["original_path"], "rb") as fh:
                data = fh.read()
        except FileNotFoundError:
            raise ActionError("The file no longer exists; the pre-change copy is kept in the vault")
        n = data.count(LINE_MARK)
        with open(v["original_path"], "wb") as fh:
            fh.write(data.replace(LINE_MARK, b""))
        shutil.rmtree(os.path.dirname(v["vault_path"]), ignore_errors=True)
        db.write("UPDATE vault SET state='restored' WHERE id=?", (v["id"],))
        db.audit("re-enable", v["display_path"], "ok", f"re-enabled {n} line(s)")
        return {"restored": v["display_path"], "path": v["original_path"], "lines": n}

    def disable(self, finding: dict) -> dict:
        src = self._guard(finding["path"])
        if src.endswith(DISABLED_SUFFIX):
            raise ActionError("Already disabled")
        if finding.get("category") == "persistence" and self._is_line_oriented(src):
            return self._disable_lines(src, finding)
        dst = src + DISABLED_SUFFIX
        if os.path.lexists(dst):
            raise ActionError(f"'{os.path.basename(dst)}' already exists next to the target")
        st = os.lstat(src)
        vid = "d-" + hashlib.sha1(src.encode()).hexdigest()[:14]
        self._save_manifest(vid, self._snapshot(src))
        os.rename(src, dst)
        self._lock_down(dst)
        db.write("INSERT OR REPLACE INTO vault VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 (vid, finding.get("id"), src,
                  finding.get("display_path") or src, dst, "disabled", finding.get("size") or st.st_size,
                  "", st.st_mode, st.st_uid, st.st_gid, finding.get("category"), finding.get("title"),
                  time.time(), "quarantined"))
        db.audit("disable", finding.get("display_path") or src, "ok", "renamed + chmod 000 in place")
        return {"disabled": finding.get("display_path"), "renamed_to": dst}

    # ------------------------------------------------------------------ kill
    def kill(self, finding: dict, grace: float = 5.0) -> dict:
        if psutil is None:
            raise ActionError("psutil unavailable")
        pid = finding.get("pid")
        if not pid:
            raise ActionError("Finding has no PID (process may run outside this PID namespace)")
        if pid in (1, os.getpid(), os.getppid()):
            raise ActionError("Refusing to signal init or AEGIS itself")
        try:
            proc = psutil.Process(pid)
            name = proc.name()
            if S.PROCESS_ALLOWLIST.match(name):
                raise ActionError(f"Refusing: '{name}' is allow-listed")
            # PIDs are recycled: make sure this is still the process the scan saw.
            started = finding.get("mtime") or 0
            if started and abs(proc.create_time() - started) > 1:
                raise ActionError(f"PID {pid} now belongs to a different process ('{name}'); run a new scan")
            # kill children first so supervisors can't respawn workers mid-kill
            children = proc.children(recursive=True)
            for p in children + [proc]:
                try:
                    p.send_signal(signal.SIGTERM)
                except psutil.Error:
                    pass
            gone, alive = psutil.wait_procs(children + [proc], timeout=grace)
            for p in alive:
                try:
                    p.kill()
                except psutil.Error:
                    pass
        except psutil.NoSuchProcess:
            raise ActionError("Process already exited")
        except psutil.AccessDenied:
            raise ActionError("Access denied — run the container with pid: host and CAP_KILL (see README)")
        db.audit("kill", f"{name} (pid {pid})", "ok", f"children={len(children)} forced={len(alive)}")
        return {"killed": pid, "name": name, "children": len(children), "forced": len(alive)}

    # ----------------------------------------------------------------- block
    def hosts_path(self) -> str | None:
        for rel in ("etc/hosts", "Windows/System32/drivers/etc/hosts", "private/etc/hosts"):
            p = os.path.join(self.root, rel)
            if os.path.isfile(p):
                return p
        return None

    @staticmethod
    def render_blocklist(providers: list[str], fmt: str = "hosts") -> str:
        hosts = [h for prov in providers for h in S.AI_ENDPOINTS.get(prov, ())]
        if fmt == "dnsmasq":
            return "\n".join(f"address=/{h}/0.0.0.0" for h in hosts) + "\n"
        if fmt == "pihole":
            return "\n".join(hosts) + "\n"
        lines = [f"0.0.0.0 {h}" for h in hosts] + [f"::      {h}" for h in hosts]
        return "\n".join(lines) + "\n"

    def blocklist_state(self) -> dict:
        hp = self.hosts_path()
        state = {"hosts_file": self.display(hp) if hp else None, "writable": bool(hp and os.access(hp, os.W_OK)),
                 "active": [], "providers": {k: list(v) for k, v in S.AI_ENDPOINTS.items()}}
        if hp:
            try:
                with open(hp, encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
                if BLOCK_BEGIN in txt:
                    body = txt.split(BLOCK_BEGIN, 1)[1].split(BLOCK_END, 1)[0]
                    blocked = {ln.split()[-1] for ln in body.splitlines() if ln.strip() and not ln.startswith("#")}
                    state["active"] = [p for p, hs in S.AI_ENDPOINTS.items() if set(hs) <= blocked]
            except OSError:
                pass
        return state

    def display(self, p: str) -> str:
        return "/" + os.path.relpath(p, self.root).replace(os.sep, "/") if self.root != "/" else p

    def apply_blocklist(self, providers: list[str]) -> dict:
        hp = self.hosts_path()
        if not hp:
            raise ActionError("No hosts file found under the mounted root")
        if not os.access(hp, os.W_OK):
            raise ActionError("Hosts file is read-only — mount the host root read-write (see README)")
        with open(hp, encoding="utf-8", errors="replace", newline="") as fh:
            txt = fh.read()
        backup = os.path.join(VAULT_DIR, f"hosts.backup.{int(time.time())}")
        with open(backup, "w", encoding="utf-8", newline="") as fh:
            fh.write(txt)
        eol = "\r\n" if "\r\n" in txt else "\n"   # keep a Windows hosts file in its own line endings
        txt = txt.replace("\r\n", "\n")
        if BLOCK_BEGIN in txt:
            pre, rest = txt.split(BLOCK_BEGIN, 1)
            post = rest.split(BLOCK_END, 1)[1] if BLOCK_END in rest else ""
            txt = pre.rstrip("\n") + "\n" + post.lstrip("\n")
        if providers:
            txt = txt.rstrip("\n") + "\n\n" + BLOCK_BEGIN + "\n" + self.render_blocklist(providers) + BLOCK_END + "\n"
        # write in place (bind-mounted files cannot be atomically renamed over)
        with open(hp, "w", encoding="utf-8", newline="") as fh:
            fh.write(txt.replace("\n", eol))
        n = sum(len(S.AI_ENDPOINTS.get(p, ())) for p in providers)
        db.audit("block" if providers else "unblock", self.display(hp), "ok",
                 f"providers={','.join(providers) or 'none'} domains={n} backup={os.path.basename(backup)}")
        return {"hosts_file": self.display(hp), "providers": providers, "domains": n}
