# NoSi — AI Artifact Neutralizer

A self-hosted, Dockerized scanner and kill switch that inventories every AI artifact on a
machine — model weights, disguised and duplicate ("ghost") copies, caches, vector stores,
agent configs, API keys, auto-start hooks, running inference processes and network
listeners — and lets you quarantine, disable, delete, stop, or block them from one dashboard.

Everything runs locally. The dashboard ships its own fonts and scripts and makes no outbound
requests; the API is bound to `127.0.0.1` by default.

---

## Quick start

```bash
# Linux — scan the whole machine
HOST_ROOT=/ docker compose up -d --build
open http://127.0.0.1:8765

# Scan-only (no changes possible)
NOSI_READ_ONLY=1 HOST_ROOT=/ docker compose up -d --build

# macOS (Docker Desktop can only share user folders)
HOST_ROOT=/Users docker compose up -d --build

# Windows (Docker Desktop), PowerShell
$env:HOST_ROOT = "C:\"; docker compose up -d --build
```

Settings can also live in a `.env` file next to `docker-compose.yml`; copy `.env.example`.

Headless / CI usage (exit code 1 if anything at or above `--fail-on` is found):

```bash
docker run --rm -v /:/host:ro --pid host nosi:1.0.0 python -m app.cli scan --min-severity medium
```

Try it safely first against a synthetic machine with planted artifacts:

```bash
docker run --rm -v nosi-demo:/demo nosi:1.0.0 python -m tests.fixtures /demo
docker run -d -p 127.0.0.1:8765:8765 -v nosi-demo:/host nosi:1.0.0
```

---

## What it detects

| Category | How it is proven | Default severity |
|---|---|---|
| **Model weights** — GGUF, GGML, SafeTensors, PyTorch, ONNX, TFLite, Keras/HDF5, Core ML, TensorRT, llamafile, Paddle, MLX | **File content** (magic bytes / header structure), not the filename | High (≥1 MiB) |
| **Disguised models** — e.g. a GGUF renamed `vacation_photo.jpg` | Real format ≠ extension | Critical |
| **Ghost copies** — byte-identical duplicates anywhere on disk | Fast fingerprint, then full SHA-256 | High / Critical if hidden |
| **Hidden / temp staging** — weights in dot-folders, `/tmp`, Trash | Location outside any known AI tool | Escalated to Critical |
| **Orphaned partial downloads** — `.incomplete`, `.part`… | Suffix + AI context | Medium |
| **AI caches & data stores** — 55+ known locations (Ollama, LM Studio, HF, GPT4All, vLLM, Jan, Open WebUI…) across Linux/macOS/Windows | Known path, with size rolled up | High |
| **Agent & assistant configs** — Claude Code/Desktop, Cursor, Copilot, Continue, Codeium, Aider, AutoGPT, CrewAI, OpenHands, MCP configs, Modelfiles | Known path / filename | Medium–High |
| **Vector stores** — Chroma, FAISS, LanceDB, Qdrant, LlamaIndex | Known filename / path | Medium |
| **API credentials** — Anthropic, OpenAI, Hugging Face, Groq, Replicate, xAI, Perplexity, Google AI, generic `*_API_KEY` | Regex on small text files; **values always redacted** | High–Critical |
| **Persistence** — systemd units, cron, init.d, rc.local, launchd, Windows Startup/Tasks, XDG autostart | Launcher command found in an active (uncommented) line | High |
| **Running AI processes** — incl. interpreter-hosted scripts (`python autogpt.py`) | Process name / script / command line; reads `/proc/<pid>/fd` for loaded weights | High → Critical if weights are loaded |
| **AI network listeners** — Ollama :11434, LM Studio :1234, ComfyUI, vLLM, SGLang… | Host socket table; flags `0.0.0.0` exposure | Low → Critical |
| **AI media metadata** — Stable Diffusion/ComfyUI PNG params, C2PA, IPTC "AI-generated" | Embedded metadata chunks | Info |

Decoys are tested explicitly: random `.bin` firmware, a fake `.gguf` text file, a non-model
`config.json`, and an unrelated systemd unit must not raise high-severity findings.

---

## Response actions

| Action | What happens | Reversible |
|---|---|---|
| **Quarantine** | Copied into the vault (`/data/vault`), SHA-256 recorded, permissions set to `000`, then removed from the host. Needs free space in the vault volume; a failed copy leaves the original untouched | Yes — Restore puts it back with its original owner and permissions |
| **Disable in place** | Renamed `*.nosi-disabled` + `chmod 000` (no copy, so it suits very large model stores). For crontabs/rc files, only the AI lines are commented out so other jobs keep running | Yes — Re-enable |
| **Stop process** | SIGTERM to the process tree, SIGKILL after 5 s. Refused if the PID has been recycled since the scan | — |
| **Block network** | Managed block in the host's `hosts` file; original backed up first. Exports for dnsmasq / Pi-hole | Yes — remove block |
| **Delete permanently** | One zero-overwrite pass, then unlink. Requires typing `DELETE` | No |
| **Purge** | Same as delete, for items already in the vault | No |
| **Mark as allowed** | Hides the path from future results and from the kill switch | Yes — remove it under *Quarantine vault → Allowed items* |

### Kill switch
Guarded control (lift the cover, type `NEUTRALIZE`). Acts on everything at or above the
chosen severity, in this order so nothing can respawn mid-operation:

1. Stop processes → 2. Disable auto-start → 3. Quarantine files → 4. Block AI domains

Every step is written to the append-only audit log.

### Guard rails
Refuses to act on the scan root, OS directories (`/etc`, `/usr`, `C:\Windows`…), home
directories themselves, anything outside the mounted root, the vault, PID 1, or NoSi itself.

- Symlinks are never followed. Locking down, overwriting or deleting an artifact only touches
  its own files, never what a link inside it points to. Hard-linked files are unlinked without
  being overwritten, because the same data may be in use under another name.
- Actions are refused while a scan is running, and only one runs at a time.
- The audit log is append-only at the database level (updates and deletes are rejected).

---

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `HOST_ROOT` | `/` | Host path mounted at `/host` |
| `NOSI_READ_ONLY` | `0` | `1` = report only; all actions return 403 |
| `NOSI_TOKEN` | — | Require `X-NoSi-Token` on every API call |
| `NOSI_EXCLUDE` | — | Colon-separated container paths to skip, e.g. `/host/mnt/backup` |
| `NOSI_ALLOWED_HOSTS` | `127.0.0.1,localhost,[::1]` | Host names the API answers to (comma-separated; `*` disables the check) |
| `NOSI_KEEP_SCANS` | `20` | Past scans kept in the database; older ones are pruned |
| `NOSI_LOG_LEVEL` | `INFO` | Server log level |

Container hardening in `docker-compose.yml`: all capabilities dropped except the six needed
(`DAC_READ_SEARCH`, `DAC_OVERRIDE`, `FOWNER`, `CHOWN`, `KILL`, `SYS_PTRACE`),
`no-new-privileges`, read-only root filesystem, localhost-only port binding, strict CSP.
Mount the host `:ro` for a scan-only deployment.

### Exposing it beyond localhost
The API can delete files, so by default it only answers requests addressed to `localhost` /
`127.0.0.1` and refuses cross-origin writes. That blocks other websites open in your browser
from reaching it (DNS rebinding, CSRF). To reach the dashboard from another machine, change the
port binding, set `NOSI_TOKEN`, add the name you browse to in `NOSI_ALLOWED_HOSTS`, and put
it behind TLS (a reverse proxy or an SSH tunnel) — the token is sent in a plain header.

### API
The dashboard is a client of a JSON API under `/api/`. The OpenAPI schema is served at
`http://127.0.0.1:8765/api/openapi.json`; the interactive docs page is disabled because it
would load scripts from a CDN.

### Backups
Everything NoSi knows lives in the `nosi-data` volume: the SQLite database (scans, vault
manifest, audit log) and the vault payloads. Back up that volume to keep quarantined items
restorable.

---

## Architecture

```
app/
  signatures.py   every detection rule in one auditable file
  scanner.py      iterative scandir walk, header inspection, ghost-copy hashing,
                  /proc process + host socket inspection
  actions.py      vault, disable, purge, kill, hosts-file blocking, guard rails
  db.py           SQLite (WAL): scans, findings, vault manifest, audit log
  main.py         FastAPI API + background scan thread
  cli.py          headless scanner
  static/         dashboard (vanilla JS, bundled IBM Plex, no CDN)
tests/            synthetic host builder + 40 tests (detection, decoys, actions, kill switch,
                  API hardening, symlink/ownership safety)
```

### Running the tests

```bash
docker build -t nosi:1.0.0 .
docker run --rm -v "$PWD:/src" -w /src nosi:1.0.0 \
  sh -c "pip install -q -r requirements-dev.txt && python -m pytest -q"
```

---

## Limits — read before relying on it

- **Docker Desktop (macOS/Windows) runs containers in a VM.** File scanning works on shared
  folders, but `pid: host` and the socket table show the *VM*, not your Mac/Windows host.
  Process and port detection is fully effective on **Linux hosts only**. On macOS/Windows,
  use the file findings plus your OS's Activity Monitor / Task Manager.
- **It will flag AI tools you use on purpose** (Claude Code, Cursor, Copilot, Ollama). That is
  correct behavior. Use *Mark as allowed* or pick the kill-switch severity deliberately.
- **Secure deletion on SSDs is not guaranteed.** Wear-levelling and copy-on-write filesystems
  can retain old blocks. Full-disk encryption is the real guarantee.
- **Hosts-file blocking is bypassable** by apps that use DNS-over-HTTPS or hard-coded IPs.
  Apply the exported list on your router/Pi-hole too.
- **Stopping a process does not stop its supervisor.** Disable the unit too (the kill switch
  does both) or run `systemctl stop <unit>`.
- **Detection is signature-based.** A custom or encrypted format won't be recognized as a
  model. Unknown large files are not flagged to avoid noise.
- **The kill switch quarantines whole files that contain a key.** A credential found in
  `.bashrc`, `.netrc` or a `docker-compose.yml` is high severity, so the default kill switch
  moves that file to the vault. It is restorable, but review credential findings first.
- **On Windows/macOS shares, permissions are not enforced.** `chmod 000` has no effect on
  Docker Desktop file shares; quarantine still works because the file is moved away, but
  *Disable in place* there is only a rename.
- **Rotate exposed keys at the provider.** Quarantining a `.env` doesn't revoke the key.

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Detection is proven by file content, credential values are
never stored, and every destructive path needs a guard and a test.

## Security

Found a vulnerability? Please report it privately — see [SECURITY.md](SECURITY.md), not a public
issue. NoSi runs with broad filesystem access, so the guard rails and the credential redaction are
the parts most worth scrutinising.

## License

Licensed under the [Apache License 2.0](LICENSE) — Copyright 2026 McCombs Enterprise LLC.
