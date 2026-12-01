# Contributing to NoSi

Thanks for taking an interest. This project inventories and neutralizes AI artifacts on a
machine, so changes are held to a careful standard: a false negative hides something, and a bug
in an action path can destroy data.

## Getting set up

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest            # 42 tests, all should pass
```

Run the dashboard against a synthetic machine rather than your own while developing:

```bash
python -m tests.fixtures /tmp/nosi-demo
HOST_ROOT=/tmp/nosi-demo python -m uvicorn app.main:app --host 127.0.0.1 --port 8765
```

## Ground rules

- **Detection is proven by content, not filename.** New model formats are detected by magic bytes
  or header structure. Add a fixture in `tests/fixtures.py` that writes a real (tiny) example of
  the format, and assert on it.
- **Never log or store a credential value.** Credential detection reports the file, the provider,
  and a redaction. Values do not enter the database, the API, or the UI.
- **Destructive paths need a guard and a test.** Anything that moves, overwrites, or unlinks goes
  through `_guard()`, and must have a test proving it refuses protected and home directories.
- **Quarantine stays reversible.** `quarantine` must round-trip through `restore` with permissions
  and ownership intact. Only `purge` is permanent.
- **No outbound network calls.** The dashboard ships its own fonts and scripts. Keep it that way.

## Pull requests

- One concern per PR, with the reason in the description.
- `python -m pytest` passes.
- New detection: say which real-world tool or format it covers, and how you verified it.
- New severity or escalation rule: explain why the default is right for a typical machine.

## Reporting bugs

Open an issue with your OS, how you ran it (Docker or local, `HOST_ROOT`), what you expected, and
what happened. For anything security-sensitive, read `SECURITY.md` first and report privately.
