# Security Policy

## Reporting a vulnerability

**Do not open a public issue for a security vulnerability.**

Report it privately through GitHub's
[Report a vulnerability](https://github.com/HPC-Guru/nosi/security/advisories/new)
form. You should get an acknowledgement within 7 days and a fix or a plan within 30 days.

Please include: affected version or commit, reproduction steps, and the impact you believe it has.

## Supported versions

The `main` branch is the only supported version. Fixes land there.

## Threat model

NoSi runs with broad read access to the host filesystem in order to inventory AI artifacts, and
it can move or delete files. That makes the following especially important, and all of it is in
scope:

- Path traversal or guard-rail bypass that lets an action touch a protected system or home
  directory (see `PROTECTED_RELATIVE` in `app/actions.py`)
- Any path by which the dashboard can be reached or driven from another origin or another host,
  given the API binds to `127.0.0.1` by default
- Leakage of detected credential **values** — these are redacted by design and must never be
  written to the database, logs, API responses, or the UI
- Quarantine vault escape: restoring a file to a location other than where it came from
- Privilege escalation through the container's host mounts

Out of scope:

- The tool deleting a file you told it to delete
- Findings that require root on the host you are already scanning
- Denial of service from scanning a deliberately pathological filesystem

## Safe evaluation

Use `NOSI_READ_ONLY=1` to run a scan that cannot modify anything, and
`python -m tests.fixtures` to generate a synthetic machine with planted artifacts rather than
testing destructive paths against real data.
