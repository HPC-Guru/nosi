"""
AEGIS headless CLI — scan without the dashboard (CI, cron, air-gapped triage).

  python -m app.cli scan [--root /host] [--json] [--min-severity medium] [--fail-on high]
                         [--no-proc] [--no-net] [--no-secrets] [--no-metadata] [--exclude PATH]

Exit codes: 0 clean, 1 findings at/above --fail-on severity, 2 error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import signatures as S
from .scanner import ScanConfig, ScanProgress, Scanner, human

COLORS = {"critical": "\033[1;97;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m", "info": "\033[90m"}
RESET = "\033[0m"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="aegis", description="AEGIS AI artifact scanner")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--root", default="/host")
    s.add_argument("--json", action="store_true")
    s.add_argument("--min-severity", default="low", choices=list(S.SEVERITY_ORDER))
    s.add_argument("--fail-on", default="high", choices=list(S.SEVERITY_ORDER))
    s.add_argument("--no-proc", action="store_true")
    s.add_argument("--no-net", action="store_true")
    s.add_argument("--no-verify", action="store_true", help="skip full SHA-256 on ghost-copy candidates")
    s.add_argument("--no-secrets", action="store_true", help="do not look for API credentials")
    s.add_argument("--no-metadata", action="store_true", help="do not inspect media files for AI metadata")
    s.add_argument("--exclude", action="append", default=[], metavar="PATH",
                   help="path to skip (repeatable); AEGIS_EXCLUDE (colon-separated) is honoured too")
    a = ap.parse_args(argv)

    if not os.path.isdir(a.root):
        print(f"error: scan root {a.root} is not a directory (is the host mounted?)", file=sys.stderr)
        return 2
    excludes = tuple(a.exclude) + tuple(p for p in os.environ.get("AEGIS_EXCLUDE", "").split(":") if p)
    prog = ScanProgress()
    sc = Scanner(ScanConfig(root=a.root, include_processes=not a.no_proc, include_network=not a.no_net,
                            include_secrets=not a.no_secrets, include_metadata=not a.no_metadata,
                            verify_duplicates=not a.no_verify, exclude_paths=excludes), prog)
    try:
        results = sc.run()
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    floor = S.SEVERITY_ORDER[a.min_severity]
    results = [f for f in results if S.SEVERITY_ORDER[f.severity] >= floor]
    if a.json:
        print(json.dumps({"progress": prog.to_dict(), "findings": [f.to_dict() for f in results]}, indent=2))
    else:
        tty = sys.stdout.isatty()
        for f in results:
            c, r = (COLORS[f.severity], RESET) if tty else ("", "")
            print(f"{c}{f.severity.upper():9}{r} {S.CATEGORIES[f.category]:28} {human(f.size):>9}  {f.display_path}")
            for e in f.evidence:
                print(f"{'':39}↳ {e}")
        d = prog.to_dict()
        print(f"\n{len(results)} findings · {d['files']:,} files · {human(d['bytes_seen'])} in {d['elapsed']}s")
    worst = max((S.SEVERITY_ORDER[f.severity] for f in results), default=-1)
    return 1 if worst >= S.SEVERITY_ORDER[a.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
