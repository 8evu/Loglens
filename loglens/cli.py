"""Command-line interface for LogLens."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from typing import List, Optional

from . import __version__
from .analyzer import SEVERITY_ORDER, analyze_auth, analyze_web
from .parser import (
    AuthEvent,
    WebEntry,
    detect_format,
    parse_auth_lines,
    parse_web_lines,
    read_lines,
)
from .report import render_html, render_text, to_json_dict


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="loglens",
        description="Analyze web access logs (Nginx/Apache) and SSH auth logs; "
                    "find top talkers, error rates and suspicious behavior.",
    )
    p.add_argument("files", nargs="+", help="log files (plain text or .gz)")
    p.add_argument("--type", choices=["auto", "web", "auth"], default="auto",
                   help="force the log type instead of auto-detecting (default: auto)")
    p.add_argument("--html", metavar="FILE", help="also write a self-contained HTML report")
    p.add_argument("--json", action="store_true", help="print JSON instead of the text report")
    p.add_argument("--top", type=int, default=10, help="rows in each top-N table (default: 10)")
    p.add_argument("--year", type=int, default=datetime.now().year,
                   help="year for auth logs, which have no year (default: current)")
    p.add_argument("--scan-threshold", type=int, default=15,
                   help="404s from one IP before it is flagged as scanning (default: 15)")
    p.add_argument("--bruteforce-threshold", type=int, default=5,
                   help="failed logins from one IP before it is flagged (default: 5)")
    p.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                   help="exit with code 2 if a finding of this severity or worse exists")
    p.add_argument("--version", action="version", version=f"loglens {__version__}")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.top < 1:
        print("loglens: --top must be at least 1", file=sys.stderr)
        return 1

    web_entries: List[WebEntry] = []
    auth_events: List[AuthEvent] = []
    for path in args.files:
        try:
            lines = read_lines(path)
        except OSError as exc:
            print(f"loglens: cannot read {path}: {exc.strerror or exc}", file=sys.stderr)
            return 1
        kind = args.type if args.type != "auto" else detect_format(lines)
        if kind == "web":
            web_entries.extend(parse_web_lines(lines))
        elif kind == "auth":
            auth_events.extend(parse_auth_lines(lines, args.year))
        else:
            print(f"loglens: warning: could not recognize the format of {path}; skipped",
                  file=sys.stderr)

    web = (analyze_web(web_entries, args.top, args.scan_threshold, args.bruteforce_threshold)
           if web_entries else None)
    auth = (analyze_auth(auth_events, args.top, args.bruteforce_threshold)
            if auth_events else None)

    if web is None and auth is None:
        print("loglens: no recognizable log entries found", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(to_json_dict(web, auth), indent=2))
    else:
        sys.stdout.write(render_text(web, auth))

    if args.html:
        try:
            with open(args.html, "w", encoding="utf-8") as fh:
                fh.write(render_html(web, auth, sources=args.files))
        except OSError as exc:
            print(f"loglens: cannot write {args.html}: {exc.strerror or exc}", file=sys.stderr)
            return 1
        print(f"HTML report written to {args.html}", file=sys.stderr)

    if args.fail_on:
        limit = SEVERITY_ORDER[args.fail_on]
        findings = (web.findings if web else []) + (auth.findings if auth else [])
        if any(SEVERITY_ORDER.get(f.severity, 9) <= limit for f in findings):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
