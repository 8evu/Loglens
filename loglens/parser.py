"""Parsers for Nginx/Apache "combined" access logs and OpenSSH auth logs."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator, List, Optional

# --------------------------------------------------------------------------
# Web access logs (Nginx / Apache combined and common formats)
# --------------------------------------------------------------------------

WEB_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)


@dataclass
class WebEntry:
    ip: str
    time: Optional[datetime]
    method: str
    path: str
    status: int
    size: int
    referer: str = ""
    agent: str = ""


def _parse_web_time(value: str) -> Optional[datetime]:
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None


def parse_web_line(line: str) -> Optional[WebEntry]:
    """Parse one access-log line. Returns None if the line is not valid."""
    m = WEB_RE.match(line.strip())
    if not m:
        return None
    parts = m.group("request").split(" ")
    method = parts[0] if parts and parts[0] else "-"
    path = parts[1] if len(parts) > 1 else ""
    size_raw = m.group("size")
    return WebEntry(
        ip=m.group("ip"),
        time=_parse_web_time(m.group("time")),
        method=method,
        path=path,
        status=int(m.group("status")),
        size=int(size_raw) if size_raw.isdigit() else 0,
        referer=m.group("referer") or "",
        agent=m.group("agent") or "",
    )


def parse_web_lines(lines: Iterable[str]) -> Iterator[WebEntry]:
    for line in lines:
        entry = parse_web_line(line)
        if entry is not None:
            yield entry


# --------------------------------------------------------------------------
# OpenSSH auth logs (/var/log/auth.log, /var/log/secure)
# --------------------------------------------------------------------------

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<proc>[^\s:\[]+)(?:\[\d+\])?: (?P<msg>.*)$"
)
FAILED_RE = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)"
)


@dataclass
class AuthEvent:
    time: Optional[datetime]
    host: str
    kind: str  # "failed" or "accepted"
    user: str
    ip: str
    method: str
    invalid_user: bool = False


def parse_auth_line(line: str, year: int) -> Optional[AuthEvent]:
    """Parse one sshd line. Syslog has no year, so the caller supplies it."""
    m = SYSLOG_RE.match(line.rstrip("\n"))
    if not m or not m.group("proc").startswith("sshd"):
        return None
    msg = m.group("msg")
    kind = None
    found = FAILED_RE.search(msg)
    if found:
        kind = "failed"
    else:
        found = ACCEPTED_RE.search(msg)
        if found:
            kind = "accepted"
    if not found or kind is None:
        return None
    try:
        when = datetime.strptime(
            f"{year} {m.group('mon')} {m.group('day')} {m.group('clock')}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:
        when = None
    return AuthEvent(
        time=when,
        host=m.group("host"),
        kind=kind,
        user=found.group("user"),
        ip=found.group("ip"),
        method=found.group("method"),
        invalid_user=bool(kind == "failed" and found.group("invalid")),
    )


def parse_auth_lines(lines: Iterable[str], year: int) -> Iterator[AuthEvent]:
    for line in lines:
        event = parse_auth_line(line, year)
        if event is not None:
            yield event


# --------------------------------------------------------------------------
# Format detection
# --------------------------------------------------------------------------

def detect_format(lines: Iterable[str], sample: int = 50) -> Optional[str]:
    """Return "web", "auth" or None by sampling the first non-empty lines."""
    web = auth = seen = 0
    for line in lines:
        if not line.strip():
            continue
        seen += 1
        if WEB_RE.match(line.strip()):
            web += 1
        elif parse_auth_line(line, 2000) is not None:
            auth += 1
        if seen >= sample:
            break
    if web == 0 and auth == 0:
        return None
    return "web" if web >= auth else "auth"


def read_lines(path: str) -> List[str]:
    """Read a text log (plain or .gz) tolerantly."""
    import gzip

    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:  # type: ignore[arg-type]
        return fh.read().splitlines()
