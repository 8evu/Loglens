"""Analysis: turn parsed log entries into statistics and security findings."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Set, Tuple

from .parser import AuthEvent, WebEntry

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

SUSPICIOUS_PATHS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\.env|\.git/|\.aws|id_rsa|\.ssh|\.htpasswd", re.I), "secret-file probe"),
    (re.compile(r"wp-login|wp-admin|xmlrpc\.php", re.I), "WordPress probe"),
    (re.compile(r"phpmyadmin|/pma/|adminer", re.I), "database admin probe"),
    (re.compile(r"\.\./|%2e%2e", re.I), "path traversal"),
    (re.compile(r"/etc/passwd|cmd\.exe|/bin/sh", re.I), "system file / shell probe"),
    (re.compile(r"union(\s|%20|\+)+select|<script|%3cscript", re.I), "injection attempt"),
]
SCANNER_AGENTS = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|wpscan|hydra", re.I)
LOGIN_PATH = re.compile(r"login|signin|auth|admin", re.I)


@dataclass
class Finding:
    severity: str
    kind: str
    source: str
    detail: str
    count: int = 0


@dataclass
class WebReport:
    total: int = 0
    unique_ips: int = 0
    bytes_total: int = 0
    status_classes: Dict[str, int] = field(default_factory=dict)
    error_rate: float = 0.0
    top_ips: List[Tuple[str, int]] = field(default_factory=list)
    top_paths: List[Tuple[str, int]] = field(default_factory=list)
    top_404: List[Tuple[str, int]] = field(default_factory=list)
    top_agents: List[Tuple[str, int]] = field(default_factory=list)
    per_hour: List[Tuple[str, int]] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


@dataclass
class AuthReport:
    failed_total: int = 0
    accepted_total: int = 0
    unique_attackers: int = 0
    top_failed_ips: List[Tuple[str, int]] = field(default_factory=list)
    top_failed_users: List[Tuple[str, int]] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


def _sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), -f.count, f.source))


def analyze_web(
    entries: Sequence[WebEntry],
    top: int = 10,
    scan_threshold: int = 15,
    bruteforce_threshold: int = 5,
) -> WebReport:
    report = WebReport()
    report.total = len(entries)
    if not entries:
        return report

    ips = Counter(e.ip for e in entries)
    paths = Counter(e.path for e in entries if e.path)
    not_found = Counter(e.path for e in entries if e.status == 404)
    agents = Counter(e.agent for e in entries if e.agent and e.agent != "-")
    classes = Counter(f"{e.status // 100}xx" for e in entries)
    hours: Counter = Counter()
    for e in entries:
        if e.time is not None:
            hours[e.time.strftime("%Y-%m-%d %H:00")] += 1

    report.unique_ips = len(ips)
    report.bytes_total = sum(e.size for e in entries)
    report.status_classes = dict(sorted(classes.items()))
    errors = classes.get("4xx", 0) + classes.get("5xx", 0)
    report.error_rate = errors / report.total
    report.top_ips = ips.most_common(top)
    report.top_paths = paths.most_common(top)
    report.top_404 = not_found.most_common(top)
    report.top_agents = agents.most_common(top)
    report.per_hour = sorted(hours.items())

    # ---- per-IP security signals ----
    notfound_by_ip: Counter = Counter()
    failed_login_by_ip: Counter = Counter()
    probes_by_ip: Dict[str, Counter] = defaultdict(Counter)
    scanner_agent_by_ip: Dict[str, str] = {}

    for e in entries:
        if e.status == 404:
            notfound_by_ip[e.ip] += 1
        if e.method == "POST" and LOGIN_PATH.search(e.path) and e.status in (401, 403):
            failed_login_by_ip[e.ip] += 1
        for pattern, label in SUSPICIOUS_PATHS:
            if pattern.search(e.path):
                probes_by_ip[e.ip][label] += 1
        if e.agent and SCANNER_AGENTS.search(e.agent):
            scanner_agent_by_ip.setdefault(e.ip, SCANNER_AGENTS.search(e.agent).group(0).lower())

    findings: List[Finding] = []
    for ip, n in failed_login_by_ip.items():
        if n >= bruteforce_threshold:
            findings.append(Finding(
                "high", "login brute force", ip,
                f"{n} failed login requests (HTTP 401/403 on POST to a login path)", n))
    for ip, n in notfound_by_ip.items():
        if n >= scan_threshold:
            findings.append(Finding(
                "medium", "scanning", ip, f"{n} requests returned 404 (probing for hidden files)", n))
    for ip, labels in probes_by_ip.items():
        total = sum(labels.values())
        summary = ", ".join(f"{k} x{v}" for k, v in labels.most_common())
        sev = "high" if total >= 3 else "medium"
        findings.append(Finding(sev, "malicious paths", ip, summary, total))
    for ip, tool in scanner_agent_by_ip.items():
        findings.append(Finding(
            "high", "attack tool user-agent", ip, f"user-agent identifies as '{tool}'", ips[ip]))

    report.findings = _sort_findings(findings)
    return report


def analyze_auth(
    events: Sequence[AuthEvent],
    top: int = 10,
    bruteforce_threshold: int = 5,
    spray_threshold: int = 5,
) -> AuthReport:
    report = AuthReport()
    failed_by_ip: Counter = Counter()
    failed_by_user: Counter = Counter()
    users_by_ip: Dict[str, Set[str]] = defaultdict(set)
    failures_before_accept: Dict[str, int] = defaultdict(int)
    compromised: Dict[str, Tuple[str, int]] = {}

    for ev in events:
        if ev.kind == "failed":
            report.failed_total += 1
            failed_by_ip[ev.ip] += 1
            failed_by_user[ev.user] += 1
            users_by_ip[ev.ip].add(ev.user)
            failures_before_accept[ev.ip] += 1
        elif ev.kind == "accepted":
            report.accepted_total += 1
            prior = failures_before_accept.get(ev.ip, 0)
            if prior >= bruteforce_threshold and ev.ip not in compromised:
                compromised[ev.ip] = (ev.user, prior)

    report.unique_attackers = len(failed_by_ip)
    report.top_failed_ips = failed_by_ip.most_common(top)
    report.top_failed_users = failed_by_user.most_common(top)

    findings: List[Finding] = []
    for ip, (user, prior) in compromised.items():
        findings.append(Finding(
            "critical", "login after brute force", ip,
            f"successful login as '{user}' after {prior} failed attempts: possible compromise", prior))
    for ip, n in failed_by_ip.items():
        if n >= bruteforce_threshold:
            findings.append(Finding(
                "high", "SSH brute force", ip, f"{n} failed SSH logins", n))
    for ip, users in users_by_ip.items():
        if len(users) >= spray_threshold:
            findings.append(Finding(
                "high", "username spraying", ip,
                f"tried {len(users)} different usernames", failed_by_ip[ip]))
    root_attempts = failed_by_user.get("root", 0)
    if root_attempts:
        findings.append(Finding(
            "medium", "root login attempts", "(multiple)",
            f"{root_attempts} failed attempts against the root account", root_attempts))

    report.findings = _sort_findings(findings)
    return report
