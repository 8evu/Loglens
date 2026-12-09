"""Rendering: plain-text and self-contained HTML reports."""

from __future__ import annotations

import html
from dataclasses import asdict
from datetime import datetime
from typing import List, Optional, Sequence, Tuple

from .analyzer import AuthReport, Finding, WebReport

SEV_LABEL = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}


def human_bytes(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{int(size)} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


# --------------------------------------------------------------------------
# Plain text
# --------------------------------------------------------------------------

def _text_table(title: str, rows: Sequence[Tuple[str, int]]) -> List[str]:
    if not rows:
        return []
    width = max(len(str(k)) for k, _ in rows)
    width = min(width, 60)
    out = [f"  {title}"]
    for key, val in rows:
        out.append(f"    {str(key)[:60]:<{width}}  {val}")
    out.append("")
    return out


def _text_findings(findings: Sequence[Finding]) -> List[str]:
    if not findings:
        return ["  Findings: none (nothing suspicious above thresholds)", ""]
    out = [f"  Findings ({len(findings)})"]
    for f in findings:
        out.append(f"    [{SEV_LABEL.get(f.severity, f.severity.upper()):<8}] {f.source}: {f.kind} - {f.detail}")
    out.append("")
    return out


def render_text(web: Optional[WebReport], auth: Optional[AuthReport]) -> str:
    lines: List[str] = []
    if web is not None:
        lines += ["== Web access log ==", ""]
        lines += [
            f"  Requests:    {web.total}",
            f"  Unique IPs:  {web.unique_ips}",
            f"  Traffic:     {human_bytes(web.bytes_total)}",
            f"  Error rate:  {web.error_rate * 100:.1f}% (4xx + 5xx)",
            "  Status:      " + ", ".join(f"{k}: {v}" for k, v in web.status_classes.items()),
            "",
        ]
        lines += _text_findings(web.findings)
        lines += _text_table("Top IPs", web.top_ips)
        lines += _text_table("Top paths", web.top_paths)
        lines += _text_table("Top 404 paths", web.top_404)
    if auth is not None:
        lines += ["== SSH auth log ==", ""]
        lines += [
            f"  Failed logins:    {auth.failed_total}",
            f"  Accepted logins:  {auth.accepted_total}",
            f"  Distinct sources: {auth.unique_attackers}",
            "",
        ]
        lines += _text_findings(auth.findings)
        lines += _text_table("Top failing IPs", auth.top_failed_ips)
        lines += _text_table("Top targeted usernames", auth.top_failed_users)
    return "\n".join(lines).rstrip() + "\n"


def to_json_dict(web: Optional[WebReport], auth: Optional[AuthReport]) -> dict:
    return {
        "web": asdict(web) if web is not None else None,
        "auth": asdict(auth) if auth is not None else None,
    }


# --------------------------------------------------------------------------
# HTML
# --------------------------------------------------------------------------

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2430;--muted:#667085;--line:#e4e7ec;--accent:#2f6fed;
--critical:#b42318;--high:#d92d20;--medium:#b54708;--low:#475467;--bar:#9db8f5}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--card:#171c24;--text:#e6e9ef;--muted:#98a2b3;
--line:#2a313c;--accent:#7aa2ff;--critical:#ff8a80;--high:#ff7b72;--medium:#f0a561;--low:#98a2b3;--bar:#2f4a85}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:32px 0 12px}h3{font-size:15px;margin:0 0 10px}
.sub{color:var(--muted);margin:0 0 24px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}
.stat,.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.stat b{display:block;font-size:22px}.stat span{color:var(--muted);font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:12px}
table{width:100%;border-collapse:collapse;font-size:14px}
td,th{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.k{word-break:break-all}
td.ip{white-space:nowrap}
.bar{height:6px;background:var(--bar);border-radius:3px;margin-top:4px}
.sev{font-weight:700;font-size:12px}
.sev.critical{color:var(--critical)}.sev.high{color:var(--high)}.sev.medium{color:var(--medium)}.sev.low{color:var(--low)}
.ok{color:var(--muted)}
footer{margin-top:40px;color:var(--muted);font-size:13px}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _html_table(title: str, rows: Sequence[Tuple[str, int]], key_header: str = "Item") -> str:
    if not rows:
        return ""
    peak = max(v for _, v in rows) or 1
    body = "".join(
        f'<tr><td class="k">{_e(k)}<div class="bar" style="width:{max(2, int(v / peak * 100))}%"></div></td>'
        f'<td class="n">{v}</td></tr>'
        for k, v in rows
    )
    return (f'<div class="card"><h3>{_e(title)}</h3><table><tr><th>{_e(key_header)}</th>'
            f'<th style="text-align:right">Count</th></tr>{body}</table></div>')


def _html_findings(findings: Sequence[Finding]) -> str:
    if not findings:
        return '<div class="card ok">No suspicious activity above the configured thresholds.</div>'
    rows = "".join(
        f'<tr><td><span class="sev {_e(f.severity)}">{_e(SEV_LABEL.get(f.severity, f.severity))}</span></td>'
        f'<td class="ip">{_e(f.source)}</td><td>{_e(f.kind)}</td><td>{_e(f.detail)}</td></tr>'
        for f in findings
    )
    return (f'<div class="card"><table><tr><th>Severity</th><th>Source</th><th>Type</th><th>Details</th></tr>'
            f'{rows}</table></div>')


def _stat(label: str, value: object) -> str:
    return f'<div class="stat"><b>{_e(value)}</b><span>{_e(label)}</span></div>'


def render_html(
    web: Optional[WebReport],
    auth: Optional[AuthReport],
    sources: Sequence[str] = (),
    title: str = "LogLens report",
) -> str:
    parts: List[str] = []
    if web is not None:
        parts.append("<h2>Web access log</h2>")
        parts.append('<div class="stats">' + "".join([
            _stat("requests", web.total),
            _stat("unique IPs", web.unique_ips),
            _stat("traffic", human_bytes(web.bytes_total)),
            _stat("error rate (4xx+5xx)", f"{web.error_rate * 100:.1f}%"),
            _stat("findings", len(web.findings)),
        ]) + "</div>")
        parts.append("<h3>Findings</h3>" + _html_findings(web.findings))
        parts.append('<h3 style="margin-top:20px">Traffic</h3><div class="grid">'
                     + _html_table("Top IPs", web.top_ips, "IP")
                     + _html_table("Top paths", web.top_paths, "Path")
                     + _html_table("Top 404 paths", web.top_404, "Path")
                     + _html_table("Status classes", list(web.status_classes.items()), "Class")
                     + _html_table("Requests per hour", web.per_hour[:48], "Hour")
                     + _html_table("Top user agents", web.top_agents, "User agent")
                     + "</div>")
    if auth is not None:
        parts.append("<h2>SSH auth log</h2>")
        parts.append('<div class="stats">' + "".join([
            _stat("failed logins", auth.failed_total),
            _stat("accepted logins", auth.accepted_total),
            _stat("distinct failing IPs", auth.unique_attackers),
            _stat("findings", len(auth.findings)),
        ]) + "</div>")
        parts.append("<h3>Findings</h3>" + _html_findings(auth.findings))
        parts.append('<h3 style="margin-top:20px">Activity</h3><div class="grid">'
                     + _html_table("Top failing IPs", auth.top_failed_ips, "IP")
                     + _html_table("Top targeted usernames", auth.top_failed_users, "Username")
                     + "</div>")
    if not parts:
        parts.append('<div class="card ok">No recognizable log entries were found.</div>')

    src = ", ".join(_e(s) for s in sources) or "n/a"
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    return (
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
        f"<title>{_e(title)}</title><style>{CSS}</style></head><body><main>"
        f"<h1>{_e(title)}</h1><p class=\"sub\">Sources: {src}</p>"
        + "".join(parts)
        + f"<footer>Generated by LogLens on {stamp}</footer></main></body></html>\n"
    )
