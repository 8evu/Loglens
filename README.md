# LogLens

A zero-dependency command-line tool that reads **Nginx/Apache access logs** and **SSH auth logs**, finds the noisy and the dangerous, and writes a clean, self-contained **HTML report**.

No packages to install, no services to run, nothing leaves your machine. Pure Python standard library.

![LogLens HTML report](docs/report.png)

## What it finds

**Web access logs** (Nginx / Apache, combined or common format)

- Top IPs, paths, 404s, user agents, requests per hour, traffic volume, error rate
- Login brute force (repeated failed `POST` to login paths)
- Scanners (lots of 404s from one IP)
- Malicious paths: `.env` / `.git` probes, WordPress and phpMyAdmin probes, path traversal, `/etc/passwd`, SQL injection and XSS attempts
- Attack tools by user agent (sqlmap, nikto, nmap, gobuster, ...)

**SSH auth logs** (`/var/log/auth.log`, `/var/log/secure`)

- Brute force by source IP and by targeted username
- Username spraying (one IP, many usernames)
- **A successful login after a brute-force run** (flagged as critical: possible compromise)
- Attempts against `root`

Findings are ranked `critical > high > medium > low`.

## Quick start

Requires Python 3.9+.

```bash
git clone https://github.com/<8evu>/loglens.git
cd loglens

# try it on the bundled sample logs
python -m loglens samples/access.log samples/auth.log --year 2026 --html report.html
```

Or install the `loglens` command:

```bash
pip install .
loglens /var/log/nginx/access.log /var/log/auth.log --html report.html
```

The log type is auto-detected per file. You can mix web and auth logs in one run, and `.gz` files work as they are (handy for rotated logs).

## Example output

```
== SSH auth log ==

  Failed logins:    123
  Accepted logins:  41

  Findings (7)
    [CRITICAL] 198.51.100.77: login after brute force - successful login as 'deploy' after 14 failed attempts: possible compromise
    [HIGH    ] 203.0.113.9: SSH brute force - 90 failed SSH logins
    [HIGH    ] 192.0.2.150: username spraying - tried 8 different usernames
    ...
```

## Options

| Option | Meaning |
| --- | --- |
| `--html FILE` | Also write a self-contained HTML report (light/dark aware, works offline) |
| `--json` | Print machine-readable JSON instead of the text report |
| `--type auto\|web\|auth` | Force the log type (default: auto-detect) |
| `--top N` | Rows per top-N table (default 10) |
| `--year YYYY` | Year for auth logs, since syslog timestamps have none (default: current year) |
| `--scan-threshold N` | 404s from one IP before it counts as scanning (default 15) |
| `--bruteforce-threshold N` | Failed logins from one IP before it is flagged (default 5) |
| `--fail-on SEVERITY` | Exit with code 2 if a finding of that severity or worse exists |

### Use it in CI or cron

```bash
loglens access.log --fail-on high || echo "suspicious traffic found" | mail -s "LogLens alert" sunpains@proton.me
```

Exit codes: `0` ok, `1` error (unreadable file, nothing recognized), `2` findings at or above `--fail-on`.

## Sample data

`samples/` contains a deterministic, realistic pair of logs with a credential-stuffing bot, a scanner, a sqlmap run, SSH brute force, username spraying and one successful break-in. Regenerate them with:

```bash
python samples/generate_samples.py
```

All IP addresses come from the documentation ranges (RFC 5737); none belong to real hosts.

## Project layout

```
loglens/
  parser.py      log line parsers and format detection
  analyzer.py    statistics and detection rules
  report.py      text, JSON and HTML rendering
  cli.py         command-line interface
tests/           unittest suite (27 tests)
samples/         sample logs and their generator
docs/            report screenshot
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Limitations

- Heuristics, not an IDS: thresholds are tunable, but treat findings as leads to investigate.
- Only the default Nginx/Apache combined/common formats and OpenSSH messages are parsed. Custom `log_format` layouts are skipped.
- Syslog lines carry no year, so `--year` decides it. This only affects timestamps, not detection.

## License

MIT. See [LICENSE](LICENSE).
