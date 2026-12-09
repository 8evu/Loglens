"""Generate realistic sample logs (deterministic) for trying out LogLens.

    python samples/generate_samples.py

Writes samples/access.log and samples/auth.log. All IPs come from the
documentation ranges (RFC 5737), so none of them belong to real hosts.
"""

import os
import random
from datetime import datetime, timedelta, timezone

random.seed(42)
HERE = os.path.dirname(os.path.abspath(__file__))
START = datetime(2026, 12, 1, 0, 0, 0)
TZ = timezone(timedelta(hours=3))


def web_line(ip, when, method, path, status, size, agent, referer="-"):
    ts = when.replace(tzinfo=TZ).strftime("%d/%b/%Y:%H:%M:%S %z")
    return when, f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "{referer}" "{agent}"'


def rand_time():
    return START + timedelta(seconds=random.randint(0, 86399))


def build_access():
    rows = []
    browsers = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_1) AppleWebKit/605.1.15 Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
        "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    ]
    pages = ["/", "/index.html", "/about", "/pricing", "/blog", "/blog/hello-world",
             "/blog/release-notes", "/contact", "/static/app.js", "/static/style.css",
             "/images/logo.png", "/api/products", "/api/products/42", "/favicon.ico"]
    visitors = [f"198.51.100.{i}" for i in range(100, 140)]

    for _ in range(1800):
        ip = random.choice(visitors)
        path = random.choice(pages)
        roll = random.random()
        status = 200 if roll < 0.90 else (304 if roll < 0.94 else (404 if roll < 0.98 else 500))
        size = random.randint(300, 48000) if status == 200 else random.randint(0, 600)
        rows.append(web_line(ip, rand_time(), "GET", path, status, size, random.choice(browsers)))

    # Credential-stuffing bot against the login form.
    for _ in range(60):
        rows.append(web_line("203.0.113.45", rand_time(), "POST", "/login", 401, 312, "python-requests/2.31"))

    # Scanner hunting for secrets and admin panels.
    probe_paths = ["/.env", "/.git/config", "/wp-login.php", "/wp-admin/", "/xmlrpc.php",
                   "/phpmyadmin/", "/admin", "/backup.zip", "/config.php", "/.aws/credentials",
                   "/server-status", "/../../etc/passwd", "/db.sql", "/old/", "/test.php"]
    for _ in range(70):
        rows.append(web_line("203.0.113.88", rand_time(), "GET", random.choice(probe_paths), 404, 162,
                             "Mozilla/5.0 (compatible; scanner)"))

    # sqlmap against an API endpoint.
    for _ in range(25):
        rows.append(web_line("192.0.2.77", rand_time(), "GET",
                             "/api/products?id=1%20UNION%20SELECT%20password%20FROM%20users", 500, 410,
                             "sqlmap/1.7.11#stable (https://sqlmap.org)"))

    rows.sort(key=lambda r: r[0])
    return [line for _, line in rows]


def auth_line(when, host, msg, pid):
    stamp = f"{when.strftime('%b')} {when.day:>2} {when.strftime('%H:%M:%S')}"
    return when, f"{stamp} {host} sshd[{pid}]: {msg}"


def build_auth():
    rows = []
    host = "web01"
    pid = 2000

    def nxt():
        nonlocal pid
        pid += 1
        return pid

    # Legitimate users.
    for _ in range(40):
        user = random.choice(["alice", "bob", "deploy"])
        ip = random.choice(["192.0.2.10", "192.0.2.11", "192.0.2.12"])
        rows.append(auth_line(rand_time(), host,
                              f"Accepted publickey for {user} from {ip} port {random.randint(30000, 60000)} ssh2", nxt()))
    # A couple of honest typos.
    for _ in range(3):
        rows.append(auth_line(rand_time(), host,
                              f"Failed password for alice from 192.0.2.10 port {random.randint(30000, 60000)} ssh2", nxt()))

    # Classic brute force on root and common usernames.
    for _ in range(90):
        user = random.choice(["root", "root", "root", "admin", "ubuntu", "test", "oracle"])
        invalid = "" if user == "root" else "invalid user "
        rows.append(auth_line(rand_time(), host,
                              f"Failed password for {invalid}{user} from 203.0.113.9 port {random.randint(30000, 60000)} ssh2", nxt()))

    # Password spraying: many usernames, few tries each.
    for user in ["info", "support", "git", "postgres", "mysql", "ftp", "jenkins", "user"]:
        for _ in range(2):
            rows.append(auth_line(rand_time(), host,
                                  f"Failed password for invalid user {user} from 192.0.2.150 port {random.randint(30000, 60000)} ssh2", nxt()))

    # Brute force that succeeds: the scary one.
    base = START + timedelta(hours=14)
    for i in range(14):
        rows.append(auth_line(base + timedelta(seconds=i * 7), host,
                              f"Failed password for deploy from 198.51.100.77 port {40000 + i} ssh2", nxt()))
    rows.append(auth_line(base + timedelta(seconds=14 * 7), host,
                          "Accepted password for deploy from 198.51.100.77 port 40015 ssh2", nxt()))

    rows.sort(key=lambda r: r[0])
    return [line for _, line in rows]


def main():
    with open(os.path.join(HERE, "access.log"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(build_access()) + "\n")
    with open(os.path.join(HERE, "auth.log"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(build_auth()) + "\n")
    print("Wrote samples/access.log and samples/auth.log")


if __name__ == "__main__":
    main()
