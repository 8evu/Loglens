import unittest
from datetime import datetime

from loglens.analyzer import analyze_auth, analyze_web
from loglens.parser import AuthEvent, WebEntry


def web(ip, path="/", status=200, method="GET", agent="Mozilla/5.0", size=100):
    return WebEntry(ip, datetime(2026, 12, 1, 10, 0, 0), method, path, status, size, "", agent)


def auth(kind, user, ip, invalid=False):
    return AuthEvent(datetime(2026, 12, 1, 10, 0, 0), "h", kind, user, ip, "password", invalid)


class WebAnalysisTests(unittest.TestCase):
    def test_basic_stats(self):
        entries = [web("1.1.1.1"), web("1.1.1.1"), web("2.2.2.2", status=404), web("3.3.3.3", status=500)]
        r = analyze_web(entries)
        self.assertEqual(r.total, 4)
        self.assertEqual(r.unique_ips, 3)
        self.assertEqual(r.top_ips[0], ("1.1.1.1", 2))
        self.assertAlmostEqual(r.error_rate, 0.5)
        self.assertEqual(r.status_classes, {"2xx": 2, "4xx": 1, "5xx": 1})
        self.assertEqual(r.bytes_total, 400)

    def test_empty_input(self):
        r = analyze_web([])
        self.assertEqual(r.total, 0)
        self.assertEqual(r.findings, [])

    def test_login_bruteforce_detected(self):
        entries = [web("9.9.9.9", "/login", 401, "POST") for _ in range(5)]
        entries.append(web("8.8.8.8", "/login", 401, "POST"))
        kinds = {(f.source, f.kind) for f in analyze_web(entries, bruteforce_threshold=5).findings}
        self.assertIn(("9.9.9.9", "login brute force"), kinds)
        self.assertNotIn(("8.8.8.8", "login brute force"), kinds)

    def test_scanner_by_404_count(self):
        entries = [web("7.7.7.7", f"/x{i}", 404) for i in range(15)]
        kinds = {f.kind for f in analyze_web(entries, scan_threshold=15).findings}
        self.assertIn("scanning", kinds)
        kinds = {f.kind for f in analyze_web(entries, scan_threshold=16).findings}
        self.assertNotIn("scanning", kinds)

    def test_malicious_paths_and_agent(self):
        entries = [
            web("6.6.6.6", "/.env", 404),
            web("6.6.6.6", "/wp-login.php", 404),
            web("6.6.6.6", "/a/../../etc/passwd", 404),
            web("5.5.5.5", "/", 200, agent="sqlmap/1.7"),
        ]
        findings = analyze_web(entries).findings
        by = {(f.source, f.kind): f for f in findings}
        self.assertEqual(by[("6.6.6.6", "malicious paths")].severity, "high")
        self.assertIn(("5.5.5.5", "attack tool user-agent"), by)

    def test_normal_traffic_has_no_findings(self):
        entries = [web(f"10.0.0.{i % 5}", "/", 200) for i in range(50)]
        self.assertEqual(analyze_web(entries).findings, [])


class AuthAnalysisTests(unittest.TestCase):
    def test_bruteforce_and_counts(self):
        events = [auth("failed", "root", "1.1.1.1") for _ in range(6)] + [auth("accepted", "alice", "2.2.2.2")]
        r = analyze_auth(events, bruteforce_threshold=5)
        self.assertEqual(r.failed_total, 6)
        self.assertEqual(r.accepted_total, 1)
        self.assertEqual(r.top_failed_users[0], ("root", 6))
        self.assertIn("SSH brute force", {f.kind for f in r.findings})
        self.assertIn("root login attempts", {f.kind for f in r.findings})

    def test_login_after_bruteforce_is_critical_and_first(self):
        events = [auth("failed", "deploy", "3.3.3.3") for _ in range(5)] + [auth("accepted", "deploy", "3.3.3.3")]
        findings = analyze_auth(events, bruteforce_threshold=5).findings
        self.assertEqual(findings[0].severity, "critical")
        self.assertEqual(findings[0].source, "3.3.3.3")

    def test_success_before_failures_is_not_flagged(self):
        events = [auth("accepted", "deploy", "3.3.3.3")] + [auth("failed", "deploy", "3.3.3.3") for _ in range(9)]
        kinds = {f.kind for f in analyze_auth(events, bruteforce_threshold=5).findings}
        self.assertNotIn("login after brute force", kinds)

    def test_spraying(self):
        events = [auth("failed", f"user{i}", "4.4.4.4", True) for i in range(5)]
        kinds = {f.kind for f in analyze_auth(events, bruteforce_threshold=99, spray_threshold=5).findings}
        self.assertEqual(kinds, {"username spraying"})


if __name__ == "__main__":
    unittest.main()
