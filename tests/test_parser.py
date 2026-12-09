import unittest

from loglens.parser import (
    detect_format,
    parse_auth_line,
    parse_web_line,
)

WEB_OK = ('203.0.113.5 - - [01/Dec/2026:10:15:30 +0300] "GET /blog?id=1 HTTP/1.1" 200 1234 '
          '"https://example.com/" "Mozilla/5.0"')
AUTH_FAIL = "Dec  1 10:15:30 web01 sshd[123]: Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2"
AUTH_OK = "Dec 11 03:04:05 web01 sshd[124]: Accepted publickey for alice from 192.0.2.10 port 5555 ssh2"


class WebParserTests(unittest.TestCase):
    def test_parses_combined_line(self):
        e = parse_web_line(WEB_OK)
        self.assertEqual(e.ip, "203.0.113.5")
        self.assertEqual(e.method, "GET")
        self.assertEqual(e.path, "/blog?id=1")
        self.assertEqual(e.status, 200)
        self.assertEqual(e.size, 1234)
        self.assertEqual(e.agent, "Mozilla/5.0")
        self.assertEqual(e.time.hour, 10)

    def test_common_format_without_agent(self):
        e = parse_web_line('1.2.3.4 - bob [01/Dec/2026:10:15:30 +0000] "GET / HTTP/1.0" 304 -')
        self.assertEqual(e.status, 304)
        self.assertEqual(e.size, 0)
        self.assertEqual(e.agent, "")

    def test_garbage_request_does_not_crash(self):
        e = parse_web_line('1.2.3.4 - - [01/Dec/2026:10:15:30 +0000] "\\x16\\x03" 400 0 "-" "-"')
        self.assertIsNotNone(e)
        self.assertEqual(e.status, 400)

    def test_invalid_line_returns_none(self):
        self.assertIsNone(parse_web_line("this is not a log line"))
        self.assertIsNone(parse_web_line(""))


class AuthParserTests(unittest.TestCase):
    def test_failed_invalid_user(self):
        e = parse_auth_line(AUTH_FAIL, 2026)
        self.assertEqual(e.kind, "failed")
        self.assertEqual(e.user, "admin")
        self.assertEqual(e.ip, "203.0.113.9")
        self.assertTrue(e.invalid_user)
        self.assertEqual(e.time.year, 2026)

    def test_accepted(self):
        e = parse_auth_line(AUTH_OK, 2026)
        self.assertEqual(e.kind, "accepted")
        self.assertEqual(e.method, "publickey")
        self.assertEqual((e.time.month, e.time.day), (12, 11))

    def test_ignores_other_processes_and_noise(self):
        self.assertIsNone(parse_auth_line("Dec  1 10:00:00 web01 CRON[1]: session opened", 2026))
        self.assertIsNone(parse_auth_line("Dec  1 10:00:00 web01 sshd[1]: Server listening on 0.0.0.0", 2026))
        self.assertIsNone(parse_auth_line("garbage", 2026))


class DetectTests(unittest.TestCase):
    def test_detects_web(self):
        self.assertEqual(detect_format([WEB_OK, WEB_OK]), "web")

    def test_detects_auth(self):
        self.assertEqual(detect_format(["", AUTH_FAIL, AUTH_OK]), "auth")

    def test_unknown(self):
        self.assertIsNone(detect_format(["hello", "world"]))


if __name__ == "__main__":
    unittest.main()
