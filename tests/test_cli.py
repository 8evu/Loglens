import contextlib
import gzip
import io
import json
import os
import tempfile
import unittest

from loglens.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACCESS = os.path.join(ROOT, "samples", "access.log")
AUTH = os.path.join(ROOT, "samples", "auth.log")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_text_report_on_samples(self):
        code, out, _ = run(ACCESS, AUTH, "--year", "2026")
        self.assertEqual(code, 0)
        self.assertIn("== Web access log ==", out)
        self.assertIn("== SSH auth log ==", out)
        self.assertIn("login after brute force", out)

    def test_json_output_is_valid(self):
        code, out, _ = run(ACCESS, "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["web"]["total"], 1955)
        self.assertIsNone(data["auth"])

    def test_html_report_written_and_escaped(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "evil.log")
            with open(log, "w") as fh:
                fh.write('1.2.3.4 - - [01/Dec/2026:10:00:00 +0000] "GET /<script>alert(1)</script> HTTP/1.1" '
                         '404 0 "-" "-"\n')
            target = os.path.join(tmp, "r.html")
            code, _, _ = run(log, "--html", target)
            self.assertEqual(code, 0)
            with open(target, encoding="utf-8") as fh:
                page = fh.read()
            self.assertTrue(page.startswith("<!doctype html>"))
            self.assertNotIn("<script>alert(1)", page)
            self.assertIn("&lt;script&gt;", page)

    def test_gzip_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            gz = os.path.join(tmp, "access.log.gz")
            with open(ACCESS, "rb") as src, gzip.open(gz, "wb") as dst:
                dst.write(src.read())
            code, out, _ = run(gz)
            self.assertEqual(code, 0)
            self.assertIn("Requests:    1955", out)

    def test_missing_file(self):
        code, _, err = run("/nonexistent/file.log")
        self.assertEqual(code, 1)
        self.assertIn("cannot read", err)

    def test_unrecognized_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "x.log")
            with open(log, "w") as fh:
                fh.write("hello\nworld\n")
            code, _, err = run(log)
            self.assertEqual(code, 1)
            self.assertIn("no recognizable log entries", err)

    def test_fail_on(self):
        self.assertEqual(run(ACCESS, "--fail-on", "high")[0], 2)
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "ok.log")
            with open(log, "w") as fh:
                fh.write('1.2.3.4 - - [01/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"\n')
            self.assertEqual(run(log, "--fail-on", "low")[0], 0)


if __name__ == "__main__":
    unittest.main()
