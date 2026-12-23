import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from netdiag.cli import main
from netdiag.models import HttpResult, TcpResult
from netdiag.report import render_markdown, render_text
from netdiag.runner import run_diagnostics

from tests.fakes import FakeBackend


def run_cli(argv, backend):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv, backend=backend)
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_healthy_exit_0(self):
        code, out, _ = run_cli(["example.test"], FakeBackend())
        self.assertEqual(code, 0)
        self.assertIn("No problems found", out)

    def test_critical_exit_2(self):
        backend = FakeBackend(
            tcp={443: TcpResult(host="h", port=443, status="closed")},
            http=HttpResult(url="https://h/", ok=False, error="refused"))
        code, out, _ = run_cli(["example.test", "--ports", "443"], backend)
        self.assertEqual(code, 2)
        self.assertIn("Port 443 is closed", out)

    def test_json_output(self):
        code, out, _ = run_cli(["example.test", "--json"], FakeBackend())
        data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(data["target"], "example.test")
        self.assertEqual(data["dns"]["addresses"], ["203.0.113.10"])
        self.assertEqual(data["worst_severity"], "ok")
        self.assertTrue(data["findings"])

    def test_markdown_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "report.md"
            code, _, err = run_cli(
                ["example.test", "--markdown", str(path)], FakeBackend())
            self.assertEqual(code, 0)
            text = path.read_text(encoding="utf-8")
            self.assertIn("# Network diagnostics — example.test", text)
            self.assertIn("Diagnosis & next steps", text)
            self.assertIn("Markdown report written", err)

    def test_url_only_derives_host_and_port(self):
        backend = FakeBackend()
        code, _, _ = run_cli(["--url", "https://example.test/login"], backend)
        self.assertEqual(code, 0)
        self.assertIn(("resolve", "example.test"), backend.calls)
        self.assertIn(("tcp", "example.test", 443), backend.calls)

    def test_no_ping_skips_ping(self):
        backend = FakeBackend()
        run_cli(["example.test", "--no-ping"], backend)
        self.assertNotIn("ping", [c[0] for c in backend.calls])

    def test_demo_mode_needs_no_backend_or_network(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["example.com", "--demo"])
        self.assertEqual(code, 0)
        self.assertIn("Ping: unavailable", out.getvalue())

    def test_usage_errors_exit_64(self):
        for argv in ([], ["example.test", "--ports", "99999"],
                     ["example.test", "--ports", "abc"],
                     ["--url", "ftp://example.test"]):
            with self.assertRaises(SystemExit) as ctx:
                with redirect_stderr(io.StringIO()):
                    main(argv, backend=FakeBackend())
            self.assertEqual(ctx.exception.code, 64, argv)

    def test_port_cap_refuses_scanning(self):
        many = ",".join(str(p) for p in range(1, 30))
        with self.assertRaises(SystemExit) as ctx:
            with redirect_stderr(io.StringIO()):
                main(["example.test", "--ports", many], backend=FakeBackend())
        self.assertEqual(ctx.exception.code, 64)


class ReportTests(unittest.TestCase):
    def test_text_and_markdown_contain_findings(self):
        report = run_diagnostics("example.test", FakeBackend())
        self.assertIn("Overall: OK", render_text(report))
        md = render_markdown(report)
        self.assertIn("| DNS |", md)
        self.assertIn("authorisation", md)


if __name__ == "__main__":
    unittest.main()
