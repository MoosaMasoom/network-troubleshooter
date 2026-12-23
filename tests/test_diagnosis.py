import unittest

from netdiag.diagnosis import diagnose
from netdiag.models import (DnsResult, HttpResult, PingResult, RedirectHop,
                            Report, Severity, TcpResult, TlsResult)


def make_report(**kwargs):
    report = Report(target="example.test", generated_at="2026-12-23T00:00:00+00:00")
    report.dns = kwargs.get("dns", DnsResult(host="example.test", ok=True,
                                             addresses=["203.0.113.10"], latency_ms=10))
    report.ping = kwargs.get("ping", PingResult(host="example.test", status="ok",
                                                transmitted=4, received=4,
                                                loss_percent=0.0, avg_ms=10.0))
    report.tcp = kwargs.get("tcp", [TcpResult(host="example.test", port=443,
                                              status="open", latency_ms=10)])
    report.http = kwargs.get("http", HttpResult(url="https://example.test/", ok=True,
                                                status=200, latency_ms=50))
    report.tls = kwargs.get("tls", TlsResult(host="example.test", ok=True,
                                             days_remaining=300,
                                             not_after="2027-10-01T00:00:00+00:00"))
    report.findings = diagnose(report)
    return report


def codes(report):
    return [f.code for f in report.findings]


class DiagnosisTests(unittest.TestCase):
    def test_healthy(self):
        report = make_report()
        self.assertIn("healthy", codes(report))
        self.assertEqual(report.exit_code, 0)

    def test_dns_fails_but_ip_works(self):
        report = make_report(dns=DnsResult(host="example.test", ok=False,
                                           error="DNS lookup failed: NXDOMAIN"))
        self.assertIn("dns-fails-but-ip-works", codes(report))
        self.assertEqual(report.exit_code, 2)

    def test_dns_failure_nothing_works(self):
        report = make_report(
            dns=DnsResult(host="x", ok=False, error="nope"),
            ping=PingResult(host="x", status="unreachable", received=0),
            tcp=[TcpResult(host="x", port=443, status="error", error="DNS")],
            http=HttpResult(url="https://x/", ok=False, error="DNS"),
            tls=None)
        self.assertIn("dns-failure", codes(report))

    def test_icmp_blocked_but_service_up_is_not_an_outage(self):
        report = make_report(ping=PingResult(host="example.test",
                                             status="unreachable", received=0,
                                             transmitted=4, loss_percent=100.0))
        self.assertIn("icmp-blocked-service-up", codes(report))
        self.assertEqual(report.exit_code, 0)

    def test_ping_unavailable_is_info_only(self):
        report = make_report(ping=PingResult(host="example.test",
                                             status="unavailable",
                                             error="ICMP not permitted"))
        self.assertIn("ping-unavailable", codes(report))
        self.assertEqual(report.exit_code, 0)

    def test_port_closed_vs_timeout_give_different_advice(self):
        closed = make_report(tcp=[TcpResult(host="h", port=443, status="closed")],
                             http=HttpResult(url="https://h/", ok=False, error="refused"))
        self.assertIn("port-443-closed", codes(closed))
        timeout = make_report(tcp=[TcpResult(host="h", port=443, status="timeout")],
                              http=HttpResult(url="https://h/", ok=False, error="timeout"))
        self.assertIn("port-443-timeout", codes(timeout))
        self.assertIn("dns-ok-service-down", codes(timeout))

    def test_http_5xx_is_server_side(self):
        report = make_report(http=HttpResult(url="https://example.test/", ok=True,
                                             status=503))
        finding = next(f for f in report.findings if f.code == "http-5xx")
        self.assertEqual(finding.severity, Severity.CRITICAL)
        self.assertIn("not a client network problem", finding.detail)

    def test_http_4xx_is_warning(self):
        report = make_report(http=HttpResult(url="https://example.test/", ok=True,
                                             status=404))
        self.assertIn("http-4xx", codes(report))
        self.assertEqual(report.exit_code, 1)

    def test_many_redirects(self):
        hops = [RedirectHop(url=f"https://example.test/{i}", status=301)
                for i in range(7)]
        report = make_report(http=HttpResult(url="https://example.test/", ok=True,
                                             status=200, redirects=hops))
        self.assertIn("many-redirects", codes(report))

    def test_cert_expiry_thresholds(self):
        soon = make_report(tls=TlsResult(host="h", ok=True, days_remaining=20,
                                         not_after="2027-01-12T00:00:00+00:00"))
        self.assertIn("cert-expiring-soon", codes(soon))
        self.assertEqual(soon.exit_code, 1)
        urgent = make_report(tls=TlsResult(host="h", ok=True, days_remaining=3,
                                           not_after="2026-12-26T00:00:00+00:00"))
        self.assertIn("cert-expiring-critical", codes(urgent))
        expired = make_report(tls=TlsResult(host="h", ok=True, days_remaining=-5,
                                            not_after="2026-12-18T00:00:00+00:00"))
        self.assertIn("cert-expired", codes(expired))
        self.assertEqual(expired.exit_code, 2)

    def test_cert_verification_failure(self):
        report = make_report(tls=TlsResult(host="h", ok=True, days_remaining=100,
                                           verification_failed=True,
                                           error="hostname mismatch"))
        self.assertIn("tls-verification-failed", codes(report))

    def test_tls_inconclusive_when_https_works_via_proxy(self):
        report = make_report(
            http=HttpResult(url="https://example.test/", ok=True, status=200,
                            final_url="https://example.test/"),
            tls=TlsResult(host="h", ok=False, error="wrong version number"))
        self.assertIn("tls-check-inconclusive", codes(report))
        self.assertEqual(report.exit_code, 0)

    def test_packet_loss_and_latency(self):
        report = make_report(ping=PingResult(host="h", status="ok", transmitted=4,
                                             received=3, loss_percent=25.0,
                                             avg_ms=240.0))
        self.assertIn("packet-loss", codes(report))
        self.assertIn("high-latency", codes(report))
        self.assertEqual(report.exit_code, 1)

    def test_findings_sorted_critical_first(self):
        report = make_report(
            http=HttpResult(url="https://example.test/", ok=True, status=500),
            ping=PingResult(host="h", status="ok", transmitted=4, received=3,
                            loss_percent=25.0, avg_ms=10.0))
        self.assertEqual(report.findings[0].severity, Severity.CRITICAL)


if __name__ == "__main__":
    unittest.main()
