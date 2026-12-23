"""Deterministic fake backend for ``--demo`` mode and documentation.

Simulates a very common helpdesk case: the service is healthy over
HTTPS, but ping is blocked — so the diagnosis must not call it an outage.
No network access is made.
"""

from __future__ import annotations

from .models import DnsResult, HttpResult, PingResult, RedirectHop, TcpResult, TlsResult


class DemoBackend:
    def resolve(self, host: str) -> DnsResult:
        return DnsResult(host=host, ok=True,
                         addresses=["93.184.216.34", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"],
                         latency_ms=18.4)

    def ping(self, host: str, count: int = 4, timeout: float = 2.0) -> PingResult:
        return PingResult(host=host, status="unavailable",
                          error="ping is blocked on this system (ICMP not permitted). "
                                "This says nothing about the target — rely on TCP/HTTP checks.")

    def tcp_connect(self, host: str, port: int, timeout: float = 3.0) -> TcpResult:
        latency = {80: 24.1, 443: 23.6}.get(port, 25.0)
        return TcpResult(host=host, port=port, status="open", latency_ms=latency)

    def http_get(self, url: str, timeout: float = 5.0) -> HttpResult:
        return HttpResult(
            url=url, ok=True, status=200, final_url="https://example.com/",
            redirects=[RedirectHop(url="http://example.com/", status=301)],
            latency_ms=112.7, server="ECS (demo)")

    def tls_certificate(self, host: str, port: int = 443,
                        timeout: float = 5.0) -> TlsResult:
        return TlsResult(host=host, port=port, ok=True,
                         subject="CN=example.com",
                         issuer="C=US, O=Demo CA, CN=Demo TLS CA",
                         not_after="2027-01-15T00:00:00+00:00",
                         days_remaining=212)
