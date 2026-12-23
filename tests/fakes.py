"""Configurable fake backend: tests never touch the real network."""

from netdiag.models import DnsResult, HttpResult, PingResult, TcpResult, TlsResult


class FakeBackend:
    def __init__(self, dns=None, ping=None, tcp=None, http=None, tls=None):
        self._dns = dns
        self._ping = ping
        self._tcp = tcp or {}          # port -> TcpResult
        self._http = http
        self._tls = tls
        self.calls = []

    def resolve(self, host):
        self.calls.append(("resolve", host))
        return self._dns or DnsResult(host=host, ok=True,
                                      addresses=["203.0.113.10"], latency_ms=12.0)

    def ping(self, host, count=4, timeout=2.0):
        self.calls.append(("ping", host))
        return self._ping or PingResult(host=host, status="ok", transmitted=count,
                                        received=count, loss_percent=0.0, avg_ms=9.5)

    def tcp_connect(self, host, port, timeout=3.0):
        self.calls.append(("tcp", host, port))
        return self._tcp.get(port) or TcpResult(host=host, port=port,
                                                status="open", latency_ms=10.0)

    def http_get(self, url, timeout=5.0):
        self.calls.append(("http", url))
        return self._http or HttpResult(url=url, ok=True, status=200,
                                        final_url=url, latency_ms=80.0)

    def tls_certificate(self, host, port=443, timeout=5.0):
        self.calls.append(("tls", host, port))
        return self._tls or TlsResult(host=host, port=port, ok=True,
                                      subject="CN=example.test",
                                      issuer="CN=Test CA",
                                      not_after="2027-06-01T00:00:00+00:00",
                                      days_remaining=300)
