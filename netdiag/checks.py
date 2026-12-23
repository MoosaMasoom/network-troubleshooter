"""Network checks behind an injectable backend.

All real network access lives in :class:`StdlibBackend`. The check
functions and the CLI accept any object with the same methods, so unit
tests (and ``--demo`` mode) run with a fake backend and need no network
at all. Only the Python standard library is used.

Authorised use only: run this against hosts you own or are authorised
to diagnose. It performs single-host diagnostics (one DNS lookup, a
handful of TCP connects, one HTTP request, a few ICMP echoes) — it is
not a port scanner and must not be used to probe third parties.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Optional, Protocol
from urllib.parse import urlparse

from .models import DnsResult, HttpResult, PingResult, RedirectHop, TcpResult, TlsResult

USER_AGENT = "network-troubleshooter/1.0 (single-host diagnostics; authorised use only)"


class NetworkBackend(Protocol):
    """The seam between the diagnostics logic and the real network."""

    def resolve(self, host: str) -> DnsResult: ...
    def ping(self, host: str, count: int, timeout: float) -> PingResult: ...
    def tcp_connect(self, host: str, port: int, timeout: float) -> TcpResult: ...
    def http_get(self, url: str, timeout: float) -> HttpResult: ...
    def tls_certificate(self, host: str, port: int, timeout: float) -> TlsResult: ...


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Ping output parsing (pure functions, unit-tested with recorded output)
# --------------------------------------------------------------------------

def parse_ping_output(host: str, output: str) -> PingResult:
    """Parse Linux/macOS and Windows ``ping`` output into a PingResult."""
    text = output or ""

    # Packet counts: Linux/macOS "4 packets transmitted, 4 received, 0% packet loss"
    transmitted = received = None
    loss = None
    m = re.search(r"(\d+) packets transmitted, (\d+)(?: packets)? received", text)
    if m:
        transmitted, received = int(m.group(1)), int(m.group(2))
    m = re.search(r"([\d.]+)% packet loss", text)
    if m:
        loss = float(m.group(1))

    # Windows: "Packets: Sent = 4, Received = 4, Lost = 0 (0% loss)"
    m = re.search(r"Sent = (\d+), Received = (\d+), Lost = \d+ \((\d+)% loss\)", text)
    if m:
        transmitted, received, loss = int(m.group(1)), int(m.group(2)), float(m.group(3))

    # Average RTT: Linux "rtt min/avg/max/mdev = 1.1/2.2/3.3/0.4 ms",
    # macOS "round-trip min/avg/max/stddev = ...", Windows "Average = 2ms"
    avg = None
    m = re.search(r"(?:rtt|round-trip) min/avg/max/\w+ = [\d.]+/([\d.]+)/", text)
    if m:
        avg = float(m.group(1))
    else:
        m = re.search(r"Average = (\d+)ms", text)
        if m:
            avg = float(m.group(1))

    if received is None:
        return PingResult(host=host, status="unreachable",
                          error="Could not parse ping output; host may be unreachable.")
    if loss is None and transmitted:
        loss = round(100.0 * (transmitted - received) / transmitted, 1)
    status = "ok" if received > 0 else "unreachable"
    return PingResult(host=host, status=status, transmitted=transmitted,
                      received=received, loss_percent=loss, avg_ms=avg)


def ping_command(host: str, count: int, timeout: float,
                 system: Optional[str] = None) -> list[str]:
    """Build the platform-appropriate ping command (no shell, no injection)."""
    system = (system or platform.system()).lower()
    if system == "windows":
        # -w is per-reply timeout in milliseconds on Windows.
        return ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), host]
    if system == "darwin":
        # macOS -W is per-reply timeout in milliseconds.
        return ["ping", "-c", str(count), "-W", str(int(timeout * 1000)), host]
    # Linux iputils: -W is per-reply timeout in seconds.
    return ["ping", "-c", str(count), "-W", str(max(1, int(timeout))), host]


# --------------------------------------------------------------------------
# TLS certificate helpers (pure, unit-tested)
# --------------------------------------------------------------------------

def cert_days_remaining(not_after: datetime, now: Optional[datetime] = None) -> int:
    now = now or datetime.now(timezone.utc)
    return (not_after - now).days


def _flatten_name(name: tuple) -> Optional[str]:
    parts = [f"{k}={v}" for rdn in name for k, v in rdn]
    return ", ".join(parts) if parts else None


# --------------------------------------------------------------------------
# The real backend
# --------------------------------------------------------------------------

class _RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        super().__init__()
        self.hops: list[RedirectHop] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        self.hops.append(RedirectHop(url=req.full_url, status=code))
        if len(self.hops) > 10:
            raise urllib.error.HTTPError(
                req.full_url, code, "Too many redirects (>10); possible redirect loop.",
                headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class StdlibBackend:
    """Network checks implemented with socket / ssl / urllib / subprocess."""

    def resolve(self, host: str) -> DnsResult:
        if is_ip_literal(host):
            return DnsResult(host=host, ok=True, addresses=[host],
                             latency_ms=0.0, is_ip_literal=True)
        start = time.perf_counter()
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            return DnsResult(host=host, ok=False,
                             latency_ms=_ms(start), error=f"DNS lookup failed: {exc}")
        addresses: list[str] = []
        for info in infos:
            ip = info[4][0]
            if ip not in addresses:
                addresses.append(ip)
        return DnsResult(host=host, ok=bool(addresses), addresses=addresses,
                         latency_ms=_ms(start),
                         error=None if addresses else "DNS returned no addresses.")

    def ping(self, host: str, count: int = 4, timeout: float = 2.0) -> PingResult:
        cmd = ping_command(host, count, timeout)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=count * timeout + 5)
        except FileNotFoundError:
            return PingResult(host=host, status="unavailable",
                              error="ping executable not found on this system.")
        except subprocess.TimeoutExpired:
            return PingResult(host=host, status="unreachable",
                              error="ping timed out with no replies.")
        output = (proc.stdout or "") + (proc.stderr or "")
        # Raw ICMP sockets are commonly blocked in containers / by policy.
        if re.search(r"operation not permitted|permission denied|"
                     r"requires? (root|privilege)|socket:", output, re.IGNORECASE) \
                and "packets transmitted" not in output and "Packets:" not in output:
            return PingResult(
                host=host, status="unavailable",
                error="ping is blocked on this system (ICMP not permitted). "
                      "This says nothing about the target — rely on TCP/HTTP checks.")
        return parse_ping_output(host, output)

    def tcp_connect(self, host: str, port: int, timeout: float = 3.0) -> TcpResult:
        start = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return TcpResult(host=host, port=port, status="open",
                                 latency_ms=_ms(start))
        except ConnectionRefusedError:
            return TcpResult(host=host, port=port, status="closed",
                             latency_ms=_ms(start),
                             error="Connection refused — host reachable, nothing listening "
                                   "on this port (or a firewall is actively rejecting).")
        except (socket.timeout, TimeoutError):
            return TcpResult(host=host, port=port, status="timeout",
                             latency_ms=_ms(start),
                             error="No reply within timeout — packets may be dropped by a "
                                   "firewall, or the host/route is down.")
        except socket.gaierror as exc:
            return TcpResult(host=host, port=port, status="error",
                             latency_ms=_ms(start), error=f"DNS lookup failed: {exc}")
        except OSError as exc:
            return TcpResult(host=host, port=port, status="error",
                             latency_ms=_ms(start), error=str(exc))

    def http_get(self, url: str, timeout: float = 5.0) -> HttpResult:
        handler = _RecordingRedirectHandler()
        opener = urllib.request.build_opener(handler)
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT},
                                         method="GET")
        start = time.perf_counter()
        try:
            with opener.open(request, timeout=timeout) as response:
                response.read(1024)  # enough to confirm the body streams
                return HttpResult(url=url, ok=True, status=response.status,
                                  final_url=response.geturl(),
                                  redirects=handler.hops, latency_ms=_ms(start),
                                  server=response.headers.get("Server"))
        except urllib.error.HTTPError as exc:
            # 4xx/5xx still prove the server is up and answering.
            return HttpResult(url=url, ok=True, status=exc.code, final_url=exc.geturl(),
                              redirects=handler.hops, latency_ms=_ms(start),
                              server=exc.headers.get("Server") if exc.headers else None,
                              error=f"HTTP {exc.code} {exc.reason}")
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            return HttpResult(url=url, ok=False, redirects=handler.hops,
                              latency_ms=_ms(start), error=str(reason))

    def tls_certificate(self, host: str, port: int = 443,
                        timeout: float = 5.0) -> TlsResult:
        result = self._tls_once(host, port, timeout, verify=True)
        if result.verification_failed:
            # Still fetch expiry details (unverified) so the report can say
            # *why* verification failed, e.g. the certificate has expired.
            unverified = self._tls_once(host, port, timeout, verify=False)
            if unverified.ok:
                unverified.verification_failed = True
                unverified.error = result.error
                return unverified
        return result

    def _tls_once(self, host: str, port: int, timeout: float, verify: bool) -> TlsResult:
        context = ssl.create_default_context() if verify else ssl._create_unverified_context()
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                    cert = tls_sock.getpeercert()
        except ssl.SSLCertVerificationError as exc:
            return TlsResult(host=host, port=port, ok=False,
                             verification_failed=True,
                             error=f"Certificate verification failed: {exc}")
        except (OSError, ssl.SSLError) as exc:
            return TlsResult(host=host, port=port, ok=False, error=str(exc))
        not_after_raw = cert.get("notAfter")
        not_after = None
        days = None
        if not_after_raw:
            parsed = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z")
            parsed = parsed.replace(tzinfo=timezone.utc)
            not_after = parsed.isoformat()
            days = cert_days_remaining(parsed)
        return TlsResult(host=host, port=port, ok=True,
                         subject=_flatten_name(cert.get("subject", ())),
                         issuer=_flatten_name(cert.get("issuer", ())),
                         not_after=not_after, days_remaining=days)


def _ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 1)


def host_from_url(url: str) -> Optional[str]:
    return urlparse(url).hostname
