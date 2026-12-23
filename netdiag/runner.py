"""Orchestrate the checks for one target and attach the diagnosis."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from .checks import NetworkBackend, host_from_url
from .diagnosis import diagnose
from .models import Report


def run_diagnostics(
    host: str,
    backend: NetworkBackend,
    ports: Optional[list[int]] = None,
    url: Optional[str] = None,
    timeout: float = 3.0,
    ping_count: int = 4,
    do_ping: bool = True,
) -> Report:
    """Run DNS → ping → TCP → HTTP/TLS for a single authorised target.

    Defaults: if a URL is given, its host/port drive the TCP and TLS
    checks; otherwise ports 80 and 443 are tested and an HTTPS request
    is attempted. TLS expiry is checked whenever port 443 is in scope
    or the URL is https.
    """
    if url:
        url_host = host_from_url(url)
        if not host and url_host:
            host = url_host
    if not host:
        raise ValueError("A host or a URL with a host is required.")

    parsed = urlparse(url) if url else None
    if ports is None:
        if parsed is not None:
            ports = [parsed.port or (443 if parsed.scheme == "https" else 80)]
        else:
            ports = [80, 443]
    if url is None:
        url = f"https://{host}/"

    report = Report(target=host,
                    generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
    report.dns = backend.resolve(host)
    if do_ping:
        report.ping = backend.ping(host, count=ping_count, timeout=min(timeout, 2.0))
    report.tcp = [backend.tcp_connect(host, port, timeout=timeout) for port in ports]
    report.http = backend.http_get(url, timeout=max(timeout, 5.0))
    if 443 in ports or (parsed is not None and parsed.scheme == "https"):
        report.tls = backend.tls_certificate(host, 443, timeout=max(timeout, 5.0))
    report.findings = diagnose(report)
    return report
