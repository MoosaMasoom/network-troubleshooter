"""Data models for network diagnostic results.

Every check returns a plain dataclass so results can be rendered as
terminal text, JSON, or a Markdown handover report without the checks
themselves knowing anything about presentation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Optional


class Severity(str, Enum):
    OK = "ok"
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"ok": 0, "info": 1, "warning": 2, "critical": 3}[self.value]


@dataclass
class DnsResult:
    host: str
    ok: bool
    addresses: list[str] = field(default_factory=list)
    latency_ms: Optional[float] = None
    error: Optional[str] = None
    is_ip_literal: bool = False


@dataclass
class PingResult:
    host: str
    # "ok" | "unreachable" | "unavailable" | "skipped"
    status: str
    transmitted: Optional[int] = None
    received: Optional[int] = None
    loss_percent: Optional[float] = None
    avg_ms: Optional[float] = None
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.status == "ok" and (self.received or 0) > 0


@dataclass
class TcpResult:
    host: str
    port: int
    # "open" | "closed" (refused) | "timeout" (no reply: filtered/dropped) | "error"
    status: str
    latency_ms: Optional[float] = None
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.status == "open"


@dataclass
class RedirectHop:
    url: str
    status: int


@dataclass
class HttpResult:
    url: str
    ok: bool  # a response was received (any status)
    status: Optional[int] = None
    final_url: Optional[str] = None
    redirects: list[RedirectHop] = field(default_factory=list)
    latency_ms: Optional[float] = None
    server: Optional[str] = None
    error: Optional[str] = None


@dataclass
class TlsResult:
    host: str
    port: int = 443
    ok: bool = False
    subject: Optional[str] = None
    issuer: Optional[str] = None
    not_after: Optional[str] = None  # ISO 8601 UTC
    days_remaining: Optional[int] = None
    verification_failed: bool = False
    error: Optional[str] = None


@dataclass
class Finding:
    """One plain-language diagnosis, written for an L1/L2 handover note."""

    code: str
    severity: Severity
    title: str
    detail: str
    next_steps: list[str] = field(default_factory=list)


@dataclass
class Report:
    target: str
    generated_at: str  # ISO 8601 UTC
    dns: Optional[DnsResult] = None
    ping: Optional[PingResult] = None
    tcp: list[TcpResult] = field(default_factory=list)
    http: Optional[HttpResult] = None
    tls: Optional[TlsResult] = None
    findings: list[Finding] = field(default_factory=list)

    @property
    def worst_severity(self) -> Severity:
        if not self.findings:
            return Severity.OK
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def exit_code(self) -> int:
        """0 = healthy, 1 = degraded (warnings), 2 = critical failure."""
        worst = self.worst_severity
        if worst is Severity.CRITICAL:
            return 2
        if worst is Severity.WARNING:
            return 1
        return 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["worst_severity"] = self.worst_severity.value
        data["exit_code"] = self.exit_code
        return data
