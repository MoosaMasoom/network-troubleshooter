"""Render a Report as terminal text or a Markdown handover document."""

from __future__ import annotations

from .models import Report, Severity

_ICON = {Severity.OK: "OK  ", Severity.INFO: "INFO",
         Severity.WARNING: "WARN", Severity.CRITICAL: "FAIL"}


def _fmt_ms(value: float | None) -> str:
    return f"{value:.1f} ms" if value is not None else "—"


def render_text(report: Report) -> str:
    lines = [
        f"Network diagnostics for {report.target}",
        f"Generated: {report.generated_at}",
        "=" * 60,
    ]
    dns = report.dns
    if dns is not None:
        if dns.is_ip_literal:
            lines.append(f"[OK  ] DNS: IP literal {dns.host} (no lookup needed)")
        elif dns.ok:
            lines.append(f"[OK  ] DNS: {dns.host} -> {', '.join(dns.addresses)} "
                         f"({_fmt_ms(dns.latency_ms)})")
        else:
            lines.append(f"[FAIL] DNS: {dns.error}")
    ping = report.ping
    if ping is not None:
        if ping.ok:
            lines.append(f"[OK  ] Ping: {ping.received}/{ping.transmitted} replies, "
                         f"{ping.loss_percent:.0f}% loss, avg {_fmt_ms(ping.avg_ms)}")
        elif ping.status == "unavailable":
            lines.append(f"[INFO] Ping: unavailable on this machine — {ping.error}")
        else:
            lines.append(f"[FAIL] Ping: no replies ({ping.error or 'host unreachable'})")
    for tcp in report.tcp:
        icon = "OK  " if tcp.ok else "FAIL"
        detail = _fmt_ms(tcp.latency_ms) if tcp.ok else (tcp.error or tcp.status)
        lines.append(f"[{icon}] TCP {tcp.host}:{tcp.port} {tcp.status} ({detail})")
    http = report.http
    if http is not None:
        if http.ok:
            lines.append(f"[{'OK  ' if (http.status or 0) < 400 else 'WARN'}] "
                         f"HTTP {http.status} {http.final_url or http.url} "
                         f"({_fmt_ms(http.latency_ms)}, {len(http.redirects)} redirect(s))")
            for hop in http.redirects:
                lines.append(f"       redirect {hop.status}: {hop.url}")
        else:
            lines.append(f"[FAIL] HTTP {http.url}: {http.error}")
    tls = report.tls
    if tls is not None:
        if tls.ok:
            lines.append(f"[OK  ] TLS: expires {tls.not_after} "
                         f"({tls.days_remaining} day(s) remaining), issuer {tls.issuer}")
        else:
            lines.append(f"[FAIL] TLS: {tls.error}")

    lines += ["", "Diagnosis", "-" * 60]
    for finding in report.findings:
        lines.append(f"[{_ICON[finding.severity]}] {finding.title}")
        lines.append(f"       {finding.detail}")
        for step in finding.next_steps:
            lines.append(f"       - {step}")
    lines += ["", f"Overall: {report.worst_severity.value.upper()} "
                  f"(exit code {report.exit_code})"]
    return "\n".join(lines) + "\n"


def render_markdown(report: Report) -> str:
    lines = [
        f"# Network diagnostics — {report.target}",
        "",
        f"- **Generated:** {report.generated_at}",
        f"- **Overall:** {report.worst_severity.value.upper()} (exit code {report.exit_code})",
        "- **Scope:** single-host diagnostics run with authorisation; "
        "not a scan of third-party systems.",
        "",
        "## Checks",
        "",
        "| Check | Result | Detail |",
        "|---|---|---|",
    ]
    dns = report.dns
    if dns is not None:
        if dns.ok:
            detail = ", ".join(dns.addresses)
            if dns.is_ip_literal:
                detail += " (IP literal, no lookup)"
            lines.append(f"| DNS | ✅ resolved in {_fmt_ms(dns.latency_ms)} | {detail} |")
        else:
            lines.append(f"| DNS | ❌ failed | {dns.error} |")
    ping = report.ping
    if ping is not None:
        if ping.ok:
            lines.append(f"| Ping | ✅ {ping.received}/{ping.transmitted} replies | "
                         f"{ping.loss_percent:.0f}% loss, avg {_fmt_ms(ping.avg_ms)} |")
        elif ping.status == "unavailable":
            lines.append(f"| Ping | ℹ️ unavailable here | {ping.error} |")
        else:
            lines.append(f"| Ping | ❌ no replies | {ping.error or 'host unreachable'} |")
    for tcp in report.tcp:
        icon = "✅" if tcp.ok else "❌"
        detail = _fmt_ms(tcp.latency_ms) if tcp.ok else (tcp.error or "")
        lines.append(f"| TCP {tcp.port} | {icon} {tcp.status} | {detail} |")
    http = report.http
    if http is not None:
        if http.ok:
            lines.append(f"| HTTP | {'✅' if (http.status or 0) < 400 else '⚠️'} "
                         f"{http.status} | {http.final_url or http.url} "
                         f"in {_fmt_ms(http.latency_ms)} |")
        else:
            lines.append(f"| HTTP | ❌ failed | {http.url}: {http.error} |")
    tls = report.tls
    if tls is not None:
        if tls.ok:
            lines.append(f"| TLS certificate | ✅ valid | expires {tls.not_after} "
                         f"({tls.days_remaining} day(s) remaining); issuer {tls.issuer} |")
        else:
            lines.append(f"| TLS certificate | ❌ problem | {tls.error} |")

    if http is not None and http.redirects:
        lines += ["", "### Redirect chain", ""]
        for i, hop in enumerate(http.redirects, 1):
            lines.append(f"{i}. `{hop.status}` {hop.url}")
        lines.append(f"{len(http.redirects) + 1}. `{http.status}` {http.final_url}")

    lines += ["", "## Diagnosis & next steps", ""]
    for finding in report.findings:
        lines.append(f"### [{finding.severity.value.upper()}] {finding.title}")
        lines.append("")
        lines.append(finding.detail)
        lines.append("")
        for step in finding.next_steps:
            lines.append(f"- {step}")
        lines.append("")
    lines.append("---")
    lines.append("*Generated by network-troubleshooter. Attach to the support ticket "
                 "as evidence; timestamps are UTC.*")
    return "\n".join(lines) + "\n"
