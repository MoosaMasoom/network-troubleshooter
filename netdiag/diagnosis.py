"""Rule-based diagnosis: turn raw check results into a handover note.

Each rule is a small, testable condition over the results. Findings are
written in plain language for a helpdesk L1/L2 audience: what it means,
and what to try or escalate next. Rules deliberately combine signals —
for example, "ping fails but HTTPS works" means ICMP is blocked, not
that the service is down.
"""

from __future__ import annotations

from .models import Finding, Report, Severity

CERT_WARN_DAYS = 30
CERT_CRITICAL_DAYS = 7
SLOW_PING_MS = 150
SLOW_DNS_MS = 1000
MANY_REDIRECTS = 5


def diagnose(report: Report) -> list[Finding]:
    findings: list[Finding] = []
    dns, ping, http, tls = report.dns, report.ping, report.http, report.tls
    tcp_open = [t for t in report.tcp if t.ok]
    service_responded = bool(tcp_open) or bool(http and http.ok)

    # ---- DNS -------------------------------------------------------------
    if dns is not None and not dns.is_ip_literal:
        if not dns.ok:
            if service_responded:
                findings.append(Finding(
                    code="dns-fails-but-ip-works", severity=Severity.CRITICAL,
                    title="DNS resolution fails, but the service answers by IP/direct connection",
                    detail="Name resolution is broken while connectivity itself works. "
                           "This points at the DNS server, resolver settings, or the "
                           "record itself — not at the target service.",
                    next_steps=[
                        "Check the DNS server configured on the client (ipconfig /all, "
                        "scutil --dns, or /etc/resolv.conf).",
                        "Try a known-good resolver (e.g. your organisation's, or 1.1.1.1 "
                        "if policy allows) to isolate client vs. server.",
                        "Confirm the record exists and has propagated; check for typos "
                        "and stale hosts-file entries.",
                        "Escalate to the DNS/network team with this report if other "
                        "names also fail.",
                    ]))
            else:
                findings.append(Finding(
                    code="dns-failure", severity=Severity.CRITICAL,
                    title="DNS resolution failed",
                    detail=f"'{dns.host}' could not be resolved ({dns.error}). Nothing "
                           "else can be tested by name until this is fixed.",
                    next_steps=[
                        "Confirm the hostname is spelled correctly.",
                        "Test another known name to see if all DNS is down or just this record.",
                        "Check the client's configured DNS servers and VPN connection.",
                        "If only this record fails, escalate to whoever manages the DNS zone.",
                    ]))
        elif dns.latency_ms is not None and dns.latency_ms > SLOW_DNS_MS:
            findings.append(Finding(
                code="dns-slow", severity=Severity.WARNING,
                title=f"DNS resolution is slow ({dns.latency_ms:.0f} ms)",
                detail="Slow lookups make every new connection feel sluggish even "
                       "when the service itself is healthy.",
                next_steps=[
                    "Compare with a second hostname to see if it is resolver-wide.",
                    "Check for an unreachable first DNS server causing fallback delays.",
                ]))

    # ---- Ping vs. real service checks ------------------------------------
    if ping is not None:
        if ping.status == "unavailable":
            findings.append(Finding(
                code="ping-unavailable", severity=Severity.INFO,
                title="Ping could not run on this machine",
                detail=ping.error or "ICMP is not permitted here.",
                next_steps=["Do not treat this as an outage; rely on the TCP/HTTP results."]))
        elif not ping.ok and service_responded:
            findings.append(Finding(
                code="icmp-blocked-service-up", severity=Severity.INFO,
                title="Ping fails but the service responds — ICMP is likely blocked",
                detail="Many firewalls and cloud security groups drop ICMP echo while "
                       "allowing real traffic. The service itself appears reachable.",
                next_steps=[
                    "Record in the ticket that ping is not a valid test for this host.",
                    "Use the TCP/HTTP checks in this report as the reachability evidence.",
                ]))
        elif not ping.ok and not service_responded:
            findings.append(Finding(
                code="host-unreachable", severity=Severity.CRITICAL,
                title="Host does not respond to ping or service checks",
                detail="No ICMP replies and no successful TCP/HTTP connection. The host "
                       "may be down, off-network, or behind a firewall dropping everything.",
                next_steps=[
                    "Confirm the host is powered on / the instance is running.",
                    "Check VPN, Wi-Fi, and whether other hosts on the same network respond.",
                    "Escalate to network/infrastructure with timestamps from this report.",
                ]))
        elif ping.ok:
            if ping.loss_percent:
                findings.append(Finding(
                    code="packet-loss", severity=Severity.WARNING,
                    title=f"Packet loss detected ({ping.loss_percent:.0f}%)",
                    detail="Some echo requests were lost. Users may see intermittent "
                           "dropouts, slow loads, or dropped calls.",
                    next_steps=[
                        "Re-run on a wired connection to rule out Wi-Fi.",
                        "Check for congestion or a failing link; escalate to network team "
                        "if loss persists.",
                    ]))
            if ping.avg_ms is not None and ping.avg_ms > SLOW_PING_MS:
                findings.append(Finding(
                    code="high-latency", severity=Severity.WARNING,
                    title=f"High latency (average {ping.avg_ms:.0f} ms)",
                    detail="Round-trip time is well above typical LAN/regional values; "
                           "interactive apps will feel laggy.",
                    next_steps=[
                        "Check whether traffic is hair-pinning through a distant VPN gateway.",
                        "Compare with a nearby host to localise where latency is added.",
                    ]))

    # ---- TCP ports ---------------------------------------------------------
    for result in report.tcp:
        if result.status == "closed":
            findings.append(Finding(
                code=f"port-{result.port}-closed", severity=Severity.CRITICAL,
                title=f"Port {result.port} is closed (connection refused)",
                detail="The host answered but refused the connection: the service is "
                       "not listening on this port, or a firewall is actively rejecting it.",
                next_steps=[
                    f"Confirm the service should be listening on port {result.port} "
                    "and check its status/logs on the host.",
                    "Verify you have the right port for this service.",
                    "Check host firewall rules if the service is running.",
                ]))
        elif result.status == "timeout":
            findings.append(Finding(
                code=f"port-{result.port}-timeout", severity=Severity.CRITICAL,
                title=f"Port {result.port} timed out (no reply)",
                detail="Packets got no response at all. This usually means a firewall "
                       "is silently dropping traffic, a security group/NACL does not "
                       "allow it, or the route to the host is broken.",
                next_steps=[
                    "Check cloud security groups / firewall rules for this port and source IP.",
                    "Confirm the host is up via another port or console access.",
                    "Escalate to network team with source/destination/port from this report.",
                ]))
        elif result.status == "error" and not (dns and not dns.ok):
            findings.append(Finding(
                code=f"port-{result.port}-error", severity=Severity.WARNING,
                title=f"Port {result.port} check errored",
                detail=result.error or "Unknown error.",
                next_steps=["Re-run the check; if it persists, capture the error in the ticket."]))

    if report.tcp and dns is not None and dns.ok and not tcp_open and not (http and http.ok):
        findings.append(Finding(
            code="dns-ok-service-down", severity=Severity.CRITICAL,
            title="DNS resolves but no tested service responds",
            detail="The name resolves correctly, so this is not a DNS problem. The "
                   "host or service itself is down or firewalled.",
            next_steps=[
                "Check the service/instance status with the owning team.",
                "Do not spend more time on client DNS settings.",
            ]))

    # ---- HTTP --------------------------------------------------------------
    if http is not None:
        if not http.ok:
            findings.append(Finding(
                code="http-unreachable", severity=Severity.CRITICAL,
                title="HTTP request failed",
                detail=f"No HTTP response from {http.url} ({http.error}).",
                next_steps=[
                    "Cross-check the TCP port result above: closed = service down, "
                    "timeout = firewall/route.",
                    "Try the URL from another network to rule out local proxy/VPN issues.",
                ]))
        elif http.status is not None and http.status >= 500:
            findings.append(Finding(
                code="http-5xx", severity=Severity.CRITICAL,
                title=f"Server error: HTTP {http.status}",
                detail="The server is reachable and answering, but failing to serve "
                       "the request. This is a server/application problem, not a "
                       "client network problem.",
                next_steps=[
                    "Escalate to the application/service owner with the URL, status, "
                    "and timestamp from this report.",
                    "Note whether it affects all users or just one account/path.",
                ]))
        elif http.status is not None and 400 <= http.status < 500:
            findings.append(Finding(
                code="http-4xx", severity=Severity.WARNING,
                title=f"Client-side HTTP error: {http.status}",
                detail="The server answered but rejected the request (not found, "
                       "unauthorised, forbidden, etc.). Connectivity is fine.",
                next_steps=[
                    "Verify the exact URL/path and that the user is signed in with "
                    "the right account and permissions.",
                    "If the resource should exist, escalate to the service owner.",
                ]))
        if len(http.redirects) > MANY_REDIRECTS:
            findings.append(Finding(
                code="many-redirects", severity=Severity.WARNING,
                title=f"Long redirect chain ({len(http.redirects)} hops)",
                detail="Excessive redirects slow page loads and can indicate a "
                       "misconfigured HTTP→HTTPS or domain migration rule.",
                next_steps=["Share the redirect chain in this report with the web/service owner."]))

    # ---- TLS -----------------------------------------------------------------
    if tls is not None:
        if tls.verification_failed:
            findings.append(Finding(
                code="tls-verification-failed", severity=Severity.CRITICAL,
                title="TLS certificate verification failed",
                detail=tls.error or "The certificate could not be verified. Browsers "
                       "will warn users or block access.",
                next_steps=[
                    "Do not advise users to click through certificate warnings.",
                    "Escalate to the service owner to renew/replace the certificate "
                    "and check the chain and hostname match.",
                ]))
        elif not tls.ok:
            https_worked = bool(http and http.ok and (http.final_url or http.url)
                                .startswith("https://"))
            if https_worked:
                # Common in proxied corporate/sandbox networks: the HTTP
                # client goes through a proxy, the raw TLS socket does not.
                findings.append(Finding(
                    code="tls-check-inconclusive", severity=Severity.INFO,
                    title="Certificate could not be read directly, but HTTPS works",
                    detail=f"Direct TLS connection failed ({tls.error}) while the "
                           "HTTPS request succeeded. This usually means traffic is "
                           "going through a proxy, so the direct check is "
                           "inconclusive — not evidence of a certificate problem.",
                    next_steps=[
                        "Check the certificate in a browser or from a non-proxied network.",
                        "Note the proxy in the ticket if certificate expiry matters.",
                    ]))
            else:
                findings.append(Finding(
                    code="tls-check-failed", severity=Severity.WARNING,
                    title="TLS certificate could not be retrieved",
                    detail=tls.error or "Unknown TLS error.",
                    next_steps=["Confirm port 443 is open and the service speaks TLS."]))
        if tls.days_remaining is not None:
            if tls.days_remaining < 0:
                findings.append(Finding(
                    code="cert-expired", severity=Severity.CRITICAL,
                    title=f"TLS certificate expired {abs(tls.days_remaining)} day(s) ago",
                    detail=f"Certificate expired on {tls.not_after}. Users will see "
                           "security warnings and some clients will refuse to connect.",
                    next_steps=["Escalate urgently to the service owner to renew the certificate."]))
            elif tls.days_remaining <= CERT_CRITICAL_DAYS:
                findings.append(Finding(
                    code="cert-expiring-critical", severity=Severity.CRITICAL,
                    title=f"TLS certificate expires in {tls.days_remaining} day(s)",
                    detail=f"Expiry: {tls.not_after}. Renewal is urgent.",
                    next_steps=["Escalate to the service owner today; confirm auto-renewal is working."]))
            elif tls.days_remaining <= CERT_WARN_DAYS:
                findings.append(Finding(
                    code="cert-expiring-soon", severity=Severity.WARNING,
                    title=f"TLS certificate expires in {tls.days_remaining} day(s)",
                    detail=f"Expiry: {tls.not_after}. Plan renewal before it becomes an outage.",
                    next_steps=["Raise a ticket for the service owner to renew or confirm auto-renewal."]))

    # ---- All clear -----------------------------------------------------------
    if not any(f.severity in (Severity.WARNING, Severity.CRITICAL) for f in findings):
        findings.append(Finding(
            code="healthy", severity=Severity.OK,
            title="No problems found in the checks performed",
            detail="DNS, connectivity, and service checks that ran all succeeded. "
                   "If the user still sees a problem, it is likely application-level, "
                   "account-specific, or intermittent.",
            next_steps=[
                "Ask the user to reproduce and note the exact time and error message.",
                "Attach this report to the ticket as evidence of network health.",
            ]))

    order = {Severity.CRITICAL: 0, Severity.WARNING: 1, Severity.INFO: 2, Severity.OK: 3}
    findings.sort(key=lambda f: order[f.severity])
    return findings
