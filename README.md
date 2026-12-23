# network-troubleshooter

A Python (standard-library-only) CLI that runs the first checks a helpdesk
analyst runs when someone reports *"the website / server is down"* — DNS,
ping, TCP ports, HTTP, and TLS certificate expiry — and turns the raw
results into a plain-language diagnosis with next steps, ready to paste
into a support ticket or hand over from L1 to L2.

Built by **Moosa Masoom** (Master of Information Technology, University of
Waikato) as a portfolio project for cloud / IT support roles in New Zealand.

> **Authorised use only.** Run this against hosts you own or are authorised
> to diagnose. It performs single-host diagnostics — one DNS lookup, a few
> ICMP echoes, TCP connects to the ports *you* name (capped at 20), and one
> HTTP request. It is not a scanner and must not be used to probe third
> parties.

## The problem

"Is it DNS, the network, the firewall, the service, or the certificate?"
Answering that usually means juggling `ping`, `nslookup`, `curl`, and a
browser, then writing up what it means. Worse, single signals mislead:
ping failing often just means ICMP is blocked, and a port *timeout* means
something very different from a port *refusing* a connection.

This tool runs the checks together, **combines** the signals, and explains
the result:

| Observation | Diagnosis it produces |
|---|---|
| DNS fails, but the service answers directly | DNS/resolver problem, not a service outage |
| Ping fails, HTTPS works | ICMP blocked — record that ping is not a valid test here |
| Port refused (`closed`) | Host reachable, service not listening / actively rejected |
| Port times out | Firewall/security group silently dropping, or broken route |
| HTTP 5xx | Server/application fault — escalate to the service owner |
| HTTP 4xx | Connectivity fine; check URL, sign-in, permissions |
| Cert expires in ≤30 / ≤7 days, or expired | Renewal ticket before it becomes an outage |
| Cert unreadable directly, HTTPS works | Likely a proxy — check is inconclusive, not a cert fault |

## Features

- **DNS** resolution via `socket.getaddrinfo` (all A/AAAA addresses, latency,
  IP-literal detection).
- **Ping** via the system `ping` (Windows/macOS/Linux flag handling, output
  parsing for loss + average RTT), with a graceful *"unavailable here"*
  result when ICMP is blocked or ping is missing — never reported as an outage.
- **TCP port** connect checks with latency, distinguishing `open` /
  `closed` (refused) / `timeout` (filtered or dropped).
- **HTTP/HTTPS** status, final URL, full redirect chain (loop-capped),
  latency, and `Server` header.
- **TLS certificate** subject, issuer, expiry date and days remaining, with
  verification-failure detection (expiry details are still fetched so the
  report can say *why* it failed).
- **Rule-based diagnosis engine** producing severity-ranked findings
  (`critical` / `warning` / `info` / `ok`) with concrete next steps and
  escalation guidance.
- **Report export**: terminal text, `--json` for automation, and
  `--markdown PATH` for a ticket-ready handover document.
- **Exit codes** for scripting/monitoring: `0` healthy, `1` warnings,
  `2` critical, `64` usage error.
- **`--demo` mode**: deterministic sample data, no network — useful for
  trying the tool or showing it in an interview.
- **Zero dependencies**: Python 3.10+ standard library only.

## Quickstart

```bash
git clone <this-repo> && cd network-troubleshooter

# Diagnose a host (DNS + ping + TCP 80/443 + HTTPS + certificate)
python -m netdiag example.com

# Specific ports and URL, with a Markdown handover report
python -m netdiag intranet.example.co.nz --ports 80,443,3389 \
    --url https://intranet.example.co.nz/ --markdown report.md

# Machine-readable output for a script or monitoring check
python -m netdiag example.com --json; echo "exit=$?"

# No network handy? Built-in demo data
python -m netdiag example.com --demo

# Run the tests (no network required)
python -m unittest
```

Options: `--ports 80,443`, `--url URL`, `--timeout SECONDS`,
`--ping-count N`, `--no-ping`, `--json`, `--markdown PATH`, `--demo`.
See `python -m netdiag --help`.

## Demo

Excerpt from [`docs/demo-output.txt`](docs/demo-output.txt) (live run against
`example.com` from a sandboxed environment where ICMP and direct TLS are
blocked — exactly the misleading-signal case the diagnosis engine handles):

```text
Network diagnostics for example.com
============================================================
[OK  ] DNS: example.com -> 198.18.82.6 (2.1 ms)
[INFO] Ping: unavailable on this machine — ping is blocked on this system
[OK  ] TCP example.com:80 open (1.7 ms)
[OK  ] TCP example.com:443 open (0.4 ms)
[OK  ] HTTP 200 https://example.com/ (950.1 ms, 0 redirect(s))
[FAIL] TLS: [SSL: WRONG_VERSION_NUMBER] wrong version number

Diagnosis
------------------------------------------------------------
[INFO] Certificate could not be read directly, but HTTPS works
       Direct TLS connection failed ... while the HTTPS request succeeded.
       This usually means traffic is going through a proxy, so the direct
       check is inconclusive — not evidence of a certificate problem.
[INFO] Ping could not run on this machine
[OK  ] No problems found in the checks performed

Overall: INFO (exit code 0)
```

A sample Markdown handover report is in
[`docs/sample-report.md`](docs/sample-report.md).

## Architecture

```
netdiag/
  cli.py        argument parsing, exit codes, output selection
  runner.py     orchestrates one target: DNS → ping → TCP → HTTP/TLS
  checks.py     StdlibBackend: all real network access (socket/ssl/urllib)
  diagnosis.py  pure rule engine: results in, plain-language findings out
  report.py     terminal-text and Markdown renderers
  models.py     dataclasses for every result and finding
  demo.py       deterministic fake backend behind --demo
tests/          unittest suite (34 tests) using an injected fake backend
```

The key design decision is the **injectable network backend**: every check
goes through a small `NetworkBackend` protocol, so the diagnosis rules, CLI,
and report rendering are unit-tested with a fake backend and need no network.
Ping-output parsing and certificate-expiry maths are pure functions tested
against recorded Linux/macOS/Windows output.

## Skills demonstrated

- **Python development**: dataclasses, protocols/dependency injection,
  `argparse` CLI design, subprocess handling without a shell, unit testing
  with `unittest` and test doubles.
- **Networking / troubleshooting**: DNS, ICMP, TCP connect semantics
  (refused vs. timeout), HTTP status/redirect behaviour, TLS certificates.
- **IT support practice**: L1/L2 triage logic, distinguishing client vs.
  network vs. server faults, writing escalation-ready handover notes.
- **Documentation**: README, demo output, and generated report samples.

## Honest limitations

- **Single vantage point.** Results describe reachability *from this
  machine*. A service can be up for everyone else and down for you (VPN,
  proxy, local firewall) — the report says so where relevant, but always
  corroborate before declaring an outage.
- **Ping depends on the OS `ping` binary and ICMP permission.** In
  containers and locked-down environments it is often blocked; the tool
  reports that as "unavailable", not as a target failure.
- **Proxied environments:** the HTTP check honours proxy environment
  variables (via `urllib`), while raw TCP/TLS checks connect directly, so
  the two can legitimately disagree behind a corporate proxy.
- **TCP connect ≠ service health.** An open port only proves something is
  listening; the HTTP check adds one layer, but application-level checks
  (login, database, APIs) are out of scope.
- **Certificate check reads the leaf certificate** presented for the
  hostname; it does not audit the full chain, revocation (OCSP/CRL), or
  TLS configuration strength.
- **Not a monitoring system.** It is a point-in-time diagnostic; use the
  exit codes/JSON to integrate it with real monitoring if needed.
- Diagnosis rules are heuristics for common cases, not a substitute for
  logs and the service owner's knowledge.

## Licence

MIT — see [LICENSE](LICENSE). Copyright © 2026 Moosa Masoom.
