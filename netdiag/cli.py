"""Command-line interface.

Examples:
    python -m netdiag example.com
    python -m netdiag example.com --ports 80,443 --markdown report.md
    python -m netdiag --url https://example.com/ --json
    python -m netdiag example.com --demo        # no network, sample data

Exit codes: 0 healthy, 1 warnings/degraded, 2 critical failure,
64 usage error. Only diagnose hosts you own or are authorised to test.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from .checks import NetworkBackend, StdlibBackend
from .demo import DemoBackend
from .report import render_markdown, render_text
from .runner import run_diagnostics

EXIT_USAGE = 64


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # keep 2 free for "critical"
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def _parse_ports(raw: str) -> list[int]:
    ports: list[int] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            port = int(part)
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid port: {part!r}")
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError(f"port out of range (1-65535): {port}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise argparse.ArgumentTypeError("at least one port is required")
    if len(ports) > 20:
        raise argparse.ArgumentTypeError(
            "refusing more than 20 ports: this is a single-host diagnostic "
            "tool, not a port scanner")
    return ports


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="netdiag",
        description="Single-host DNS / ping / TCP / HTTP / TLS diagnostics "
                    "with a plain-language diagnosis for support handovers. "
                    "Authorised use only.")
    parser.add_argument("host", nargs="?",
                        help="hostname or IP to diagnose (omit if --url is given)")
    parser.add_argument("--ports", type=_parse_ports, default=None,
                        help="comma-separated TCP ports to test, e.g. 80,443 "
                             "(default: from --url, else 80,443; max 20)")
    parser.add_argument("--url", default=None,
                        help="URL for the HTTP check (default: https://<host>/)")
    parser.add_argument("--timeout", type=float, default=3.0,
                        help="per-check timeout in seconds (default: 3)")
    parser.add_argument("--ping-count", type=int, default=4,
                        help="ICMP echo requests to send (default: 4)")
    parser.add_argument("--no-ping", action="store_true",
                        help="skip the ping check")
    parser.add_argument("--json", action="store_true",
                        help="print the full report as JSON instead of text")
    parser.add_argument("--markdown", metavar="PATH", default=None,
                        help="also write a Markdown handover report to PATH")
    parser.add_argument("--demo", action="store_true",
                        help="run against built-in sample data (no network)")
    return parser


def main(argv: Optional[Sequence[str]] = None,
         backend: Optional[NetworkBackend] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.host and not args.url:
        parser.error("give a host, or --url, or both")
    if args.url and not args.url.startswith(("http://", "https://")):
        parser.error("--url must start with http:// or https://")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    if backend is None:
        backend = DemoBackend() if args.demo else StdlibBackend()

    try:
        report = run_diagnostics(
            host=args.host or "", backend=backend, ports=args.ports,
            url=args.url, timeout=args.timeout, ping_count=args.ping_count,
            do_ping=not args.no_ping)
    except ValueError as exc:
        parser.error(str(exc))

    if args.markdown:
        Path(args.markdown).write_text(render_markdown(report), encoding="utf-8")
        print(f"Markdown report written to {args.markdown}", file=sys.stderr)

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(render_text(report), end="")
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
