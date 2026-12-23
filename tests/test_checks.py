import unittest
from datetime import datetime, timedelta, timezone

from netdiag.checks import (StdlibBackend, cert_days_remaining, is_ip_literal,
                            parse_ping_output, ping_command)

LINUX_OK = """PING example.com (93.184.216.34) 56(84) bytes of data.
64 bytes from 93.184.216.34: icmp_seq=1 ttl=56 time=21.3 ms

--- example.com ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3005ms
rtt min/avg/max/mdev = 20.1/21.8/23.0/1.1 ms
"""

LINUX_LOSS = """--- host ping statistics ---
4 packets transmitted, 2 received, 50% packet loss, time 3000ms
rtt min/avg/max/mdev = 10.0/12.0/14.0/2.0 ms
"""

WINDOWS_OK = """Pinging example.com [93.184.216.34] with 32 bytes of data:
Reply from 93.184.216.34: bytes=32 time=22ms TTL=56

Ping statistics for 93.184.216.34:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 20ms, Maximum = 24ms, Average = 22ms
"""

UNREACHABLE = """--- host ping statistics ---
4 packets transmitted, 0 received, 100% packet loss, time 3000ms
"""


class PingParsingTests(unittest.TestCase):
    def test_linux_ok(self):
        result = parse_ping_output("example.com", LINUX_OK)
        self.assertTrue(result.ok)
        self.assertEqual((result.transmitted, result.received), (4, 4))
        self.assertEqual(result.loss_percent, 0.0)
        self.assertAlmostEqual(result.avg_ms, 21.8)

    def test_linux_packet_loss(self):
        result = parse_ping_output("host", LINUX_LOSS)
        self.assertTrue(result.ok)
        self.assertEqual(result.loss_percent, 50.0)

    def test_windows_ok(self):
        result = parse_ping_output("example.com", WINDOWS_OK)
        self.assertTrue(result.ok)
        self.assertEqual(result.avg_ms, 22.0)
        self.assertEqual(result.loss_percent, 0.0)

    def test_unreachable(self):
        result = parse_ping_output("host", UNREACHABLE)
        self.assertFalse(result.ok)
        self.assertEqual(result.status, "unreachable")
        self.assertEqual(result.loss_percent, 100.0)

    def test_garbage_output(self):
        result = parse_ping_output("host", "something unexpected")
        self.assertEqual(result.status, "unreachable")


class PingCommandTests(unittest.TestCase):
    def test_platform_flags(self):
        self.assertEqual(ping_command("h", 4, 2.0, "Windows")[:3], ["ping", "-n", "4"])
        self.assertIn("-W", ping_command("h", 4, 2.0, "Darwin"))
        self.assertEqual(ping_command("h", 4, 2.0, "Linux"),
                         ["ping", "-c", "4", "-W", "2", "h"])

    def test_no_shell_metacharacters_split(self):
        # Host is a single argv element; it is never passed through a shell.
        cmd = ping_command("a; rm -rf /", 1, 1.0, "Linux")
        self.assertEqual(cmd[-1], "a; rm -rf /")


class HelperTests(unittest.TestCase):
    def test_ip_literal(self):
        self.assertTrue(is_ip_literal("192.0.2.1"))
        self.assertTrue(is_ip_literal("2001:db8::1"))
        self.assertFalse(is_ip_literal("example.com"))

    def test_cert_days_remaining(self):
        now = datetime(2026, 12, 23, tzinfo=timezone.utc)
        self.assertEqual(cert_days_remaining(now + timedelta(days=30), now), 30)
        self.assertEqual(cert_days_remaining(now - timedelta(days=2), now), -2)

    def test_resolve_ip_literal_needs_no_dns(self):
        result = StdlibBackend().resolve("192.0.2.1")
        self.assertTrue(result.ok)
        self.assertTrue(result.is_ip_literal)
        self.assertEqual(result.addresses, ["192.0.2.1"])


if __name__ == "__main__":
    unittest.main()
