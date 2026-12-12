
import unittest
from io import StringIO
from contextlib import redirect_stdout

from scapy.all import IP, UDP, DNS, DNSQR, TCP, Raw

from detectors import (
    port_scan,
    failed_connections,
    dns_anomalies,
    plaintext_creds
)


class TestPortScanDetection(unittest.TestCase):

    def test_port_scan_detected(self):
        packets = [
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(sport=50000, dport=port, flags="S")
            for port in range(20, 30)
        ]

        output = StringIO()

        with redirect_stdout(output):
            port_scan.detect(packets)

        self.assertIn("Possible port scan", output.getvalue())
        self.assertIn("10 unique ports probed", output.getvalue())

    def test_different_destinations_not_combined(self):
        packets = []

        for port in range(20, 25):
            packets.append(
                IP(src="192.168.1.10", dst="192.168.1.20")
                / TCP(sport=50000, dport=port, flags="S")
            )

        for port in range(30, 35):
            packets.append(
                IP(src="192.168.1.10", dst="192.168.1.30")
                / TCP(sport=50000, dport=port, flags="S")
            )

        output = StringIO()

        with redirect_stdout(output):
            port_scan.detect(packets)

        self.assertNotIn("Possible port scan", output.getvalue())


class TestFailedConnectionDetection(unittest.TestCase):

    def test_repeated_tcp_resets_detected(self):
        packets = [
            IP(src="192.168.1.20", dst="192.168.1.10")
            / TCP(sport=80, dport=50000 + i, flags="R")
            for i in range(5)
        ]

        output = StringIO()

        with redirect_stdout(output):
            failed_connections.detect(packets)

        self.assertIn("Repeated TCP reset activity", output.getvalue())
        self.assertIn("5 RST packets", output.getvalue())


class TestDNSDetection(unittest.TestCase):

    def test_long_dns_query(self):
        domain = "a" * 55 + ".example.com"

        packet = (
            IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=50000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domain))
        )

        output = StringIO()

        with redirect_stdout(output):
            dns_anomalies.detect([packet])

        self.assertIn("Unusually long DNS query", output.getvalue())

    def test_high_frequency_dns_query(self):
        domain = "example.com"

        packets = [
            IP(src="192.168.1.10", dst="8.8.8.8")
            / UDP(sport=50000 + i, dport=53)
            / DNS(rd=1, qd=DNSQR(qname=domain))
            for i in range(21)
        ]

        output = StringIO()

        with redirect_stdout(output):
            dns_anomalies.detect(packets)

        self.assertIn("High-frequency DNS query", output.getvalue())


class TestCredentialDetection(unittest.TestCase):

    def test_plaintext_credentials_are_redacted(self):
        packet = (
            IP(src="192.168.1.10", dst="192.168.1.20")
            / TCP(sport=50000, dport=80)
            / Raw(load=b"username=alice&password=Secret123")
        )

        output = StringIO()

        with redirect_stdout(output):
            plaintext_creds.detect([packet])

        result = output.getvalue()

        self.assertIn("Possible plaintext Username detected", result)
        self.assertIn("Possible plaintext Password detected", result)
        self.assertIn("value redacted", result)
        self.assertNotIn("Secret123", result)
        self.assertNotIn("alice", result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
