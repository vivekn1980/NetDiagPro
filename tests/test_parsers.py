import unittest
from models.result_models import TestStatus
from parsers.ping_parser import PingParser
from parsers.dns_parser import DNSParser
from parsers.traceroute_parser import TracerouteParser
from parsers.pathping_parser import PathPingParser
from parsers.ipconfig_parser import IPConfigParser

SAMPLE_PING_SUCCESS = """
Pinging google.com [142.250.190.46] with 32 bytes of data:
Reply from 142.250.190.46: bytes=32 time=14ms TTL=117
Reply from 142.250.190.46: bytes=32 time=18ms TTL=117
Reply from 142.250.190.46: bytes=32 time=12ms TTL=117
Reply from 142.250.190.46: bytes=32 time=16ms TTL=117

Ping statistics for 142.250.190.46:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 12ms, Maximum = 18ms, Average = 15ms
"""

SAMPLE_NSLOOKUP_SUCCESS = """
Server:  dns.google
Address:  8.8.8.8

Non-authoritative answer:
Name:    google.com
Addresses:  2607:f8b0:4004:837::200e
          142.250.190.46
"""

SAMPLE_TRACERT_SUCCESS = """
Tracing route to google.com [142.250.190.46]
over a maximum of 30 hops:

  1     1 ms     1 ms     1 ms  192.168.1.1
  2    12 ms    11 ms    10 ms  10.100.0.1
  3    15 ms    14 ms    16 ms  142.250.190.46

Trace complete.
"""

SAMPLE_PATHPING_SUCCESS = """
Tracing route to google.com [142.250.190.46]
over a maximum of 30 hops:
  0  DESKTOP-ABC [192.168.1.50]
  1  192.168.1.1
  2  142.250.190.46

Computing statistics for 50 seconds...
            Source to Here   This Node/Link
Hop  RTT    Lost/Sent = Pct  Lost/Sent = Pct  Address
  0                                           DESKTOP-ABC [192.168.1.50]
                                0/ 100 =  0%   |
  1    1ms     0/ 100 =  0%     0/ 100 =  0%   192.168.1.1
                                0/ 100 =  0%   |
  2   15ms     0/ 100 =  0%     0/ 100 =  0%   142.250.190.46

Trace complete.
"""

SAMPLE_IPCONFIG_SUCCESS = """
Windows IP Configuration

   Host Name . . . . . . . . . . . . : DESKTOP-TEST
   Primary Dns Suffix  . . . . . . . : 
   Node Type . . . . . . . . . . . . : Hybrid
   IP Routing Enabled. . . . . . . . : No

Ethernet adapter Ethernet:

   Connection-specific DNS Suffix  . : 
   Description . . . . . . . . . . . : Realtek PCIe GbE Family Controller
   Physical Address. . . . . . . . . : 00-11-22-33-44-55
   DHCP Enabled. . . . . . . . . . . : Yes
   IPv4 Address. . . . . . . . . . . : 192.168.1.100(Preferred)
   Subnet Mask . . . . . . . . . . . : 255.255.255.0
   Default Gateway . . . . . . . . . : 192.168.1.1
   DNS Servers . . . . . . . . . . . : 8.8.8.8
                                       8.8.4.4
"""

class TestParsers(unittest.TestCase):
    def test_ping_parser(self):
        status, metrics, summary, warnings, recs = PingParser.parse(SAMPLE_PING_SUCCESS, 0)
        self.assertEqual(status, TestStatus.PASS)
        self.assertEqual(metrics["packets_sent"], 4)
        self.assertEqual(metrics["packets_received"], 4)
        self.assertEqual(metrics["packet_loss_pct"], 0.0)
        self.assertEqual(metrics["min_latency_ms"], 12)
        self.assertEqual(metrics["avg_latency_ms"], 15)

    def test_dns_parser(self):
        status, metrics, summary, warnings, recs = DNSParser.parse(
            SAMPLE_NSLOOKUP_SUCCESS, ["142.250.190.46"], 0
        )
        self.assertEqual(status, TestStatus.PASS)
        self.assertIn("142.250.190.46", metrics["resolved_ips"])
        self.assertIn("2607:f8b0:4004:837::200e", metrics["ipv6_addresses"])

    def test_traceroute_parser(self):
        status, metrics, summary, warnings, recs = TracerouteParser.parse(
            SAMPLE_TRACERT_SUCCESS, "google.com", 0
        )
        self.assertEqual(status, TestStatus.PASS)
        self.assertEqual(metrics["hop_count"], 3)
        self.assertTrue(metrics["final_destination_reached"])

    def test_pathping_parser(self):
        status, metrics, summary, warnings, recs = PathPingParser.parse(
            SAMPLE_PATHPING_SUCCESS, 0
        )
        self.assertEqual(status, TestStatus.PASS)
        self.assertTrue(len(metrics["parsed_hops"]) > 0)

    def test_ipconfig_parser(self):
        status, metrics, summary, warnings, recs = IPConfigParser.parse(
            SAMPLE_IPCONFIG_SUCCESS, 0
        )
        self.assertEqual(status, TestStatus.PASS)
        self.assertEqual(metrics["active_adapters_count"], 1)
        adapter = metrics["adapters"][0]
        self.assertEqual(adapter["mac_address"], "00-11-22-33-44-55")
        self.assertIn("192.168.1.100", adapter["ipv4"])
        self.assertIn("192.168.1.1", adapter["default_gateway"])

if __name__ == "__main__":
    unittest.main()
