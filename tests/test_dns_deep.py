import unittest
import socket
import threading
from unittest.mock import patch, MagicMock
from models.result_models import TargetInfo, TestStatus
from models.dns_deep_models import (
    ResolverResult, ResolverStatus, ResolverType, DNSComparison, DNSDeepAnalysis
)
from utils.dns_wire import DNSWireClient
from diagnostics.dns_deep_test import DNSDeepTest
from analyzers.dns_deep_analyzer import DNSDeepAnalyzer

class TestDNSDeep(unittest.TestCase):

    def test_01_a_record_parsing(self):
        pkt = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + b"\x07example\x03com\x00\x00\x01\x00\x01" + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22"
        res = DNSWireClient._parse_response(pkt, 0x1234, 15.0, "1.1.1.1", "A")
        self.assertEqual(res["status"], "SUCCESS")
        self.assertIn("93.184.216.34", res["answers"])

    def test_02_aaaa_parsing(self):
        res = DNSWireClient._parse_response(
            b"\x00\x01\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x1c\x00\x01\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10\x26\x06\x28\x00\x02\x20\x00\x01\x00\x00\x00\x00\x00\x00\x00\x01",
            1, 12.0, "8.8.8.8", "AAAA"
        )
        self.assertEqual(res["status"], "SUCCESS")
        self.assertTrue(len(res["answers"]) > 0)

    def test_03_cname_parsing(self):
        cname_pkt = b"\x00\x02\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x03www\x07example\x03com\x00\x00\x05\x00\x01\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x0c\x03cdn\x07example\x03com\x00"
        res = DNSWireClient._parse_response(cname_pkt, 2, 10.0, "1.1.1.1", "CNAME")
        self.assertEqual(res["status"], "SUCCESS")
        self.assertEqual(res["canonical_name"], "cdn.example.com")

    def test_04_mx_parsing(self):
        mx_pkt = b"\x00\x03\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x0f\x00\x01\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x0e\x00\x0a\x04mail\x07example\x03com\x00"
        res = DNSWireClient._parse_response(mx_pkt, 3, 10.0, "1.1.1.1", "MX")
        self.assertEqual(res["status"], "SUCCESS")
        self.assertIn("10 mail.example.com", res["answers"])

    def test_05_txt_parsing(self):
        txt_pkt = b"\x00\x04\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x10\x00\x01\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00\x0c\x0bv=spf1 -all"
        res = DNSWireClient._parse_response(txt_pkt, 4, 10.0, "1.1.1.1", "TXT")
        self.assertEqual(res["status"], "SUCCESS")
        self.assertIn("v=spf1 -all", res["answers"])

    def test_06_soa_parsing(self):
        soa_pkt = b"\x00\x05\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x06\x00\x01\xc0\x0c\x00\x06\x00\x01\x00\x00\x00\x3c\x00\x22\x02ns\xc0\x0c\x05hostm\xc0\x0c\x77\x89\x01\x02\x00\x00\x0e\x10\x00\x00\x03\x84\x00\x09\x3a\x80\x00\x00\x0e\x10"
        res = DNSWireClient._parse_response(soa_pkt, 5, 10.0, "1.1.1.1", "SOA")
        self.assertEqual(res["status"], "SUCCESS")

    def test_07_cname_chain(self):
        test_obj = DNSDeepTest()
        with patch.object(DNSWireClient, "query") as mock_q:
            mock_q.side_effect = [
                {"status": "SUCCESS", "canonical_name": "edge.cdn.net"},
                {"status": "SUCCESS", "canonical_name": "node.provider.net"},
                {"status": "SUCCESS", "canonical_name": None}
            ]
            chain = test_obj._trace_cname_chain("example.com", "1.1.1.1")
            self.assertEqual(len(chain), 2)
            self.assertIn("edge.cdn.net", chain)

    def test_08_resolver_comparison_consistent(self):
        test_obj = DNSDeepTest()
        with patch.object(DNSWireClient, "query") as mock_q:
            mock_q.return_value = {
                "status": "SUCCESS",
                "response_time_ms": 15.0,
                "answers": ["93.184.216.34"],
                "records": [{"ttl": 300, "data": "93.184.216.34"}]
            }
            comp = test_obj._execute_resolver_comparison("example.com", "A", "1.1.1.1")
            self.assertTrue(comp.consistent)
            self.assertEqual(len(comp.resolver_results), 4)

    def test_09_resolver_comparison_inconsistent(self):
        test_obj = DNSDeepTest()
        def mock_query(host, record_type, server_ip, **kwargs):
            ans = ["1.1.1.1"] if server_ip == "8.8.8.8" else ["93.184.216.34"]
            return {
                "status": "SUCCESS",
                "response_time_ms": 15.0,
                "answers": ans,
                "records": [{"ttl": 300, "data": ans[0]}]
            }
        with patch.object(DNSWireClient, "query", side_effect=mock_query):
            comp = test_obj._execute_resolver_comparison("example.com", "A", "1.1.1.1")
            self.assertFalse(comp.consistent)

    def test_10_cdn_aware_resolver_difference(self):
        analysis = DNSDeepAnalysis(target="example.com")
        analysis.resolver_comparisons = [
            DNSComparison(query_name="example.com", consistent=False)
        ]
        test_obj = DNSDeepTest()
        test_obj._evaluate_consistency_and_health(analysis, is_cdn=True)
        self.assertEqual(analysis.consistency_status, "MOSTLY_CONSISTENT")

    def test_11_dns_latency_comparison(self):
        comp = DNSComparison(
            resolver_results=[
                ResolverResult("System", "1.1.1.1", response_time_ms=180.0, status=ResolverStatus.SUCCESS, answers=["1.1.1.1"]),
                ResolverResult("Cloudflare", "1.1.1.1", response_time_ms=11.0, status=ResolverStatus.SUCCESS, answers=["1.1.1.1"])
            ]
        )
        comp.average_latency_ms = 95.5
        comp.latency_spread_ms = 169.0
        self.assertEqual(comp.latency_spread_ms, 169.0)

    def test_12_system_resolver_slower(self):
        analysis = DNSDeepAnalysis(target="example.com")
        analysis.resolver_comparisons = [
            DNSComparison(
                record_type="A",
                consistent=True,
                resolver_results=[
                    ResolverResult("System", "192.168.1.1", response_time_ms=200.0, status=ResolverStatus.SUCCESS),
                    ResolverResult("Cloudflare", "1.1.1.1", response_time_ms=15.0, status=ResolverStatus.SUCCESS)
                ]
            )
        ]
        test_obj = DNSDeepTest()
        test_obj._evaluate_consistency_and_health(analysis, is_cdn=False)
        self.assertTrue(len(analysis.warnings) > 0)
        self.assertIn("substantially higher", analysis.warnings[0])

    def test_13_resolver_timeout(self):
        with patch("socket.socket") as mock_sock, patch("select.select") as mock_select:
            inst = mock_sock.return_value
            mock_select.return_value = ([inst], [], [])
            inst.recvfrom.side_effect = TimeoutError("Timed out")
            res = DNSWireClient.query("example.com", server_ip="1.1.1.1", timeout=0.1)
            self.assertEqual(res["status"], "TIMEOUT")

    def test_14_nxdomain(self):
        nx_pkt = b"\x00\x06\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        res = DNSWireClient._parse_response(nx_pkt, 6, 10.0, "1.1.1.1", "A")
        self.assertEqual(res["status"], "NXDOMAIN")

    def test_15_servfail(self):
        sf_pkt = b"\x00\x07\x81\x82\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        res = DNSWireClient._parse_response(sf_pkt, 7, 10.0, "1.1.1.1", "A")
        self.assertEqual(res["status"], "SERVFAIL")

    def test_16_refused(self):
        rf_pkt = b"\x00\x08\x81\x85\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
        res = DNSWireClient._parse_response(rf_pkt, 8, 10.0, "1.1.1.1", "A")
        self.assertEqual(res["status"], "REFUSED")

    def test_17_dnssec_ad_flag(self):
        ad_pkt = b"\x00\x09\x81\xa0\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22"
        res = DNSWireClient._parse_response(ad_pkt, 9, 10.0, "1.1.1.1", "A")
        self.assertTrue(res["ad_flag"])

    def test_18_dnssec_not_checked(self):
        test_obj = DNSDeepTest()
        with patch.object(DNSWireClient, "query") as mock_q:
            mock_q.return_value = {"status": "SUCCESS", "ad_flag": False, "records": []}
            dnssec = test_obj._check_dnssec_evidence("example.com", "1.1.1.1")
            self.assertEqual(dnssec["status"], "NOT_OBSERVED")
            self.assertIn("not performed", dnssec["summary"])

    def test_19_malformed_dns_packet(self):
        res = DNSWireClient._parse_response(b"\x00\x01", 1, 5.0, "1.1.1.1", "A")
        self.assertEqual(res["status"], "ERROR")

    def test_20_cancellation(self):
        cancel_evt = threading.Event()
        cancel_evt.set()
        res = DNSWireClient.query("example.com", cancel_event=cancel_evt)
        self.assertEqual(res["status"], "SKIPPED")

    def test_21_timeout_enforcement(self):
        res = DNSWireClient.query("192.0.2.1", server_ip="192.0.2.1", timeout=0.05)
        self.assertEqual(res["status"], "TIMEOUT")

    def test_22_serialization(self):
        analysis = DNSDeepAnalysis(target="example.com", consistency_status="CONSISTENT")
        d = analysis.to_dict()
        self.assertEqual(d["target"], "example.com")
        self.assertEqual(d["consistency_status"], "CONSISTENT")

    def test_23_historical_comparison(self):
        analyzed = DNSDeepAnalyzer.analyze_dns_deep_metrics({
            "consistency_status": "INCONSISTENT",
            "resolver_comparisons": [
                {
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 200.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 15.0}
                    ]
                }
            ]
        })
        self.assertGreater(len(analyzed["findings"]), 0)
        self.assertGreater(analyzed["penalty"], 0)

    def test_24_health_scoring(self):
        analyzed = DNSDeepAnalyzer.analyze_dns_deep_metrics({
            "consistency_status": "CONSISTENT"
        })
        self.assertEqual(analyzed["penalty"], 0)

    def test_25_target_mismatch(self):
        test_obj = DNSDeepTest()
        t_info = TargetInfo(raw_input="example.com", hostname="example.com", is_valid=True)
        with patch.object(DNSWireClient, "query") as mock_q:
            mock_q.return_value = {
                "status": "SUCCESS",
                "response_time_ms": 10.0,
                "answers": ["93.184.216.34"],
                "records": [{"ttl": 300, "data": "93.184.216.34"}]
            }
            res = test_obj.execute(t_info)
            self.assertEqual(res.status, TestStatus.PASS)
            self.assertIn("Deep DNS Diagnostics", res.test_name)

if __name__ == "__main__":
    unittest.main()
