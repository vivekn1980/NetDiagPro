import unittest
from models.result_models import TestResult, TestStatus
from models.analysis_models import RootCauseCategory, ConfidenceLevel, Severity
from analyzers.result_analyzer import ResultAnalyzer

class TestPhase2Analyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = ResultAnalyzer()

    def test_scenario_healthy_baseline(self):
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, metrics={"dns_server": "8.8.8.8", "resolved_ips": ["142.250.190.46"]}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 15}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, metrics={"connected": True, "port": 443, "host": "google.com", "connection_time_ms": 14.2}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, metrics={"status_code": 200, "response_time_ms": 120.0, "server": "gws", "requested_url": "https://google.com"}),
            TestResult(test_name="Traceroute", status=TestStatus.PASS, metrics={"hop_count": 3, "timeout_hops": 0, "final_destination_reached": True}),
            TestResult(test_name="Local Network Configuration", status=TestStatus.PASS, metrics={"active_adapters_count": 1})
        ]
        analysis = self.analyzer.analyze(results)
        self.assertEqual(analysis.health_score, 100)
        self.assertEqual(analysis.overall_status, "HEALTHY")
        self.assertIsNone(analysis.primary_finding)

    def test_scenario_dns_only_failure(self):
        # DNS FAIL, all other tests PASS
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.FAILED, summary="DNS resolution failed", metrics={"dns_server": "8.8.8.8", "resolved_ips": []}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 15}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, metrics={"connected": True, "port": 443, "host": "1.1.1.1", "connection_time_ms": 12.0}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, metrics={"status_code": 200, "response_time_ms": 100.0, "server": "nginx", "requested_url": "http://1.1.1.1"}),
            TestResult(test_name="Traceroute", status=TestStatus.PASS, metrics={"hop_count": 2, "timeout_hops": 0, "final_destination_reached": True}),
            TestResult(test_name="Local Network Configuration", status=TestStatus.PASS, metrics={"active_adapters_count": 1})
        ]
        analysis = self.analyzer.analyze(results)
        # DNS weight is 15 -> Score should be approximately 85 / 100 (DEGRADED)
        self.assertEqual(analysis.health_score, 85)
        self.assertEqual(analysis.overall_status, "DEGRADED")
        self.assertIsNotNone(analysis.primary_finding)
        self.assertEqual(analysis.primary_finding.category, RootCauseCategory.DNS_ISSUE)
        self.assertEqual(analysis.primary_finding.title, "DNS Resolution Issue")

    def test_scenario_total_failure(self):
        # All tests FAIL
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.FAILED, summary="DNS Resolution Failed", metrics={"dns_server": "Unknown", "resolved_ips": []}),
            TestResult(test_name="Ping Execution", status=TestStatus.FAILED, summary="100% packet loss", metrics={"packet_loss_pct": 100.0, "packets_received": 0}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.FAILED, summary="Connection refused", metrics={"connected": False, "port": 443, "error": "Refused"}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.FAILED, summary="HTTP Failed", metrics={"status_code": 0})
        ]
        analysis = self.analyzer.analyze(results)
        self.assertTrue(analysis.health_score < 50)
        self.assertEqual(analysis.overall_status, "FAULTY")
        self.assertIsNotNone(analysis.primary_finding)
        # Verification: Must use non-definitive wording (Likely DNS / Network Reachability Issue)
        self.assertIn("Likely DNS / Network Reachability Issue", analysis.primary_finding.title)

    def test_scenario_tcp_port_failure(self):
        # Ping PASS, TCP FAIL
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, metrics={"resolved_ips": ["192.168.1.50"]}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 2}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.FAILED, summary="Connection refused", metrics={"connected": False, "port": 8443, "host": "192.168.1.50", "error": "Refused"}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.FAILED, metrics={"status_code": 0})
        ]
        analysis = self.analyzer.analyze(results)
        self.assertIsNotNone(analysis.primary_finding)
        self.assertEqual(analysis.primary_finding.category, RootCauseCategory.PORT_UNREACHABLE)

    def test_scenario_http_404_client_error(self):
        # HTTP 404 returns -> Minimal network health impact (~95 score)
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, metrics={"resolved_ips": ["142.250.190.46"]}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 15}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, metrics={"connected": True, "port": 443, "host": "example.com"}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.WARNING, metrics={"status_code": 404, "requested_url": "https://example.com/notfound"}),
            TestResult(test_name="Traceroute", status=TestStatus.PASS, metrics={"hop_count": 3, "final_destination_reached": True}),
            TestResult(test_name="Local Network Configuration", status=TestStatus.PASS, metrics={"active_adapters_count": 1})
        ]
        analysis = self.analyzer.analyze(results)
        # Score remains 95 (HEALTHY), since network transport layers succeeded!
        self.assertEqual(analysis.health_score, 95)
        self.assertEqual(analysis.overall_status, "HEALTHY")
        self.assertIsNotNone(analysis.primary_finding)
        self.assertEqual(analysis.primary_finding.category, RootCauseCategory.HTTP_CLIENT_ERROR)

    def test_scenario_http_503_server_error(self):
        # HTTP 503 returns -> "Likely HTTP Service / Server-Side Error" (not claiming origin failure)
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, metrics={"resolved_ips": ["142.250.190.46"]}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 15}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, metrics={"connected": True, "port": 443, "host": "example.com"}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.FAILED, metrics={"status_code": 503, "requested_url": "https://example.com/api"}),
            TestResult(test_name="Traceroute", status=TestStatus.PASS, metrics={"hop_count": 3, "final_destination_reached": True}),
            TestResult(test_name="Local Network Configuration", status=TestStatus.PASS, metrics={"active_adapters_count": 1})
        ]
        analysis = self.analyzer.analyze(results)
        self.assertEqual(analysis.primary_finding.category, RootCauseCategory.HTTP_SERVER_ERROR)
        self.assertEqual(analysis.primary_finding.title, "Likely HTTP Service / Server-Side Error")

    def test_scenario_high_latency(self):
        # Response time 3500ms -> HIGH_LATENCY with MEDIUM confidence
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, metrics={"resolved_ips": ["142.250.190.46"]}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 15}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, metrics={"connected": True, "port": 443}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, metrics={"status_code": 200, "response_time_ms": 3500.0}),
            TestResult(test_name="Traceroute", status=TestStatus.PASS, metrics={"hop_count": 3, "final_destination_reached": True}),
            TestResult(test_name="Local Network Configuration", status=TestStatus.PASS, metrics={"active_adapters_count": 1})
        ]
        analysis = self.analyzer.analyze(results)
        self.assertEqual(analysis.primary_finding.category, RootCauseCategory.HIGH_LATENCY)
        self.assertEqual(analysis.primary_finding.inference.confidence, ConfidenceLevel.MEDIUM)

    def test_scenario_traceroute_intermediate_timeout(self):
        # Hop 3 = * * *, destination reached -> INFO severity, 0 health penalty
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, metrics={"resolved_ips": ["142.250.190.46"]}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 15}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, metrics={"connected": True, "port": 443}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, metrics={"status_code": 200, "response_time_ms": 120.0}),
            TestResult(test_name="Traceroute", status=TestStatus.PASS, metrics={"hop_count": 5, "timeout_hops": 2, "final_destination_reached": True}),
            TestResult(test_name="Local Network Configuration", status=TestStatus.PASS, metrics={"active_adapters_count": 1})
        ]
        analysis = self.analyzer.analyze(results)
        # Score remains 100! (0 penalty for intermediate timeout)
        self.assertEqual(analysis.health_score, 100)
        self.assertEqual(analysis.overall_status, "HEALTHY")

    def test_scenario_skipped_test_score_preservation(self):
        # PathPing SKIPPED -> Score remains 100
        results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, metrics={"resolved_ips": ["142.250.190.46"]}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 15}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, metrics={"connected": True, "port": 443}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, metrics={"status_code": 200, "response_time_ms": 120.0}),
            TestResult(test_name="Traceroute", status=TestStatus.PASS, metrics={"hop_count": 3, "final_destination_reached": True}),
            TestResult(test_name="PathPing Analysis", status=TestStatus.SKIPPED, summary="PathPing skipped"),
            TestResult(test_name="Local Network Configuration", status=TestStatus.PASS, metrics={"active_adapters_count": 1})
        ]
        analysis = self.analyzer.analyze(results)
        self.assertEqual(analysis.health_score, 100)

if __name__ == "__main__":
    unittest.main()
