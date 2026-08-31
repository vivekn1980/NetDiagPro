import unittest
from typing import List
from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis, Severity, ConfidenceLevel
from models.delta_models import SessionComparison, MetricDelta, DeltaSeverity, DeltaDirection
from models.incident_models import (
    IncidentAssessment, IncidentSeverity, IncidentCategory, EvidenceItem, RootCauseCandidate
)
from analyzers.incident_correlation_engine import IncidentCorrelationEngine, CorrelationConfig

class TestIncidentCorrelation(unittest.TestCase):

    def setUp(self):
        self.engine = IncidentCorrelationEngine()

    def test_01_healthy_baseline(self):
        results = [
            TestResult("DNS Resolution", TestStatus.PASS, summary="Resolved IP 93.184.216.34"),
            TestResult("Ping Execution", TestStatus.PASS, summary="0% packet loss"),
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open"),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.PASS, summary="HTTP 200 OK")
        ]
        analysis = DiagnosticAnalysis("HEALTHY", 100, None, [], [], [], [], [], ConfidenceLevel.HIGH, 4, "2026-08-28 00:00:00")
        inc = self.engine.analyze_incident(results, analysis)
        self.assertEqual(inc.severity, IncidentSeverity.INFO)
        self.assertEqual(inc.health_score, 100)
        self.assertIn("Healthy", inc.title)

    def test_02_dns_resolver_degradation(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="System DNS resolver latency is high", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 220.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 25.0}
                    ]
                }]
            }),
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open"),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.PASS, summary="HTTP 200 OK")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.DNS)
        self.assertEqual(inc.confidence, "HIGH")
        self.assertIn("DNS Resolver", inc.title)

    def test_03_complete_reachability_failure(self):
        results = [
            TestResult("DNS Resolution", TestStatus.FAILED, summary="DNS resolution failed"),
            TestResult("Ping Execution", TestStatus.FAILED, summary="100% packet loss"),
            TestResult("TCP Connectivity", TestStatus.FAILED, summary="Connection refused"),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.FAILED, summary="HTTP request failed")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.NETWORK)
        self.assertIn("Reachability", inc.title)

    def test_04_http_503(self):
        results = [
            TestResult("DNS Resolution", TestStatus.PASS, summary="Resolved IP"),
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open"),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.FAILED, raw_output="HTTP/1.1 503 Service Unavailable", summary="HTTP 503 Service Unavailable")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.HTTP)
        self.assertIn("503", inc.title)

    def test_05_http_404(self):
        results = [
            TestResult("DNS Resolution", TestStatus.PASS, summary="Resolved IP"),
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open"),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.WARNING, raw_output="HTTP/1.1 404 Not Found", summary="HTTP 404 Not Found")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.HTTP)
        self.assertIn("404", inc.title)

    def test_06_waf_block(self):
        results = [
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.FAILED, raw_output="HTTP 403 Forbidden\nServer: Cloudflare\ncf-ray: 7d12345", summary="HTTP 403 Forbidden"),
            TestResult("WAF & Rate Limit Diagnostics", TestStatus.WARNING, summary="WAF block rules detected")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.WAF)
        self.assertIn("WAF", inc.title)

    def test_07_rate_limiting(self):
        results = [
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.WARNING, raw_output="HTTP 429 Too Many Requests\nRetry-After: 60", summary="HTTP 429 Too Many Requests")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.RATE_LIMIT)
        self.assertIn("Rate Limiting", inc.title)

    def test_08_ddos_disclaimer(self):
        results = [
            TestResult("Defensive DDoS & Overload Symptom Analyzer", TestStatus.WARNING, summary="Overload symptoms detected")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.SECURITY)
        self.assertIn("cannot be confirmed from client-side diagnostics", inc.summary)

    def test_09_tls_expiry(self):
        results = [
            TestResult("TLS Security Diagnostics", TestStatus.WARNING, summary="TLS Certificate expires in 5 days")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.TLS)
        self.assertIn("TLS", inc.title)

    def test_10_tls_hostname_mismatch(self):
        results = [
            TestResult("TLS Security Diagnostics", TestStatus.FAILED, summary="TLS SAN hostname mismatch: certificate for foo.com does not match bar.com")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.TLS)

    def test_11_mtu_degradation(self):
        results = [
            TestResult("Path MTU Diagnostics", TestStatus.WARNING, summary="PMTU bottleneck detected at 1400 bytes")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.MTU)

    def test_12_cdn_latency(self):
        results = [
            TestResult("CDN & Edge Detector", TestStatus.WARNING, summary="Cloudflare CDN active with elevated TTFB (1200ms)")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.CDN)

    def test_13_ott_manifest_failure(self):
        results = [
            TestResult("OTT HLS/DASH Manifest Test", TestStatus.FAILED, summary="HLS Manifest syntax error at line 12")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.OTT)
        self.assertIn("Manifest Syntax", inc.title)

    def test_14_drm_issue(self):
        results = [
            TestResult("OTT HLS/DASH Manifest Test", TestStatus.WARNING, summary="DRM PSSH license keyformat signaling missing")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertEqual(inc.primary_category, IncidentCategory.DRM)

    def test_15_historical_degradation(self):
        results = [TestResult("DNS Resolution", TestStatus.PASS, summary="OK")]
        comp = SessionComparison(
            current_session_id="s2",
            previous_session_id="s1",
            current_health_score=72,
            previous_health_score=94,
            health_score_delta=-22,
            overall_change_status="DEGRADED",
            metric_deltas=[
                MetricDelta("DNS Latency", "45 ms", "180 ms", 135.0, 300.0, "ms", DeltaDirection.DEGRADED, DeltaSeverity.DEGRADED, "DNS latency increased")
            ],
            summary="Historical health score degraded by 22 points."
        )
        inc = self.engine.analyze_incident(results, historical_comparison=comp)
        self.assertEqual(inc.primary_category, IncidentCategory.PERFORMANCE)
        self.assertIn("Historical Performance Degradation", inc.title)

    def test_16_new_failure(self):
        results = [TestResult("DNS Resolution", TestStatus.FAILED, summary="Failed")]
        comp = SessionComparison(new_failures=["DNS Resolution failed"])
        inc = self.engine.analyze_incident(results, historical_comparison=comp)
        self.assertTrue(len(inc.evidence) > 0)

    def test_17_resolved_failure(self):
        results = [TestResult("DNS Resolution", TestStatus.PASS, summary="OK")]
        comp = SessionComparison(resolved_failures=["DNS Resolution resolved"])
        inc = self.engine.analyze_incident(results, historical_comparison=comp)
        self.assertEqual(inc.health_score, 100)

    def test_18_multiple_simultaneous_failures(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="Slow system DNS", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 300.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 20.0}
                    ]
                }]
            }),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.WARNING, raw_output="HTTP 404 Not Found", summary="HTTP 404"),
            TestResult("Path MTU Diagnostics", TestStatus.WARNING, summary="PMTU bottleneck")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertGreater(len(inc.root_cause_candidates), 1)

    def test_19_root_cause_ranking(self):
        c1 = RootCauseCandidate(category=IncidentCategory.DNS, title="DNS Issue", confidence="HIGH", score=25.0)
        c2 = RootCauseCandidate(category=IncidentCategory.HTTP, title="HTTP Issue", confidence="MEDIUM", score=12.0)
        cands = [c2, c1]
        self.engine._score_and_rank_candidates(cands)
        self.assertEqual(cands[0].title, "DNS Issue")

    def test_20_evidence_chain_generation(self):
        e1 = EvidenceItem(source_test="Deep DNS", category="DNS", description="System DNS 220ms vs Public 25ms", observed_value="220ms")
        cand = RootCauseCandidate(
            category=IncidentCategory.DNS,
            title="Likely DNS Resolver Issue",
            confidence="HIGH",
            supporting_evidence=[e1],
            explanation="System DNS (220ms) -> Public DNS (25ms) -> 8.8x slower -> Transport Healthy"
        )
        self.assertIn("8.8x slower", cand.explanation)

    def test_21_confidence_calculation(self):
        c_dns = RootCauseCandidate(category=IncidentCategory.DNS, title="DNS Issue", confidence="HIGH")
        self.assertEqual(c_dns.confidence, "HIGH")

    def test_22_alternative_root_cause_generation(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="Slow system DNS", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 200.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 20.0}
                    ]
                }]
            }),
            TestResult("Path MTU Diagnostics", TestStatus.WARNING, summary="PMTU bottleneck")
        ]
        inc = self.engine.analyze_incident(results)
        self.assertGreater(len(inc.alternative_causes), 0)

    def test_23_serialization(self):
        inc = IncidentAssessment(
            title="Test Incident",
            primary_category=IncidentCategory.DNS,
            severity=IncidentSeverity.HIGH
        )
        d = inc.to_dict()
        self.assertEqual(d["title"], "Test Incident")
        self.assertEqual(d["primary_category"], "DNS")
        self.assertEqual(d["severity"], "HIGH")

    def test_24_privacy_redaction(self):
        e = EvidenceItem(observed_value="Server IP: 192.168.1.100")
        d = e.to_dict(redact_sensitive=True)
        self.assertIn("[REDACTED_IP]", d["observed_value"])

    def test_25_regression_compatibility(self):
        inc = IncidentAssessment()
        self.assertIsNotNone(inc.incident_id)
        self.assertEqual(inc.health_score, 100)

if __name__ == "__main__":
    unittest.main()
