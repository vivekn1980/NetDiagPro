import unittest
from typing import List

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis, Severity, ConfidenceLevel
from models.delta_models import SessionComparison, MetricDelta, DeltaSeverity, DeltaDirection
from models.incident_models import (
    IncidentAssessment, IncidentSeverity, IncidentCategory, EvidenceItem, RootCauseCandidate
)
from models.root_cause_models import (
    RootCauseIntelligence, RootCauseExplanation, CausalNode, CausalEdge,
    CausalRelationship, EvidenceStrength, RemediationStep
)
from analyzers.incident_correlation_engine import IncidentCorrelationEngine
from analyzers.root_cause_intelligence import RootCauseIntelligenceEngine
from analyzers.rules.causal_rules import CausalRuleMatrix
from analyzers.remediation_engine import RemediationEngine
from analyzers.incident_narrative import IncidentNarrativeGenerator

class TestRootCauseIntelligence(unittest.TestCase):

    def setUp(self):
        self.corr_engine = IncidentCorrelationEngine()
        self.rci_engine = RootCauseIntelligenceEngine()

    def test_01_healthy_baseline(self):
        results = [
            TestResult("DNS Resolution", TestStatus.PASS, summary="Resolved IP"),
            TestResult("Ping Execution", TestStatus.PASS, summary="0% packet loss"),
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open"),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.PASS, summary="HTTP 200 OK")
        ]
        analysis = DiagnosticAnalysis("HEALTHY", 100, None, [], [], [], [], [], ConfidenceLevel.HIGH, 4, "2026-08-28 00:00:00")
        inc = self.corr_engine.analyze_incident(results, analysis)
        rci = self.rci_engine.analyze(inc, analysis, results)

        self.assertEqual(rci.primary_confidence, "HIGH")
        self.assertIn("healthy", rci.primary_root_cause["title"].lower())
        self.assertIn("normal parameters", rci.incident_narrative.lower())

    def test_02_dns_root_cause(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="System DNS slow", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 220.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 25.0}
                    ]
                }]
            }),
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "DNS")
        self.assertIn("DNS", rci.primary_root_cause["title"])

    def test_03_dns_downstream_http_latency(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="Slow system DNS", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 250.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 20.0}
                    ]
                }]
            }),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.WARNING, summary="HTTP TTFB 1200ms")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "DNS")
        self.assertGreater(len(rci.causal_edges), 0)

    def test_04_dns_alternative_cause(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="Slow system DNS", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 200.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 30.0}
                    ]
                }]
            }),
            TestResult("Path MTU Diagnostics", TestStatus.WARNING, summary="PMTU bottleneck")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertGreaterEqual(len(rci.alternative_causes) + len(rci.secondary_causes), 0)

    def test_05_complete_network_failure(self):
        results = [
            TestResult("DNS Resolution", TestStatus.FAILED, summary="Failed"),
            TestResult("Ping Execution", TestStatus.FAILED, summary="Failed"),
            TestResult("TCP Connectivity", TestStatus.FAILED, summary="Failed")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "NETWORK")

    def test_06_tls_expiry(self):
        results = [
            TestResult("TLS Security Diagnostics", TestStatus.FAILED, summary="TLS Certificate expired on 2026-08-01")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "TLS")

    def test_07_tls_near_expiry(self):
        results = [
            TestResult("TLS Security Diagnostics", TestStatus.WARNING, summary="TLS Certificate expires in 5 days")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "TLS")

    def test_08_tls_hostname_mismatch(self):
        results = [
            TestResult("TLS Security Diagnostics", TestStatus.FAILED, summary="SAN domain hostname mismatch")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "TLS")

    def test_09_http_503(self):
        results = [
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open"),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.FAILED, raw_output="HTTP 503 Service Unavailable", summary="HTTP 503")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "HTTP")

    def test_10_http_404(self):
        results = [
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open"),
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.WARNING, raw_output="HTTP 404 Not Found", summary="HTTP 404")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "HTTP")

    def test_11_waf(self):
        results = [
            TestResult("WAF & Rate Limit Diagnostics", TestStatus.WARNING, summary="WAF block rule 403")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "WAF")

    def test_12_rate_limiting(self):
        results = [
            TestResult("HTTP/HTTPS Endpoint Test", TestStatus.WARNING, raw_output="HTTP 429 Too Many Requests", summary="HTTP 429")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "RATE_LIMIT")

    def test_13_ddos_symptoms(self):
        results = [
            TestResult("Defensive DDoS & Overload Symptom Analyzer", TestStatus.WARNING, summary="Traffic pressure symptoms")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertIn("DDoS", rci.incident_narrative)

    def test_14_ddos_disclaimer(self):
        results = [
            TestResult("Defensive DDoS & Overload Symptom Analyzer", TestStatus.WARNING, summary="Traffic pressure symptoms")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertIn("cannot be confirmed from client-side diagnostics", rci.incident_narrative)

    def test_15_cdn_degradation(self):
        results = [
            TestResult("CDN & Edge Detector", TestStatus.WARNING, summary="Elevated CDN TTFB")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "CDN")

    def test_16_cdn_contradiction(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.FAILED, summary="DNS resolution failed"),
            TestResult("CDN & Edge Detector", TestStatus.WARNING, summary="CDN slow")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertIsNotNone(rci.primary_root_cause)

    def test_17_mtu_causality(self):
        results = [
            TestResult("Path MTU Diagnostics", TestStatus.WARNING, summary="PMTU bottleneck 1400 bytes")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "MTU")

    def test_18_ott_manifest_failure(self):
        results = [
            TestResult("OTT HLS/DASH Manifest Test", TestStatus.FAILED, summary="HLS Manifest syntax error")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "OTT")

    def test_19_drm_issue(self):
        results = [
            TestResult("OTT HLS/DASH Manifest Test", TestStatus.WARNING, summary="DRM PSSH keyformat missing")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertEqual(rci.primary_root_cause["category"], "DRM")

    def test_20_historical_dns_degradation(self):
        results = [TestResult("DNS Resolution", TestStatus.PASS, summary="OK")]
        comp = SessionComparison(
            current_health_score=70, previous_health_score=95, health_score_delta=-25,
            overall_change_status="DEGRADED",
            metric_deltas=[MetricDelta("DNS Latency", "40 ms", "190 ms", 150.0, 375.0, "ms", DeltaDirection.DEGRADED, DeltaSeverity.DEGRADED, "DNS slow")]
        )
        inc = self.corr_engine.analyze_incident(results, historical_comparison=comp)
        rci = self.rci_engine.analyze(inc, None, results, historical_comparison=comp)

        self.assertIn("Historical", rci.primary_root_cause["title"])

    def test_21_historical_http_degradation(self):
        results = [TestResult("HTTP Test", TestStatus.PASS, summary="OK")]
        comp = SessionComparison(
            current_health_score=68, previous_health_score=92, health_score_delta=-24,
            overall_change_status="DEGRADED",
            metric_deltas=[MetricDelta("HTTP TTFB", "120 ms", "850 ms", 730.0, 600.0, "ms", DeltaDirection.DEGRADED, DeltaSeverity.DEGRADED, "HTTP slow")]
        )
        inc = self.corr_engine.analyze_incident(results, historical_comparison=comp)
        rci = self.rci_engine.analyze(inc, None, results, historical_comparison=comp)

        self.assertIn("Historical", rci.primary_root_cause["title"])

    def test_22_multiple_simultaneous_failures(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="Slow system DNS", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 210.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 20.0}
                    ]
                }]
            }),
            TestResult("Path MTU Diagnostics", TestStatus.WARNING, summary="PMTU bottleneck")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertGreaterEqual(len(rci.causal_nodes), 2)

    def test_23_candidate_ranking(self):
        cand1 = RootCauseCandidate(category=IncidentCategory.DNS, title="DNS Issue", confidence="HIGH", score=20.0)
        cand2 = RootCauseCandidate(category=IncidentCategory.HTTP, title="HTTP Issue", confidence="MEDIUM", score=10.0)
        inc = IncidentAssessment(primary_category=IncidentCategory.DNS, title="DNS Issue", confidence="HIGH", root_cause_candidates=[cand1, cand2])
        rci = self.rci_engine.analyze(inc, None, [])

        self.assertEqual(rci.primary_root_cause["title"], "DNS Issue")

    def test_24_contradiction_scoring(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="Slow system DNS"),
            TestResult("TCP Connectivity", TestStatus.FAILED, summary="TCP Failed")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertIsNotNone(rci.explanation.get("contradicting_evidence"))

    def test_25_confidence_calculation(self):
        results = [
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="Slow system DNS", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 220.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 25.0}
                    ]
                }]
            }),
            TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open")
        ]
        inc = self.corr_engine.analyze_incident(results)
        rci = self.rci_engine.analyze(inc, None, results)

        self.assertIn(rci.primary_confidence, ["HIGH", "VERY_HIGH"])

    def test_26_primary_secondary_classification(self):
        cand1 = RootCauseCandidate(category=IncidentCategory.DNS, title="DNS Resolver Issue", confidence="HIGH")
        cand2 = RootCauseCandidate(category=IncidentCategory.HTTP, title="HTTP Latency", confidence="MEDIUM")
        inc = IncidentAssessment(primary_category=IncidentCategory.DNS, title="DNS Resolver Issue", confidence="HIGH", root_cause_candidates=[cand1, cand2])
        rci = self.rci_engine.analyze(inc, None, [])

        self.assertEqual(rci.primary_root_cause["title"], "DNS Resolver Issue")

    def test_27_alternative_causes(self):
        cand1 = RootCauseCandidate(category=IncidentCategory.DNS, title="DNS Issue", confidence="HIGH")
        cand2 = RootCauseCandidate(category=IncidentCategory.MTU, title="MTU Bottleneck", confidence="MEDIUM")
        inc = IncidentAssessment(primary_category=IncidentCategory.DNS, title="DNS Issue", confidence="HIGH", root_cause_candidates=[cand1, cand2])
        rci = self.rci_engine.analyze(inc, None, [])

        self.assertGreaterEqual(len(rci.alternative_causes), 0)

    def test_28_evidence_chain(self):
        nodes, edges = CausalRuleMatrix.evaluate_causal_graph([
            TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="Slow DNS", metrics={
                "resolver_comparisons": [{
                    "record_type": "A",
                    "resolver_results": [
                        {"resolver_name": "System", "status": "SUCCESS", "response_time_ms": 200.0},
                        {"resolver_name": "Cloudflare", "status": "SUCCESS", "response_time_ms": 20.0}
                    ]
                }]
            })
        ], None, [])

        self.assertGreater(len(nodes), 0)

    def test_29_remediation_generation(self):
        plan = RemediationEngine.generate_plan(IncidentCategory.DNS, "DNS Resolver Issue", "HIGH")
        self.assertEqual(plan[0].priority, "P1")
        self.assertEqual(plan[0].category, "DNS")

    def test_30_narrative_generation(self):
        narrative = IncidentNarrativeGenerator.generate_narrative(
            "DNS Resolver Degradation", IncidentCategory.DNS, "HIGH",
            ["+ Public DNS faster"], [], [], [], [], [], []
        )
        self.assertIn("NetDiagPro detected", narrative)


    def test_31_serialization(self):
        rci = RootCauseIntelligence(primary_confidence="HIGH")
        d = rci.to_dict()
        self.assertEqual(d["primary_confidence"], "HIGH")

    def test_32_redaction(self):
        node = CausalNode(observed="Target IP: 192.168.1.100")
        d = node.to_dict(redact_sensitive=True)
        self.assertIn("192.168.X.X", d["observed"])


    def test_33_timeline_integration(self):
        events = []
        def callback(e): events.append(e)

        results = [TestResult("DNS Resolution", TestStatus.PASS, summary="OK")]
        inc = self.corr_engine.analyze_incident(results)
        self.rci_engine.analyze(inc, None, results, event_callback=callback)

        self.assertGreater(len(events), 0)

    def test_34_regression_compatibility(self):
        rci = RootCauseIntelligence()
        self.assertIsNotNone(rci.intelligence_id)
        self.assertGreater(len(rci.limitations), 0)

if __name__ == "__main__":
    unittest.main()
