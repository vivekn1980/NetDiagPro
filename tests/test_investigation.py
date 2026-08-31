import unittest
from typing import List

from models.result_models import TestResult, TestStatus, TargetInfo
from models.analysis_models import DiagnosticAnalysis, ConfidenceLevel
from models.delta_models import SessionComparison, MetricDelta, DeltaDirection, DeltaSeverity
from models.incident_models import IncidentAssessment, IncidentCategory, IncidentSeverity
from models.root_cause_models import RootCauseIntelligence
from models.investigation_models import (
    IncidentInvestigation, InvestigationState, InvestigationEvidence, InvestigationStep, EvidenceType
)
from analyzers.evidence_engine import EvidenceExtractionEngine
from analyzers.investigation_engine import InvestigationDecisionEngine
from analyzers.verification_engine import BeforeAfterVerificationEngine
from engine.diagnostic_engine import DiagnosticEngine
from reports.report_manager import ReportManager

class TestIncidentInvestigation(unittest.TestCase):

    def setUp(self):
        self.engine = DiagnosticEngine()

    def test_01_investigation_creation(self):
        results = [TestResult("DNS Resolution", TestStatus.PASS, summary="Resolved IP")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-001", results)
        self.assertIsNotNone(inv.investigation_id)
        self.assertEqual(inv.state, InvestigationState.INVESTIGATING)
        self.assertGreater(len(inv.evidence), 0)

    def test_02_state_transitions(self):
        inv = IncidentInvestigation(state=InvestigationState.NEW)
        res = InvestigationDecisionEngine.transition_state(inv, InvestigationState.INVESTIGATING)
        self.assertTrue(res)
        self.assertEqual(inv.state, InvestigationState.INVESTIGATING)

    def test_03_invalid_transitions(self):
        inv = IncidentInvestigation(state=InvestigationState.NEW)
        with self.assertRaises(ValueError):
            InvestigationDecisionEngine.transition_state(inv, InvestigationState.VERIFIED)

    def test_04_evidence_extraction(self):
        results = [TestResult("Ping Execution", TestStatus.PASS, summary="0% loss")]
        evidence = EvidenceExtractionEngine.extract_evidence(results)
        self.assertGreater(len(evidence), 0)

    def test_05_direct_evidence(self):
        results = [TestResult("TCP Connectivity", TestStatus.FAILED, summary="Port 443 refused")]
        evidence = EvidenceExtractionEngine.extract_evidence(results)
        direct_ev = [e for e in evidence if e.evidence_type == EvidenceType.DIRECT]
        self.assertGreater(len(direct_ev), 0)

    def test_06_correlated_evidence(self):
        results = [TestResult("DNS Resolution", TestStatus.WARNING, summary="DNS Slow")]
        inc = IncidentAssessment(primary_category=IncidentCategory.DNS, title="DNS Issue")
        evidence = EvidenceExtractionEngine.extract_evidence(results, incident=inc)
        self.assertIsNotNone(evidence)

    def test_07_historical_evidence(self):
        results = [TestResult("HTTP Test", TestStatus.PASS, summary="OK")]
        comp = SessionComparison(
            current_health_score=70, previous_health_score=95, health_score_delta=-25,
            overall_change_status="DEGRADED",
            metric_deltas=[MetricDelta("DNS Latency", "40 ms", "190 ms", 150.0, 375.0, "ms", DeltaDirection.DEGRADED, DeltaSeverity.DEGRADED, "Slow")]
        )
        evidence = EvidenceExtractionEngine.extract_evidence(results, historical_comparison=comp)
        hist_ev = [e for e in evidence if e.evidence_type == EvidenceType.HISTORICAL]
        self.assertGreater(len(hist_ev), 0)

    def test_08_contradicting_evidence(self):
        results = [TestResult("TCP Connectivity", TestStatus.PASS, summary="Port 443 open")]
        rci = RootCauseIntelligence(primary_root_cause={"title": "HTTP Service Down"}, explanation={"contradicting_evidence": [{"source_test": "TCP", "summary": "TCP Port 443 Healthy"}]})
        evidence = EvidenceExtractionEngine.extract_evidence(results, rci=rci)
        cntr_ev = [e for e in evidence if e.evidence_type == EvidenceType.CONTRADICTING]
        self.assertGreater(len(cntr_ev), 0)

    def test_09_missing_evidence(self):
        results = [TestResult("Path MTU Diagnostics", TestStatus.SKIPPED, summary="Skipped")]
        evidence = EvidenceExtractionEngine.extract_evidence(results)
        msg_ev = [e for e in evidence if e.evidence_type == EvidenceType.MISSING]
        self.assertGreater(len(msg_ev), 0)

    def test_10_dns_investigation(self):
        results = [TestResult("Deep DNS Diagnostics", TestStatus.WARNING, summary="System DNS slow")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-DNS", results)
        self.assertIn("DNS", inv.investigation_steps[0].title)

    def test_11_http_503_investigation(self):
        results = [TestResult("HTTP Test", TestStatus.FAILED, raw_output="HTTP 503 Service Unavailable", summary="HTTP 503")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-503", results)
        self.assertIn("503", inv.investigation_steps[0].description)

    def test_12_http_404_investigation(self):
        results = [TestResult("HTTP Test", TestStatus.WARNING, raw_output="HTTP 404 Not Found", summary="HTTP 404")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-404", results)
        self.assertIn("404", inv.investigation_steps[0].description)

    def test_13_tls_investigation(self):
        results = [TestResult("TLS Security Diagnostics", TestStatus.FAILED, summary="TLS Certificate Expired")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-TLS", results)
        self.assertIn("Certificate", inv.investigation_steps[0].title)

    def test_14_cdn_investigation(self):
        results = [TestResult("CDN & Edge Detector", TestStatus.WARNING, summary="Elevated CDN TTFB")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-CDN", results)
        self.assertIn("CDN", inv.investigation_steps[0].title)

    def test_15_waf_investigation(self):
        results = [TestResult("WAF & Rate Limit Diagnostics", TestStatus.WARNING, summary="WAF block 403")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-WAF", results)
        self.assertIn("WAF", inv.investigation_steps[0].title)

    def test_16_rate_limit_investigation(self):
        results = [TestResult("HTTP Test", TestStatus.WARNING, raw_output="HTTP 429 Too Many Requests", summary="HTTP 429")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-429", results)
        titles = [s.title for s in inv.investigation_steps]
        self.assertTrue(any("Rate" in t or "WAF" in t for t in titles))


    def test_17_mtu_investigation(self):
        results = [TestResult("Path MTU Diagnostics", TestStatus.WARNING, summary="PMTU bottleneck 1400 bytes")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-MTU", results)
        self.assertIn("MTU", inv.investigation_steps[0].title)

    def test_18_ott_drm_investigation(self):
        results = [TestResult("OTT HLS/DASH Manifest Test", TestStatus.FAILED, summary="HLS Manifest error")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-OTT", results)
        self.assertIn("HLS", inv.investigation_steps[0].title)

    def test_19_root_cause_confirmation(self):
        inv = IncidentInvestigation(state=InvestigationState.ROOT_CAUSE_IDENTIFIED)
        res = InvestigationDecisionEngine.transition_state(inv, InvestigationState.REMEDIATION_IN_PROGRESS)
        self.assertTrue(res)

    def test_20_root_cause_refutation(self):
        inv = IncidentInvestigation(state=InvestigationState.ROOT_CAUSE_IDENTIFIED)
        res = InvestigationDecisionEngine.transition_state(inv, InvestigationState.CLOSED, "Refuted")
        self.assertEqual(inv.state, InvestigationState.CLOSED)

    def test_21_verification_success(self):
        inv = IncidentInvestigation(state=InvestigationState.VERIFICATION_REQUIRED)
        post_results = [TestResult("DNS Resolution", TestStatus.PASS, summary="Resolved OK")]
        post_analysis = DiagnosticAnalysis("HEALTHY", 95, None, [], [], [], [], [], ConfidenceLevel.HIGH, 1, "2026-08-28 00:00:00")
        ver = BeforeAfterVerificationEngine.verify_remediation(inv, post_results, post_analysis)
        self.assertTrue(ver["is_confirmed"])
        self.assertEqual(ver["verification_status"], "VERIFIED")

    def test_22_verification_failure(self):
        inv = IncidentInvestigation(state=InvestigationState.VERIFICATION_REQUIRED)
        post_results = [TestResult("DNS Resolution", TestStatus.FAILED, summary="Failed")]
        post_analysis = DiagnosticAnalysis("FAULTY", 40, None, [], [], [], [], [], ConfidenceLevel.HIGH, 1, "2026-08-28 00:00:00")
        ver = BeforeAfterVerificationEngine.verify_remediation(inv, post_results, post_analysis)
        self.assertFalse(ver["is_confirmed"])
        self.assertEqual(ver["verification_status"], "REFUTED")

    def test_23_historical_comparison_integration(self):
        comp = SessionComparison(current_health_score=90, previous_health_score=60, health_score_delta=30, overall_change_status="IMPROVED")
        inv = IncidentInvestigation(state=InvestigationState.VERIFICATION_REQUIRED)
        ver = BeforeAfterVerificationEngine.verify_remediation(inv, [], None, post_comparison=comp)
        self.assertTrue(ver["is_confirmed"])

    def test_24_timeline_integration(self):
        inv = IncidentInvestigation(session_id="SESS-TL")
        InvestigationDecisionEngine.transition_state(inv, InvestigationState.INVESTIGATING, "Testing timeline")
        self.assertIn("INVESTIGATING", inv.notes[-1])

    def test_25_serialization(self):
        inv = IncidentInvestigation(session_id="SESS-SER")
        d = inv.to_dict()
        self.assertEqual(d["session_id"], "SESS-SER")

    def test_26_privacy_redaction(self):
        ev = InvestigationEvidence(observation="Client IP: 192.168.1.50")
        inv = IncidentInvestigation(evidence=[ev])
        d = inv.to_dict(redact_sensitive=True)
        self.assertIn("192.168.X.X", d["evidence"][0]["observation"])

    def test_27_cancellation_safety(self):
        results = [TestResult("DNS", TestStatus.SKIPPED, summary="Cancelled")]
        inv = InvestigationDecisionEngine.create_investigation("SESS-CANCEL", results)
        self.assertEqual(inv.state, InvestigationState.INVESTIGATING)

    def test_28_report_integration(self):
        target = TargetInfo("example.com", "example.com", "https", 443, "/", None)
        analysis = DiagnosticAnalysis("HEALTHY", 100, None, [], [], [], [], [], ConfidenceLevel.HIGH, 1, "2026-08-28 00:00:00")
        inv = IncidentInvestigation(session_id="SESS-REP")
        status = ReportManager.generate_all_reports(target, analysis, [], incident_investigation=inv.to_dict())
        self.assertTrue(status["html"][0])
        self.assertTrue(status["pdf"][0])
        self.assertTrue(status["json"][0])

    def test_29_evidence_chain_ordering(self):
        results = [TestResult("DNS Resolution", TestStatus.PASS, summary="OK")]
        evidence = EvidenceExtractionEngine.extract_evidence(results)
        self.assertIsInstance(evidence, list)

    def test_30_recommendation_prioritization(self):
        steps = InvestigationDecisionEngine.generate_investigation_steps("DNS", "DNS Issue", [])
        self.assertEqual(steps[0].priority, "P1")

    def test_31_diagnostic_engine_integration(self):
        inv = self.engine.create_incident_investigation("SESS-ENG", [])
        self.assertEqual(inv.state, InvestigationState.INVESTIGATING)

    def test_32_multiple_evidence_types(self):
        results = [TestResult("DNS", TestStatus.FAILED, summary="Failed")]
        comp = SessionComparison(overall_change_status="DEGRADED", metric_deltas=[MetricDelta("DNS", "10ms", "100ms", 90.0, 900.0, "ms", DeltaDirection.DEGRADED, DeltaSeverity.DEGRADED, "Slow")])
        evidence = EvidenceExtractionEngine.extract_evidence(results, historical_comparison=comp)
        types = {e.evidence_type for e in evidence}
        self.assertGreater(len(types), 1)

    def test_33_closed_reopening_transition(self):
        inv = IncidentInvestigation(state=InvestigationState.CLOSED)
        res = InvestigationDecisionEngine.transition_state(inv, InvestigationState.INVESTIGATING, "Reopening")
        self.assertTrue(res)

    def test_34_regression_compatibility(self):
        inv = IncidentInvestigation()
        self.assertEqual(inv.verification_status, "UNVERIFIED")

if __name__ == "__main__":
    unittest.main()
