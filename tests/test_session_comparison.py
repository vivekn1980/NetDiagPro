import unittest
import os
import shutil
import json
from models.result_models import TestResult, TestStatus, TargetInfo
from models.analysis_models import DiagnosticAnalysis
from models.session_model import DiagnosticSession, SessionStatus
from models.delta_models import SessionComparison, DeltaDirection, DeltaSeverity
from analyzers.session_comparator import SessionComparator
from engine.session_repository import SessionRepository

class TestSessionComparison(unittest.TestCase):
    def setUp(self):
        self.comparator = SessionComparator()
        # Clean session repo test dir
        self.test_sessions_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_sessions")
        SessionRepository._SESSIONS_DIR = self.test_sessions_dir
        os.makedirs(self.test_sessions_dir, exist_ok=True)

    def tearDown(self):
        if os.path.exists(self.test_sessions_dir):
            try:
                shutil.rmtree(self.test_sessions_dir)
            except Exception:
                pass
        SessionRepository._SESSIONS_DIR = None

    def _create_dummy_session(self, target: str, score: int, test_results: list) -> DiagnosticSession:
        s = DiagnosticSession(
            target_input=target,
            target_info=TargetInfo(raw_input=target, hostname=target, is_valid=True),
            hostname=target,
            status=SessionStatus.COMPLETED
        )
        s.health_scores = {"overall_score": score, "overall_status": "HEALTHY" if score >= 90 else "DEGRADED"}
        s.test_results = test_results
        return s

    def test_01_healthy_vs_healthy(self):
        t1 = [TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.04, metrics={"duration_ms": 40})]
        t2 = [TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.042, metrics={"duration_ms": 42})]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 100, t2)
        comp = self.comparator.compare(s2, s1)
        self.assertEqual(comp.overall_change_status, "UNCHANGED")
        self.assertEqual(comp.health_score_delta, 0)

    def test_02_health_score_degradation(self):
        s1 = self._create_dummy_session("example.com", 94, [])
        s2 = self._create_dummy_session("example.com", 72, [])
        comp = self.comparator.compare(s2, s1)
        self.assertEqual(comp.health_score_delta, -22)
        self.assertEqual(comp.health_direction, DeltaDirection.DEGRADED)
        self.assertEqual(comp.overall_change_status, "DEGRADED")

    def test_03_health_score_improvement(self):
        s1 = self._create_dummy_session("example.com", 70, [])
        s2 = self._create_dummy_session("example.com", 95, [])
        comp = self.comparator.compare(s2, s1)
        self.assertEqual(comp.health_score_delta, 25)
        self.assertEqual(comp.health_direction, DeltaDirection.IMPROVED)
        self.assertEqual(comp.overall_change_status, "IMPROVED")

    def test_04_dns_latency_degradation(self):
        t1 = [TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.045, metrics={"duration_ms": 45})]
        t2 = [TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.180, metrics={"duration_ms": 180})]
        s1 = self._create_dummy_session("example.com", 94, t1)
        s2 = self._create_dummy_session("example.com", 72, t2)
        comp = self.comparator.compare(s2, s1)
        dns_m = next((m for m in comp.metric_deltas if m.metric_name == "DNS Latency"), None)
        self.assertIsNotNone(dns_m)
        self.assertEqual(dns_m.direction, DeltaDirection.DEGRADED)
        self.assertEqual(dns_m.severity, DeltaSeverity.DEGRADED)

    def test_05_tcp_latency_degradation(self):
        t1 = [TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, duration=0.022, metrics={"rtt_ms": 22})]
        t2 = [TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, duration=0.091, metrics={"rtt_ms": 91})]
        s1 = self._create_dummy_session("example.com", 94, t1)
        s2 = self._create_dummy_session("example.com", 72, t2)
        comp = self.comparator.compare(s2, s1)
        tcp_m = next((m for m in comp.metric_deltas if m.metric_name == "TCP Connect Time"), None)
        self.assertIsNotNone(tcp_m)
        self.assertEqual(tcp_m.direction, DeltaDirection.DEGRADED)

    def test_06_http_latency_degradation(self):
        t1 = [TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, duration=0.180, metrics={"total_time_ms": 180})]
        t2 = [TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, duration=0.640, metrics={"total_time_ms": 640})]
        s1 = self._create_dummy_session("example.com", 94, t1)
        s2 = self._create_dummy_session("example.com", 72, t2)
        comp = self.comparator.compare(s2, s1)
        http_m = next((m for m in comp.metric_deltas if m.metric_name == "HTTP Response Time"), None)
        self.assertIsNotNone(http_m)
        self.assertEqual(http_m.direction, DeltaDirection.DEGRADED)

    def test_07_cdn_provider_unchanged(self):
        t1 = [TestResult(test_name="CDN & Edge Detector", status=TestStatus.PASS, duration=0.1, metrics={"cdn_provider": "Cloudflare"})]
        t2 = [TestResult(test_name="CDN & Edge Detector", status=TestStatus.PASS, duration=0.1, metrics={"cdn_provider": "Cloudflare"})]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 100, t2)
        comp = self.comparator.compare(s2, s1)
        cdn_m = next((m for m in comp.metric_deltas if m.metric_name == "CDN Provider"), None)
        self.assertIsNotNone(cdn_m)
        self.assertEqual(cdn_m.direction, DeltaDirection.UNCHANGED)

    def test_08_cdn_provider_changed(self):
        t1 = [TestResult(test_name="CDN & Edge Detector", status=TestStatus.PASS, duration=0.1, metrics={"cdn_provider": "Cloudflare"})]
        t2 = [TestResult(test_name="CDN & Edge Detector", status=TestStatus.PASS, duration=0.1, metrics={"cdn_provider": "Akamai"})]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 100, t2)
        comp = self.comparator.compare(s2, s1)
        cdn_m = next((m for m in comp.metric_deltas if m.metric_name == "CDN Provider"), None)
        self.assertIsNotNone(cdn_m)
        self.assertEqual(cdn_m.direction, DeltaDirection.NEW)
        self.assertIn("Cloudflare → Akamai", cdn_m.explanation)

    def test_09_tls_expiry_degradation(self):
        t1 = [TestResult(test_name="TLS / SSL Security Diagnostics", status=TestStatus.PASS, duration=0.1, metrics={"days_until_expiry": 28})]
        t2 = [TestResult(test_name="TLS / SSL Security Diagnostics", status=TestStatus.PASS, duration=0.1, metrics={"days_until_expiry": 7})]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 80, t2)
        comp = self.comparator.compare(s2, s1)
        tls_m = next((m for m in comp.metric_deltas if m.metric_name == "TLS Certificate Expiry"), None)
        self.assertIsNotNone(tls_m)
        self.assertEqual(tls_m.severity, DeltaSeverity.CRITICAL)

    def test_10_new_dns_failure(self):
        t1 = [TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.04)]
        t2 = [TestResult(test_name="DNS Resolution", status=TestStatus.FAILED, duration=0.0, summary="DNS resolution timeout")]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 40, t2)
        comp = self.comparator.compare(s2, s1)
        self.assertGreater(len(comp.new_failures), 0)
        self.assertIn("DNS Resolution failed", comp.new_failures[0])

    def test_11_new_tcp_failure(self):
        t1 = [TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, duration=0.02)]
        t2 = [TestResult(test_name="TCP Connectivity", status=TestStatus.FAILED, duration=0.0, summary="Connection refused")]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 40, t2)
        comp = self.comparator.compare(s2, s1)
        self.assertGreater(len(comp.new_failures), 0)

    def test_12_new_http_failure(self):
        t1 = [TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, duration=0.1)]
        t2 = [TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.FAILED, duration=0.0, summary="503 Service Unavailable")]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 50, t2)
        comp = self.comparator.compare(s2, s1)
        self.assertGreater(len(comp.new_failures), 0)

    def test_13_resolved_http_failure(self):
        t1 = [TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.FAILED, duration=0.0, summary="503 Service Unavailable")]
        t2 = [TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, duration=0.1, summary="200 OK")]
        s1 = self._create_dummy_session("example.com", 50, t1)
        s2 = self._create_dummy_session("example.com", 100, t2)
        comp = self.comparator.compare(s2, s1)
        self.assertGreater(len(comp.resolved_failures), 0)

    def test_14_persistent_failure(self):
        t1 = [TestResult(test_name="Path MTU", status=TestStatus.FAILED, duration=0.0, summary="MTU discovery failed")]
        t2 = [TestResult(test_name="Path MTU", status=TestStatus.FAILED, duration=0.0, summary="MTU discovery failed")]
        s1 = self._create_dummy_session("example.com", 70, t1)
        s2 = self._create_dummy_session("example.com", 70, t2)
        comp = self.comparator.compare(s2, s1)
        self.assertGreater(len(comp.persistent_failures), 0)

    def test_15_target_mismatch(self):
        s1 = self._create_dummy_session("google.com", 100, [])
        s2 = self._create_dummy_session("cloudflare.com", 100, [])
        comp = self.comparator.compare(s2, s1)
        self.assertEqual(comp.overall_change_status, "NOT_COMPARABLE")
        self.assertIn("does not match", comp.summary)

    def test_16_missing_previous_session(self):
        res = SessionRepository.load_previous_session("nonexistent.target.xyz")
        self.assertIsNone(res)

    def test_17_zero_previous_latency(self):
        t1 = [TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.0, metrics={"duration_ms": 0})]
        t2 = [TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.05, metrics={"duration_ms": 50})]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 100, t2)
        comp = self.comparator.compare(s2, s1)

    def test_18_small_insignificant_latency_change(self):
        t1 = [TestResult(test_name="Ping Execution", status=TestStatus.PASS, duration=0.020, metrics={"rtt_ms": 20})]
        t2 = [TestResult(test_name="Ping Execution", status=TestStatus.PASS, duration=0.022, metrics={"rtt_ms": 22})]
        s1 = self._create_dummy_session("example.com", 100, t1)
        s2 = self._create_dummy_session("example.com", 100, t2)
        comp = self.comparator.compare(s2, s1)

    def test_19_multiple_simultaneous_degradations(self):
        t1 = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.045, metrics={"duration_ms": 45}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, duration=0.022, metrics={"rtt_ms": 22}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, duration=0.180, metrics={"total_time_ms": 180})
        ]
        t2 = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.180, metrics={"duration_ms": 180}),
            TestResult(test_name="TCP Connectivity", status=TestStatus.PASS, duration=0.091, metrics={"rtt_ms": 91}),
            TestResult(test_name="HTTP/HTTPS Endpoint Test", status=TestStatus.PASS, duration=0.640, metrics={"total_time_ms": 640})
        ]
        s1 = self._create_dummy_session("example.com", 94, t1)
        s2 = self._create_dummy_session("example.com", 72, t2)
        comp = self.comparator.compare(s2, s1)
        self.assertEqual(comp.overall_change_status, "DEGRADED")
        self.assertGreaterEqual(len(comp.metric_deltas), 3)

    def test_20_serialization_to_dict(self):
        s1 = self._create_dummy_session("example.com", 94, [])
        s2 = self._create_dummy_session("example.com", 72, [])
        comp = self.comparator.compare(s2, s1)
        d = comp.to_dict()
        self.assertEqual(d["current_health_score"], 72)
        self.assertEqual(d["previous_health_score"], 94)
        self.assertEqual(d["health_score_delta"], -22)
        self.assertIn("DEGRADED", d["health_direction"])
        # Ensure json serializable
        json_str = json.dumps(d)
        self.assertIn("DEGRADED", json_str)

if __name__ == "__main__":
    unittest.main()
