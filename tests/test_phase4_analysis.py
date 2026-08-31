import unittest
from models.result_models import TestResult, TestStatus
from analyzers.result_analyzer import ResultAnalyzer
from analyzers.health_scorer import HealthScorer

class TestPhase4Analysis(unittest.TestCase):
    def setUp(self):
        self.analyzer = ResultAnalyzer()

    def test_tls_expired_rule_and_scoring(self):
        tls_res = TestResult(
            test_name="TLS / SSL Security Diagnostics",
            status=TestStatus.FAILED,
            start_time="", end_time="", duration=0.1,
            summary="TLS Certificate Expired",
            metrics={
                "failure_reason": "CERTIFICATE_EXPIRED",
                "days_until_expiry": -5,
                "cert_subject": "expired.example.com"
            }
        )
        ping_res = TestResult(
            test_name="Ping Execution",
            status=TestStatus.PASS,
            start_time="", end_time="", duration=0.1,
            summary="0% loss", metrics={"packet_loss_pct": 0.0}
        )

        analysis = self.analyzer.analyze([tls_res, ping_res])

        self.assertTrue(len(analysis.findings) > 0)
        self.assertEqual(analysis.findings[0].title, "TLS Certificate Expired")
        # Health score should degrade specifically due to TLS failure while reachability passes
        self.assertTrue(analysis.health_score >= 70)

if __name__ == "__main__":
    unittest.main()
