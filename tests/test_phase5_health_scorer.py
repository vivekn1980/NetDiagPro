import unittest
from models.result_models import TestResult, TestStatus
from analyzers.health_scorer import HealthScorer

class TestPhase5HealthScorer(unittest.TestCase):
    def test_calculate_sub_scores(self):
        r_ping = TestResult(
            test_name="Ping Execution",
            status=TestStatus.PASS,
            duration=0.1,
            summary="0% loss",
            metrics={"packet_loss_pct": 0.0, "packets_received": 4}
        )
        r_cache = TestResult(
            test_name="CDN Cache Diagnostics",
            status=TestStatus.PASS,
            duration=0.1,
            summary="MISS",
            metrics={"cache_status": "CACHE_MISS"}
        )
        r_waf = TestResult(
            test_name="WAF & Rate Limit Diagnostics",
            status=TestStatus.WARNING,
            duration=0.1,
            summary="429",
            metrics={"waf_classification": "RATE_LIMIT_INDICATOR"}
        )

        sub = HealthScorer.calculate_sub_scores([r_ping, r_cache, r_waf])
        self.assertEqual(sub["network_health_score"], 100)
        self.assertEqual(sub["cdn_delivery_score"], 85)
        self.assertEqual(sub["security_status"], "RATE_LIMITED")

if __name__ == "__main__":
    unittest.main()
