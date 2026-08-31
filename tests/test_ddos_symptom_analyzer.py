import unittest
from models.result_models import TestResult, TestStatus, TargetInfo
from diagnostics.ddos_symptom_analyzer import DDoSSymptomTest

class TestDDoSSymptomAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = DDoSSymptomTest()

    def test_rate_limiting_symptom_mandatory_disclaimer(self):
        res_http = TestResult(
            test_name="HTTP/HTTPS Endpoint Test",
            status=TestStatus.FAILED,
            start_time="", end_time="", duration=0.1,
            summary="HTTP 429", metrics={"status_code": 429}
        )
        res = self.analyzer.analyze_symptoms([res_http])
        self.assertTrue(res.symptom_observed)
        self.assertTrue(res.rate_limiting_detected)
        self.assertIn("DDoS activity cannot be confirmed from client-side diagnostics", res.summary)

    def test_503_overload_symptom(self):
        res_http = TestResult(
            test_name="HTTP/HTTPS Endpoint Test",
            status=TestStatus.FAILED,
            start_time="", end_time="", duration=0.1,
            summary="HTTP 503", metrics={"status_code": 503}
        )
        res = self.analyzer.analyze_symptoms([res_http])
        self.assertTrue(res.symptom_observed)
        self.assertTrue(res.service_unreachable)

    def test_normal_telemetry_yields_no_symptom(self):
        res_ping = TestResult(
            test_name="Ping Execution",
            status=TestStatus.PASS,
            start_time="", end_time="", duration=0.1,
            summary="0% loss", metrics={"avg_latency_ms": 18.0}
        )
        res = self.analyzer.analyze_symptoms([res_ping])
        self.assertFalse(res.symptom_observed)

    def test_execute_against_loopback(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.analyzer.execute(t_info)
        self.assertEqual(res.status, TestStatus.PASS)
        self.assertIn("defensive_disclaimer", res.metrics)

if __name__ == "__main__":
    unittest.main()
