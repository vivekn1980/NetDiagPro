import unittest
from models.result_models import TargetInfo, TestStatus
from models.phase5_models import WAFClassification
from diagnostics.waf_detector import WAFDetectorTest

class TestWAFDetector(unittest.TestCase):
    def setUp(self):
        self.detector = WAFDetectorTest()

    def test_challenge_indicator_body(self):
        body = "<html><title>Just a moment...</title><body>cf-challenge</body></html>"
        res = self.detector._analyze_waf_signatures(403, {"server": "cloudflare"}, body)
        self.assertEqual(res.classification, WAFClassification.CHALLENGE_INDICATOR)

    def test_rate_limit_429(self):
        res = self.detector._analyze_waf_signatures(429, {"retry-after": "60"}, "")
        self.assertEqual(res.classification, WAFClassification.RATE_LIMIT_INDICATOR)

    def test_403_without_waf_headers_yields_access_block_not_waf(self):
        res = self.detector._analyze_waf_signatures(403, {"server": "apache"}, "<html>Forbidden</html>")
        self.assertEqual(res.classification, WAFClassification.ACCESS_BLOCK_INDICATOR)
        self.assertNotEqual(res.classification, WAFClassification.WAF_INDICATOR)

    def test_403_with_waf_server_header_yields_waf(self):
        res = self.detector._analyze_waf_signatures(403, {"server": "cloudflare"}, "<html>Forbidden</html>")
        self.assertEqual(res.classification, WAFClassification.WAF_INDICATOR)

    def test_200_normal_yields_unknown(self):
        res = self.detector._analyze_waf_signatures(200, {"server": "nginx"}, "<html>OK</html>")
        self.assertEqual(res.classification, WAFClassification.UNKNOWN)

    def test_execute_against_loopback(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.detector.execute(t_info)
        self.assertEqual(res.status, TestStatus.PASS)
        self.assertIn("waf_classification", res.metrics)

if __name__ == "__main__":
    unittest.main()
