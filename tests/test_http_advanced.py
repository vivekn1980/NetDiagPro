import unittest
from models.result_models import TargetInfo, TestStatus
from tests.http_advanced_test import AdvancedHTTPTest

class TestAdvancedHTTP(unittest.TestCase):
    def setUp(self):
        self.test = AdvancedHTTPTest(use_ssl=True)

    def test_execute_valid_http_target(self):
        t_info = TargetInfo(raw_input="google.com", hostname="google.com", is_valid=True)
        res = self.test.execute(t_info)

        self.assertIn(res.status, [TestStatus.PASS, TestStatus.WARNING, TestStatus.FAILED])
        self.assertIn("response_headers", res.metrics)

    def test_cdn_header_detection(self):
        sample_headers = {
            "Server": "cloudflare",
            "cf-ray": "8ba123456789-DFW",
            "x-amz-cf-id": "abc123xyz"
        }
        indicators = []
        self.test._detect_cdn_indicators(sample_headers, indicators)

        self.assertEqual(len(indicators), 2)
        self.assertTrue(any("Cloudflare" in i for i in indicators))
        self.assertTrue(any("CloudFront" in i for i in indicators))

if __name__ == "__main__":
    unittest.main()
