import unittest
from models.result_models import TargetInfo, TestStatus
from tests.tls_analyzer_test import TLSAnalyzerTest

class TestTLSAnalyzer(unittest.TestCase):
    def setUp(self):
        self.test = TLSAnalyzerTest(port=443)

    def test_execute_valid_tls_target(self):
        t_info = TargetInfo(raw_input="google.com", hostname="google.com", is_valid=True)
        res = self.test.execute(t_info)

        # If SSL succeeds or catches trust error due to local proxy, result must be structured
        self.assertIn(res.status, [TestStatus.PASS, TestStatus.WARNING, TestStatus.FAILED])
        self.assertEqual(res.metrics["revocation_check"], "NOT_CHECKED")
        if res.status == TestStatus.PASS:
            self.assertTrue(res.metrics["hostname_verified"])
            self.assertTrue(res.metrics["days_until_expiry"] > 0)
            self.assertTrue("T" in res.metrics["valid_to"]) # ISO-8601 UTC
        else:
            self.assertTrue(len(res.metrics["failure_reason"]) > 0)

    def test_extract_cert_details_parsing(self):
        sample_cert = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Example CA"),),),
            "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Dec 31 23:59:59 2026 GMT"
        }
        metrics = {}
        self.test._extract_cert_details(sample_cert, metrics)

        self.assertEqual(metrics["cert_subject"], "example.com")
        self.assertEqual(metrics["cert_issuer"], "Example CA")
        self.assertEqual(len(metrics["subject_alt_names"]), 2)
        self.assertEqual(metrics["valid_from"], "2026-01-01T00:00:00Z")
        self.assertEqual(metrics["valid_to"], "2026-12-31T23:59:59Z")

if __name__ == "__main__":
    unittest.main()
