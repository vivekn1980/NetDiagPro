import unittest
from utils.target_validator import TargetValidator

class TestTargetValidator(unittest.TestCase):
    def test_valid_domains(self):
        info = TargetValidator.validate_and_normalize("google.com")
        self.assertTrue(info.is_valid)
        self.assertEqual(info.hostname, "google.com")
        self.assertIsNone(info.ip_version)

        info2 = TargetValidator.validate_and_normalize("sub.domain.co.uk")
        self.assertTrue(info2.is_valid)
        self.assertEqual(info2.hostname, "sub.domain.co.uk")

    def test_valid_ipv4(self):
        info = TargetValidator.validate_and_normalize("8.8.8.8")
        self.assertTrue(info.is_valid)
        self.assertEqual(info.hostname, "8.8.8.8")
        self.assertEqual(info.ip_version, 4)

    def test_valid_ipv6(self):
        info = TargetValidator.validate_and_normalize("::1")
        self.assertTrue(info.is_valid)
        self.assertEqual(info.hostname, "::1")
        self.assertEqual(info.ip_version, 6)

    def test_valid_urls(self):
        info = TargetValidator.validate_and_normalize("https://example.com/api/v1?test=true")
        self.assertTrue(info.is_valid)
        self.assertEqual(info.hostname, "example.com")
        self.assertEqual(info.scheme, "https")
        self.assertEqual(info.port, 443)
        self.assertEqual(info.path, "/api/v1?test=true")

        info_http = TargetValidator.validate_and_normalize("http://192.168.1.1:8080/dashboard")
        self.assertTrue(info_http.is_valid)
        self.assertEqual(info_http.hostname, "192.168.1.1")
        self.assertEqual(info_http.scheme, "http")
        self.assertEqual(info_http.port, 8080)

    def test_invalid_targets(self):
        invalid_inputs = ["", "   ", "ftp://invalid-scheme.com", "not a domain!", "http://"]
        for inv in invalid_inputs:
            info = TargetValidator.validate_and_normalize(inv)
            self.assertFalse(info.is_valid, f"Expected invalid for '{inv}'")
            self.assertTrue(len(info.error_message) > 0)

if __name__ == "__main__":
    unittest.main()
