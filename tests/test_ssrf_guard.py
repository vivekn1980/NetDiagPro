import unittest
from utils.ssrf_guard import SSRFGuard

class TestSSRFGuard(unittest.TestCase):
    def test_private_ip_detection(self):
        self.assertTrue(SSRFGuard.is_ip_private("127.0.0.1"))
        self.assertTrue(SSRFGuard.is_ip_private("10.0.0.1"))
        self.assertTrue(SSRFGuard.is_ip_private("192.168.1.1"))
        self.assertTrue(SSRFGuard.is_ip_private("::1"))
        self.assertFalse(SSRFGuard.is_ip_private("8.8.8.8"))
        self.assertFalse(SSRFGuard.is_ip_private("1.1.1.1"))

    def test_validate_url_ssrf(self):
        valid, msg = SSRFGuard.validate_url("https://google.com")
        self.assertTrue(valid)

        valid_local, msg_local = SSRFGuard.validate_url("http://127.0.0.1:8080", allow_local_explicit=True)
        self.assertTrue(valid_local)

        invalid_scheme, _ = SSRFGuard.validate_url("ftp://example.com")
        self.assertFalse(invalid_scheme)

if __name__ == "__main__":
    unittest.main()
