import unittest
from models.result_models import TargetInfo, TestStatus
from tests.mtu_test import MTUTest

class TestMTU(unittest.TestCase):
    def setUp(self):
        self.test = MTUTest(min_payload=1450, max_payload=1472)

    def test_execute_loopback_mtu(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.test.execute(t_info)

        self.assertIn(res.status, [TestStatus.PASS, TestStatus.WARNING])
        self.assertTrue(res.metrics["ipv4_pmtu_bytes"] > 0)
        self.assertEqual(res.metrics["ip_icmp_header_bytes"], 28)
        self.assertEqual(res.metrics["ipv4_pmtu_bytes"], res.metrics["max_unfragmented_payload_bytes"] + 28)

if __name__ == "__main__":
    unittest.main()
