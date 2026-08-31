import unittest
from models.result_models import TargetInfo, TestStatus
from tests.proxy_detector_test import ProxyDetectorTest

class TestProxyDetector(unittest.TestCase):
    def setUp(self):
        self.test = ProxyDetectorTest()

    def test_execute_proxy_detector(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.test.execute(t_info)

        self.assertEqual(res.status, TestStatus.PASS)
        self.assertIn("system_proxy_enabled", res.metrics)
        self.assertIn("active_adapters", res.metrics)

    def test_parse_vpn_adapter_evidence(self):
        sample_ipconfig = """
Ethernet adapter Ethernet 1:
   Media State . . . . . . . . . . . : Media disconnected

Ethernet adapter WireGuard Tunneling Interface:
   Connection-specific DNS Suffix  . :
   IPv4 Address. . . . . . . . . . . : 10.2.0.2

Unknown adapter TAP-Windows Adapter V9:
   Media State . . . . . . . . . . . : Media disconnected
        """
        metrics = {"active_adapters": [], "possible_vpn_adapters": []}
        self.test._parse_adapters(sample_ipconfig, metrics)

        self.assertEqual(len(metrics["active_adapters"]), 3)
        self.assertEqual(len(metrics["possible_vpn_adapters"]), 2)
        self.assertTrue(any("WireGuard" in a for a in metrics["possible_vpn_adapters"]))
        self.assertTrue(any("TAP-Windows" in a for a in metrics["possible_vpn_adapters"]))

if __name__ == "__main__":
    unittest.main()
