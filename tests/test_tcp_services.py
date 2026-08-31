import unittest
from models.result_models import TargetInfo, TestStatus
from tests.tcp_services_test import TCPServicesTest

class TestTCPServices(unittest.TestCase):
    def setUp(self):
        # Custom test using loopback to test open/refused classifications quickly
        self.test = TCPServicesTest(ports=[(135, "RPC-EPMAP"), (8443, "HTTPS-Alt-Unused")])

    def test_execute_tcp_services(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.test.execute(t_info)

        self.assertIn(res.status, [TestStatus.PASS, TestStatus.WARNING])
        self.assertIn("port_details", res.metrics)
        self.assertEqual(len(res.metrics["port_details"]), 2)

if __name__ == "__main__":
    unittest.main()
