import unittest
from models.result_models import TargetInfo, TestStatus
from tests.route_quality_test import RouteQualityTest

class TestRouteQuality(unittest.TestCase):
    def setUp(self):
        self.test = RouteQualityTest()

    def test_execute_loopback_route(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.test.execute(t_info)

        self.assertEqual(res.status, TestStatus.PASS)
        self.assertTrue(res.metrics["destination_reached"])
        self.assertTrue(res.metrics["total_hops"] > 0)
        self.assertEqual(res.metrics["hops_details"][0]["hop_response"], "RESPONDED")
        self.assertIsNone(res.metrics["hops_details"][0]["measured_packet_loss_percent"])

if __name__ == "__main__":
    unittest.main()
