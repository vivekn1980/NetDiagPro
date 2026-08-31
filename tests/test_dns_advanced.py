import unittest
from models.result_models import TargetInfo, TestStatus
from tests.dns_advanced_test import AdvancedDNSTest

class TestAdvancedDNS(unittest.TestCase):
    def setUp(self):
        self.test = AdvancedDNSTest()

    def test_parse_nslookup_records(self):
        records = {
            "A": [], "AAAA": [], "CNAME": [], "NS": [], "MX": [], "TXT": [], "SOA": None, "cname_chain": []
        }
        sample_nslookup_output = """
Server:  UnKnown
Address:  192.168.1.1

example.com
        primary name server = ns1.example.com
        responsible mail addr = hostmaster.example.com
        canonical name = origin.example.com
        nameserver = ns1.example.com
        nameserver = ns2.example.com
        mail exchanger = mail.example.com, preference = 10
        text = "v=spf1 include:_spf.google.com ~all"
Address:  93.184.216.34
Address:  2606:2800:220:1:248:1893:25c8:1946
        """

        self.test._parse_nslookup_type("ALL", sample_nslookup_output, records)

        self.assertIn("93.184.216.34", records["A"])
        self.assertIn("2606:2800:220:1:248:1893:25c8:1946", records["AAAA"])
        self.assertIn("origin.example.com", records["CNAME"])
        self.assertIn("ns1.example.com", records["NS"])
        self.assertEqual(len(records["MX"]), 1)
        self.assertEqual(records["MX"][0]["host"], "mail.example.com")
        self.assertEqual(records["MX"][0]["preference"], 10)
        self.assertIn("v=spf1 include:_spf.google.com ~all", records["TXT"])
        self.assertIsNotNone(records["SOA"])
        self.assertEqual(records["SOA"]["primary_ns"], "ns1.example.com")

    def test_execute_valid_target(self):
        t_info = TargetInfo(raw_input="google.com", hostname="google.com", is_valid=True)
        res = self.test.execute(t_info)

        self.assertEqual(res.status, TestStatus.PASS)
        self.assertTrue(len(res.metrics["A"]) > 0)

if __name__ == "__main__":
    unittest.main()
