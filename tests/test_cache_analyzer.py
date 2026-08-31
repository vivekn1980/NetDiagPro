import unittest
from models.result_models import TargetInfo, TestStatus
from models.phase5_models import CacheStatus
from diagnostics.cache_analyzer import CacheAnalyzerTest

class TestCacheAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = CacheAnalyzerTest(enable_sampling=False)

    def test_cf_cache_status_hit(self):
        headers = {"cf-cache-status": "HIT", "cache-control": "max-age=3600"}
        res = self.analyzer._analyze_cache_headers(headers)
        self.assertEqual(res.status, CacheStatus.HIT)
        self.assertEqual(res.evidence_header, "cf-cache-status")

    def test_cf_cache_status_miss(self):
        headers = {"cf-cache-status": "MISS"}
        res = self.analyzer._analyze_cache_headers(headers)
        self.assertEqual(res.status, CacheStatus.MISS)

    def test_age_header_hit(self):
        headers = {"age": "120", "cache-control": "public, max-age=86400"}
        res = self.analyzer._analyze_cache_headers(headers)
        self.assertEqual(res.status, CacheStatus.HIT)
        self.assertEqual(res.age_seconds, 120)

    def test_absent_age_yields_unknown_never_forced_miss(self):
        headers = {"cache-control": "public, max-age=3600"}
        res = self.analyzer._analyze_cache_headers(headers)
        self.assertEqual(res.status, CacheStatus.UNKNOWN)

    def test_execute_against_loopback(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.analyzer.execute(t_info)
        self.assertEqual(res.status, TestStatus.PASS)
        self.assertIn("cache_status", res.metrics)

if __name__ == "__main__":
    unittest.main()
