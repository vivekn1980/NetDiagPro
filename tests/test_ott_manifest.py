import unittest
from models.result_models import TargetInfo, TestStatus
from diagnostics.ott_manifest_test import OTTManifestTest
from diagnostics.ott_segment_sampler import OTTSegmentSamplerTest

class TestOTTManifestAndSegmentSampler(unittest.TestCase):
    def setUp(self):
        self.ott_test = OTTManifestTest()

    def test_segment_sampler_disabled_by_default(self):
        sampler = OTTSegmentSamplerTest(enable_sampling=False)
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = sampler.execute(t_info, ["http://example.com/seg1.ts"])
        self.assertEqual(res.status, TestStatus.PASS)
        self.assertFalse(res.metrics["enabled"])
        self.assertEqual(res.metrics["samples_performed"], 0)

    def test_segment_sampler_max_3_segments_bound(self):
        sampler = OTTSegmentSamplerTest(enable_sampling=True, max_segments=10)
        self.assertEqual(sampler.max_segments, 3)

    def test_execute_manifest_against_loopback(self):
        t_info = TargetInfo(raw_input="127.0.0.1", hostname="127.0.0.1", is_valid=True)
        res = self.ott_test.execute(t_info)
        # Should fail cleanly because loopback 80 doesn't serve a manifest, but execution must not crash
        self.assertIn(res.status, [TestStatus.PASS, TestStatus.FAILED])

if __name__ == "__main__":
    unittest.main()
