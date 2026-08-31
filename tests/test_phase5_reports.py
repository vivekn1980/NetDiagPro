import unittest
import os
from models.result_models import TargetInfo, TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis, Severity, ConfidenceLevel, RootCauseCategory, Finding, Inference
from reports.report_data import ReportData, ReportMetadata
from reports.report_manager import ReportManager
from reports.html_report import HTMLReportGenerator

class TestPhase5Reports(unittest.TestCase):
    def setUp(self):
        self.meta = ReportMetadata(report_id="test-12345", generated_timestamp="2026-08-27 12:00:00")
        self.t_info = TargetInfo(raw_input="https://example.com/master.m3u8", hostname="example.com", is_valid=True)
        self.r_cdn = TestResult("CDN & Edge Detector", TestStatus.PASS, "", "", 0.1, summary="Cloudflare (POP: LHR)", metrics={"cdn_provider": "Cloudflare", "pop_identifier": "LHR"})
        self.r_ott = TestResult("OTT Manifest & DRM Diagnostics", TestStatus.PASS, "", "", 0.1, summary="HLS Master Playlist [DRM: Widevine]", metrics={"format": "HLS (.m3u8)", "has_drm": True, "drm_systems": ["Widevine"]})

        self.analysis = DiagnosticAnalysis(
            overall_status="HEALTHY",
            health_score=95,
            primary_finding=None,
            findings=[],
            observations=[],
            inferences=[],
            recommendations=[],
            root_cause_categories=[RootCauseCategory.UNKNOWN],
            confidence=ConfidenceLevel.HIGH,
            analyzed_tests_count=2,
            timestamp="2026-08-27 12:00:00",
            sub_scores={"network_health_score": 100, "cdn_delivery_score": 95, "ott_manifest_score": 100, "security_status": "NORMAL"}
        )

    def test_html_report_rendering(self):
        rep_data = ReportData(
            metadata=self.meta,
            target={"raw_input": "https://example.com/master.m3u8", "hostname": "example.com", "port": 443},
            analysis={
                "health_score": 95,
                "overall_status": "HEALTHY",
                "confidence": "HIGH",
                "sub_scores": {"network_health_score": 100, "cdn_delivery_score": 95, "ott_manifest_score": 100, "security_status": "NORMAL"}
            },
            test_results=[self.r_cdn.to_dict(), self.r_ott.to_dict()]
        )
        html_out = HTMLReportGenerator.generate(rep_data)
        self.assertIn("Cloudflare", html_out)
        self.assertIn("Overall Network Health", html_out)
        self.assertIn("CDN Delivery", html_out)

    def test_generate_all_reports_phase5(self):
        status_map = ReportManager.generate_all_reports(
            target_info=self.t_info,
            analysis=self.analysis,
            results=[self.r_cdn, self.r_ott],
            include_sensitive_data=False
        )
        self.assertTrue(status_map["html"][0])
        self.assertTrue(status_map["pdf"][0])
        self.assertTrue(status_map["json"][0])

if __name__ == "__main__":
    unittest.main()
