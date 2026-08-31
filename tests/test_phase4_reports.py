import unittest
import os
import tempfile
from models.result_models import TargetInfo, TestResult, TestStatus
from analyzers.result_analyzer import ResultAnalyzer
from reports.report_manager import ReportManager

class TestPhase4Reports(unittest.TestCase):
    def setUp(self):
        self.analyzer = ResultAnalyzer()

    def test_report_generation_with_phase4_results(self):
        t_info = TargetInfo(raw_input="google.com", hostname="google.com", is_valid=True)

        res1 = TestResult(
            test_name="TLS / SSL Security Diagnostics",
            status=TestStatus.PASS,
            start_time="", end_time="", duration=0.2,
            summary="TLS 1.3 verified",
            metrics={"cert_subject": "google.com", "days_until_expiry": 60}
        )
        res2 = TestResult(
            test_name="Path MTU & Fragmentation Diagnostics",
            status=TestStatus.PASS,
            start_time="", end_time="", duration=0.5,
            summary="IPv4 PMTU = 1500 bytes",
            metrics={"ipv4_pmtu_bytes": 1500}
        )

        analysis = self.analyzer.analyze([res1, res2])

        with tempfile.TemporaryDirectory() as tmp_dir:
            status_map = ReportManager.generate_all_reports(
                target_info=t_info,
                analysis=analysis,
                results=[res1, res2],
                output_dir=tmp_dir
            )

            self.assertTrue(status_map["html"][0])
            self.assertTrue(status_map["json"][0])
            self.assertTrue(status_map["pdf"][0])

            html_path = status_map["html"][1]
            pdf_path = status_map["pdf"][1]

            self.assertTrue(os.path.exists(html_path))
            self.assertTrue(os.path.exists(pdf_path))

if __name__ == "__main__":
    unittest.main()
