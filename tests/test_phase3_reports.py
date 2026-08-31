import os
import shutil
import tempfile
import unittest
from models.result_models import TestResult, TestStatus, TargetInfo
from models.analysis_models import DiagnosticAnalysis, Finding, Severity, RootCauseCategory, RulePriority, ConfidenceLevel, Inference
from reports.report_data import ReportData, ReportMetadata
from reports.utils.filename_sanitizer import FilenameSanitizer
from reports.utils.redaction import SensitiveDataRedactor
from reports.html_report import HTMLReportGenerator
from reports.pdf_report import PDFReportGenerator
from reports.json_report import JSONReportGenerator
from reports.report_manager import ReportManager

class TestPhase3Reports(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.target_info = TargetInfo(
            raw_input="https://example.com:8443/api",
            hostname="example.com",
            scheme="https",
            port=8443,
            path="/api",
            is_valid=True
        )
        self.results = [
            TestResult(test_name="DNS Resolution", status=TestStatus.PASS, duration=0.15, summary="Resolved 142.250.190.46", metrics={"resolved_ips": ["142.250.190.46"]}),
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, duration=3.10, summary="0% loss, 15ms avg", metrics={"packet_loss_pct": 0.0, "avg_latency_ms": 15}),
            TestResult(test_name="Local Network Configuration", status=TestStatus.PASS, duration=0.25, summary="Active adapter", raw_output="Host Name . . . : DESKTOP-TEST\nEthernet adapter:\nPhysical Address: 00-11-22-33-44-55\nIPv4 Address: 192.168.1.100", metrics={"adapters": [{"mac_address": "00-11-22-33-44-55", "ipv4": ["192.168.1.100"]}]})
        ]
        self.analysis = DiagnosticAnalysis(
            overall_status="HEALTHY",
            health_score=100,
            primary_finding=None,
            findings=[],
            observations=[],
            inferences=[],
            recommendations=[],
            root_cause_categories=[RootCauseCategory.UNKNOWN],
            confidence=ConfidenceLevel.HIGH,
            analyzed_tests_count=3,
            timestamp="2026-08-27 16:30:00"
        )

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_filename_sanitation_and_security(self):
        # Path traversal and invalid character attempt
        bad_target = "../../CON:8443/api?query=val*<script>"
        safe_name = FilenameSanitizer.sanitize_filename(bad_target, "2026-08-27 16:30:00", "html")
        
        self.assertNotIn("..", safe_name)
        self.assertNotIn(":", safe_name)
        self.assertNotIn("*", safe_name)
        self.assertNotIn("<", safe_name)
        self.assertTrue(safe_name.endswith(".html"))

        # Verify safe path resolution inside base directory
        safe_path = FilenameSanitizer.get_safe_filepath(self.temp_dir, safe_name)
        self.assertTrue(safe_path.startswith(os.path.abspath(self.temp_dir)))

    def test_sensitive_data_redaction(self):
        raw_text = "Host Name . . . : DESKTOP-MYPC\nPhysical Address: 00-11-22-33-44-55\nIPv4 Address: 192.168.1.150\nTarget IP: 8.8.8.8"
        redacted = SensitiveDataRedactor.redact_text(raw_text, public_target_host="8.8.8.8")

        self.assertIn("[REDACTED_HOST]", redacted)
        self.assertIn("XX-XX-XX-XX-XX-XX", redacted)
        self.assertIn("192.168.X.X", redacted)
        # Public target host 8.8.8.8 must be preserved!
        self.assertIn("8.8.8.8", redacted)

    def test_html_security_and_escaping(self):
        # Malicious payload in raw output
        malicious_results = [
            TestResult(test_name="Ping Execution", status=TestStatus.PASS, command="ping <script>alert(1)</script>", raw_output="<iframe src='evil.com'></iframe>", summary="<b onclick=alert(1)>Test</b>")
        ]
        meta = ReportMetadata(report_id="TEST-123", generated_timestamp="2026-08-27 16:30:00")
        rep_data = ReportData(metadata=meta, target={"raw_input": "<script>"}, analysis=self.analysis.__dict__, test_results=[r.to_dict() for r in malicious_results])

        html_out = HTMLReportGenerator.generate(rep_data)
        
        self.assertNotIn("<script>", html_out)
        self.assertNotIn("<iframe", html_out)
        self.assertIn("&lt;script&gt;", html_out)
        self.assertIn("&lt;iframe", html_out)

    def test_pdf_generation_valid_header(self):
        meta = ReportMetadata(report_id="TEST-PDF-123", generated_timestamp="2026-08-27 16:30:00")
        rep_data = ReportData(metadata=meta, target=self.target_info.__dict__, analysis=self.analysis.__dict__, test_results=[r.to_dict() for r in self.results])

        pdf_path = os.path.join(self.temp_dir, "test_report.pdf")
        PDFReportGenerator.generate(rep_data, pdf_path)

        self.assertTrue(os.path.exists(pdf_path))
        self.assertTrue(os.path.getsize(pdf_path) > 1000)

        # Verify valid PDF binary header magic bytes (%PDF)
        with open(pdf_path, "rb") as f:
            header = f.read(5)
            self.assertEqual(header, b"%PDF-")

    def test_json_report_generation(self):
        meta = ReportMetadata(report_id="TEST-JSON-123", generated_timestamp="2026-08-27 16:30:00")
        rep_data = ReportData(metadata=meta, target=self.target_info.__dict__, analysis=self.analysis.__dict__, test_results=[r.to_dict() for r in self.results])

        json_str = JSONReportGenerator.generate(rep_data)
        self.assertIn("report_schema_version", json_str)
        self.assertIn("1.0", json_str)
        self.assertIn("TEST-JSON-123", json_str)

    def test_report_manager_format_isolation(self):
        output_status = ReportManager.generate_all_reports(
            target_info=self.target_info,
            analysis=self.analysis,
            results=self.results,
            include_sensitive_data=False,
            output_dir=self.temp_dir
        )

        self.assertTrue(output_status["html"][0])
        self.assertTrue(output_status["json"][0])
        self.assertTrue(output_status["pdf"][0])

        self.assertTrue(os.path.exists(output_status["html"][1]))
        self.assertTrue(os.path.exists(output_status["json"][1]))
        self.assertTrue(os.path.exists(output_status["pdf"][1]))

if __name__ == "__main__":
    unittest.main()
