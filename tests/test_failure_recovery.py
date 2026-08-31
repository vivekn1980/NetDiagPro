import os
import shutil
import unittest
import tempfile
import stat
from dataclasses import asdict

from models.result_models import TargetInfo, TestResult, TestStatus

from models.analysis_models import DiagnosticAnalysis
from models.case_models import IncidentCase
from models.knowledge_models import KnowledgePattern
from engine.session_repository import SessionRepository
from engine.case_repository import CaseRepository
from engine.knowledge_repository import KnowledgeRepository
from reports.report_data import ReportData, ReportMetadata
from reports.html_report import HTMLReportGenerator
from reports.pdf_report import PDFReportGenerator
from reports.json_report import JSONReportGenerator
from utils.target_validator import TargetValidator

class TestFailureRecovery(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        if os.path.exists(self.temp_dir):
            os.chmod(self.temp_dir, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_01_corrupted_session_json(self):
        SessionRepository._SESSIONS_DIR = self.temp_dir
        fpath = os.path.join(self.temp_dir, "session_corrupt.json")
        with open(fpath, "w") as f:
            f.write("{invalid_json_data_truncated...")
        sessions = SessionRepository.list_sessions()
        self.assertEqual(len(sessions), 0)
        SessionRepository._SESSIONS_DIR = None

    def test_02_corrupted_case_json(self):
        repo = CaseRepository(storage_dir=self.temp_dir)
        fpath = os.path.join(self.temp_dir, "case_corrupt.json")
        with open(fpath, "w") as f:
            f.write("Corrupted content")
        c = repo.load_case("corrupt")
        self.assertIsNone(c)

    def test_03_corrupted_knowledge_json(self):
        repo = KnowledgeRepository(storage_dir=self.temp_dir)
        fpath = os.path.join(self.temp_dir, "pattern_corrupt.json")
        with open(fpath, "w") as f:
            f.write("Broken JSON string")
        pat = repo.load_pattern("corrupt")
        self.assertIsNone(pat)

    def test_04_target_validator_invalid_targets(self):
        inv1 = TargetValidator.validate_and_normalize("")
        self.assertFalse(inv1.is_valid)

        inv2 = TargetValidator.validate_and_normalize("ftp://example.com")
        self.assertFalse(inv2.is_valid)
        self.assertIn("Unsupported URL scheme", inv2.error_message)

        inv3 = TargetValidator.validate_and_normalize("http://example.com:999999")
        self.assertFalse(inv3.is_valid)

    def test_05_html_report_generator_empty_data(self):
        rd = ReportData(
            target=asdict(TargetInfo(raw_input="invalid")),
            analysis=asdict(DiagnosticAnalysis("HEALTHY", 100, "All healthy", [], [], [], [], [], "HIGH", 0, "2026-08-29")),
            test_results=[],
            metadata=ReportMetadata()
        )
        html_out = HTMLReportGenerator.generate(rd)
        self.assertIn("NetDiagPro Diagnostic Report", html_out)


    def test_06_pdf_report_generator_handles_gracefully(self):
        rd = ReportData(
            target=asdict(TargetInfo(raw_input="test.com")),
            analysis=asdict(DiagnosticAnalysis("HEALTHY", 100, "All healthy", [], [], [], [], [], "HIGH", 0, "2026-08-29")),
            test_results=[],
            metadata=ReportMetadata()
        )
        pdf_path = os.path.join(self.temp_dir, "test.pdf")
        PDFReportGenerator.generate(rd, pdf_path)
        self.assertTrue(os.path.exists(pdf_path))
        with open(pdf_path, "rb") as f:
            header = f.read(5)
        self.assertEqual(header, b"%PDF-")

    def test_07_json_report_generator_valid_output(self):
        rd = ReportData(
            target=asdict(TargetInfo(raw_input="test.com")),
            analysis=asdict(DiagnosticAnalysis("HEALTHY", 100, "All healthy", [], [], [], [], [], "HIGH", 0, "2026-08-29")),
            test_results=[],
            metadata=ReportMetadata()
        )
        json_out = JSONReportGenerator.generate(rd)
        self.assertIn("report_schema_version", json_out)





if __name__ == "__main__":
    unittest.main()
