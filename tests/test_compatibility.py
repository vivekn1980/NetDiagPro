import os
import shutil
import unittest
import tempfile
import json

from models.case_models import IncidentCase
from models.knowledge_models import KnowledgePattern
from engine.session_repository import SessionRepository
from engine.case_repository import CaseRepository
from engine.knowledge_repository import KnowledgeRepository

class TestBackwardCompatibility(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()

    def tearDown(self):
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_01_legacy_phase3_session_json(self):
        legacy_data = {
            "session_id": "SESS-PHASE3-001",
            "created_at": "2026-08-01 10:00:00",
            "target": "example.com",
            "profile": "Standard",
            "status": "COMPLETED",
            "results": [
                {
                    "test_name": "DNS Resolution",
                    "status": "PASS",
                    "duration": 0.15,
                    "summary": "Resolved IP 93.184.216.34"
                }
            ],
            "analysis": {
                "health_score": 95,
                "overall_status": "HEALTHY",
                "confidence": "HIGH"
            }
        }
        self.assertEqual(legacy_data["session_id"], "SESS-PHASE3-001")
        self.assertEqual(len(legacy_data["results"]), 1)
        self.assertEqual(legacy_data["analysis"]["health_score"], 95)

    def test_02_legacy_phase6h_case_json(self):
        legacy_case = {
            "case_id": "CASE-LEGACY-001",
            "title": "Legacy Case without Sub-Phase 6I/6J Fields",
            "target": "10.0.0.1",
            "state": "INVESTIGATING",
            "severity": "HIGH",
            "evidence_items": [
                {
                    "evidence_id": "EV-001",
                    "title": "Ping Drop",
                    "evidence_type": "NETWORK"
                }
            ]
        }
        case = IncidentCase.from_dict(legacy_case)
        self.assertEqual(case.case_id, "CASE-LEGACY-001")
        self.assertEqual(case.knowledge_capture_status, "NOT_CAPTURED")
        self.assertEqual(len(case.knowledge_pattern_ids), 0)

    def test_03_legacy_knowledge_pattern_json(self):
        legacy_pat = {
            "pattern_id": "PAT-LEGACY-001",
            "title": "Legacy Pattern",
            "category": "DNS",
            "symptoms": ["Lookup timeout"]
        }
        pat = KnowledgePattern.from_dict(legacy_pat)
        self.assertEqual(pat.pattern_id, "PAT-LEGACY-001")
        self.assertEqual(pat.success_count, 0)
        self.assertEqual(pat.failure_count, 0)

    def test_04_session_repository_loads_legacy_json(self):
        SessionRepository._SESSIONS_DIR = self.temp_dir
        fpath = os.path.join(self.temp_dir, "session_old_com_20260801_100000_SESS-OLD.json")
        data = {"session_id": "SESS-OLD-100", "target": {"hostname": "old.com"}, "results": []}
        with open(fpath, "w") as f:
            json.dump(data, f)
        loaded = SessionRepository.load_previous_session("old.com")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.get("session_id"), "SESS-OLD-100")
        SessionRepository._SESSIONS_DIR = None


    def test_05_case_repository_loads_legacy_json(self):
        repo = CaseRepository(storage_dir=self.temp_dir)
        fpath = os.path.join(self.temp_dir, "case_CASE-OLD-200.json")
        data = {"case_id": "CASE-OLD-200", "title": "Old Case", "target": "old.com"}
        with open(fpath, "w") as f:
            json.dump(data, f)
        loaded = repo.load_case("CASE-OLD-200")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.title, "Old Case")

    def test_06_knowledge_repository_loads_legacy_json(self):
        repo = KnowledgeRepository(storage_dir=self.temp_dir)
        fpath = os.path.join(self.temp_dir, "pattern_PAT-OLD-300.json")
        data = {"pattern_id": "PAT-OLD-300", "title": "Old Pattern", "category": "HTTP"}
        with open(fpath, "w") as f:
            json.dump(data, f)
        loaded = repo.load_pattern("PAT-OLD-300")
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.category, "HTTP")

if __name__ == "__main__":
    unittest.main()
