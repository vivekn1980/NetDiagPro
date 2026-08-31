import os
import shutil
import unittest
import tempfile
import datetime

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis, ConfidenceLevel
from models.delta_models import SessionComparison, MetricDelta, DeltaDirection, DeltaSeverity
from models.incident_models import IncidentAssessment, IncidentCategory
from models.root_cause_models import RootCauseIntelligence
from models.investigation_models import InvestigationState
from models.evidence_models import EvidenceItem, EvidenceType
from models.audit_models import AuditEvent, AuditEventType
from models.case_models import IncidentCase
from engine.case_repository import CaseRepository
from analyzers.case_evidence_engine import CaseEvidenceExtractionEngine
from reports.case_report import CaseReportGenerator

class TestCaseManagement(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.repo = CaseRepository(storage_dir=self.temp_dir)

    def tearDown(self):
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    # 1-5: Case Model Tests
    def test_01_case_uuid_and_defaults(self):
        case = IncidentCase(title="Outage Case", target="example.com")
        self.assertIsNotNone(case.case_id)
        self.assertEqual(case.title, "Outage Case")
        self.assertEqual(case.state, InvestigationState.NEW)

    def test_02_case_serialization(self):
        case = IncidentCase(title="Web Outage", target="192.168.1.1")
        d = case.to_dict(redact_sensitive=False)
        self.assertEqual(d["target"], "192.168.1.1")

    def test_03_case_deserialization(self):
        case = IncidentCase(title="DNS Outage", target="8.8.8.8")
        d = case.to_dict()
        loaded = IncidentCase.from_dict(d)
        self.assertEqual(loaded.case_id, case.case_id)
        self.assertEqual(loaded.title, "DNS Outage")

    def test_04_case_redaction(self):
        case = IncidentCase(title="Private IP Case", target="192.168.1.100", description="IP 10.0.0.5 failed")
        d = case.to_dict(redact_sensitive=True)
        self.assertIn("192.168.X.X", d["target"])
        self.assertIn("10.0.X.X", d["description"])

    def test_05_case_lifecycle_state(self):
        case = IncidentCase()
        case.state = InvestigationState.INVESTIGATING
        self.assertEqual(case.state, InvestigationState.INVESTIGATING)

    # 6-10: Evidence Tests
    def test_06_evidence_item_creation(self):
        ev = EvidenceItem(title="DNS Fail", description="Lookup failed", evidence_type=EvidenceType.DNS)
        self.assertIsNotNone(ev.evidence_id)
        self.assertEqual(ev.evidence_type, EvidenceType.DNS)

    def test_07_evidence_serialization(self):
        ev = EvidenceItem(title="TLS Cert Expiry", evidence_type=EvidenceType.TLS)
        d = ev.to_dict()
        self.assertEqual(d["evidence_type"], "TLS")

    def test_08_evidence_deserialization(self):
        ev = EvidenceItem(title="WAF Block", evidence_type=EvidenceType.WAF)
        d = ev.to_dict()
        loaded = EvidenceItem.from_dict(d)
        self.assertEqual(loaded.evidence_type, EvidenceType.WAF)

    def test_09_evidence_redaction(self):
        ev = EvidenceItem(title="Client IP 192.168.1.5", description="Internal host 10.0.0.1", is_sensitive=True)
        d = ev.to_dict(redact_sensitive=True)
        self.assertIn("192.168.X.X", d["title"])
        self.assertIn("10.0.X.X", d["description"])

    def test_10_evidence_source_attribution(self):
        ev = EvidenceItem(title="CDN Node", source="Edge PoP Analyzer")
        self.assertEqual(ev.source, "Edge PoP Analyzer")

    # 11-15: Audit Tests
    def test_11_audit_event_creation(self):
        ae = AuditEvent(event_type=AuditEventType.CASE_CREATED, message="Case initialized.")
        self.assertIsNotNone(ae.event_id)
        self.assertEqual(ae.event_type, AuditEventType.CASE_CREATED)

    def test_12_audit_chronological_ordering(self):
        case = IncidentCase()
        case.add_audit_event(AuditEventType.CASE_CREATED, "Event 1")
        case.add_audit_event(AuditEventType.EVIDENCE_ADDED, "Event 2")
        self.assertEqual(len(case.audit_events), 2)
        self.assertEqual(case.audit_events[0].message, "Event 1")
        self.assertEqual(case.audit_events[1].message, "Event 2")

    def test_13_audit_append_only_behavior(self):
        case = IncidentCase()
        case.add_audit_event(AuditEventType.INVESTIGATION_STARTED, "Started")
        self.assertEqual(case.audit_events[0].event_type, AuditEventType.INVESTIGATION_STARTED)

    def test_14_audit_serialization(self):
        ae = AuditEvent(event_type=AuditEventType.CASE_VERIFIED, message="Verified successfully")
        d = ae.to_dict()
        self.assertEqual(d["event_type"], "CASE_VERIFIED")

    def test_15_audit_deserialization(self):
        ae = AuditEvent(event_type=AuditEventType.CASE_CLOSED, message="Closed")
        d = ae.to_dict()
        loaded = AuditEvent.from_dict(d)
        self.assertEqual(loaded.event_type, AuditEventType.CASE_CLOSED)

    # 16-23: Repository Persistence Tests
    def test_16_repo_create_case(self):
        c = self.repo.create_case(title="API Outage", target="api.example.com")
        self.assertTrue(os.path.exists(self.repo._get_case_filepath(c.case_id)))

    def test_17_repo_save_and_load(self):
        c = self.repo.create_case(title="Database Latency", target="db.internal")
        loaded = self.repo.load_case(c.case_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.title, "Database Latency")

    def test_18_repo_list_cases(self):
        self.repo.create_case(title="Case 1", target="site1.com")
        self.repo.create_case(title="Case 2", target="site2.com")
        c_list = self.repo.list_cases()
        self.assertEqual(len(c_list), 2)

    def test_19_repo_delete_case(self):
        c = self.repo.create_case(title="Temp Case")
        self.assertTrue(self.repo.delete_case(c.case_id))
        self.assertIsNone(self.repo.load_case(c.case_id))

    def test_20_repo_corrupted_json(self):
        c = self.repo.create_case(title="Corrupt Test")
        filepath = self.repo._get_case_filepath(c.case_id)
        with open(filepath, "w") as f:
            f.write("{invalid_json_corrupted...")
        loaded = self.repo.load_case(c.case_id)
        self.assertIsNone(loaded)

    def test_21_repo_missing_directory(self):
        custom_dir = os.path.join(self.temp_dir, "non_existent_subdir")
        repo = CaseRepository(storage_dir=custom_dir)
        c = repo.create_case(title="Subdir Case")
        self.assertTrue(os.path.exists(custom_dir))
        self.assertIsNotNone(repo.load_case(c.case_id))

    def test_22_repo_atomic_save(self):
        c = self.repo.create_case(title="Atomic Case")
        res = self.repo.save_case(c)
        self.assertTrue(res)

    def test_23_repo_attach_session(self):
        c = self.repo.create_case(title="Session Case")
        self.repo.attach_session(c, "SESS-12345")
        loaded = self.repo.load_case(c.case_id)
        self.assertEqual(loaded.session_id, "SESS-12345")

    # 24-30: Evidence Extraction Engine Tests
    def test_24_evidence_dns_extraction(self):
        results = [TestResult("DNS Resolution", TestStatus.FAILED, summary="DNS Lookup Timeout")]
        evs = CaseEvidenceExtractionEngine.extract_case_evidence("CASE-1", results)
        dns_evs = [e for e in evs if e.evidence_type == EvidenceType.DNS]
        self.assertGreater(len(dns_evs), 0)

    def test_25_evidence_http_extraction(self):
        results = [TestResult("HTTP Endpoint Test", TestStatus.FAILED, summary="HTTP 503 Service Unavailable")]
        evs = CaseEvidenceExtractionEngine.extract_case_evidence("CASE-2", results)
        http_evs = [e for e in evs if e.evidence_type == EvidenceType.HTTP]
        self.assertGreater(len(http_evs), 0)

    def test_26_evidence_tls_extraction(self):
        results = [TestResult("TLS Security Diagnostics", TestStatus.WARNING, summary="Cert expires in 3 days")]
        evs = CaseEvidenceExtractionEngine.extract_case_evidence("CASE-3", results)
        tls_evs = [e for e in evs if e.evidence_type == EvidenceType.TLS]
        self.assertGreater(len(tls_evs), 0)

    def test_27_evidence_cdn_extraction(self):
        results = [TestResult("CDN Edge Detector", TestStatus.WARNING, summary="CDN Cache Miss")]
        evs = CaseEvidenceExtractionEngine.extract_case_evidence("CASE-4", results)
        cdn_evs = [e for e in evs if e.evidence_type == EvidenceType.CDN]
        self.assertGreater(len(cdn_evs), 0)

    def test_28_evidence_waf_extraction(self):
        results = [TestResult("WAF & Rate Limit Diagnostics", TestStatus.FAILED, summary="WAF 403 Security Block")]
        evs = CaseEvidenceExtractionEngine.extract_case_evidence("CASE-5", results)
        waf_evs = [e for e in evs if e.evidence_type == EvidenceType.WAF]
        self.assertGreater(len(waf_evs), 0)

    def test_29_evidence_ott_extraction(self):
        results = [TestResult("OTT HLS/DASH Manifest Test", TestStatus.FAILED, summary="HLS Manifest Syntax Error")]
        evs = CaseEvidenceExtractionEngine.extract_case_evidence("CASE-6", results)
        ott_evs = [e for e in evs if e.evidence_type == EvidenceType.MANIFEST]
        self.assertGreater(len(ott_evs), 0)

    def test_30_evidence_historical_extraction(self):
        comp = SessionComparison(
            current_health_score=60, previous_health_score=95, health_score_delta=-35,
            metric_deltas=[MetricDelta("DNS Latency", "10ms", "200ms", 190.0, 1900.0, "ms", DeltaDirection.DEGRADED, DeltaSeverity.DEGRADED, "Slow")]
        )
        evs = CaseEvidenceExtractionEngine.extract_case_evidence("CASE-7", [], historical_comparison=comp)
        hist_evs = [e for e in evs if e.evidence_type == EvidenceType.HISTORICAL_COMPARISON]
        self.assertGreater(len(hist_evs), 0)

    # 31-35: Integration & Case Report Tests
    def test_31_evidence_root_cause_extraction(self):
        rci = RootCauseIntelligence(primary_root_cause={"title": "Upstream BGP Hijack"}, primary_confidence="HIGH", incident_narrative="BGP Route flap.")
        evs = CaseEvidenceExtractionEngine.extract_case_evidence("CASE-8", [], rci=rci)
        rc_evs = [e for e in evs if e.evidence_type == EvidenceType.ROOT_CAUSE]
        self.assertGreater(len(rc_evs), 0)

    def test_32_case_export_generation(self):
        c = self.repo.create_case(title="Export Test Case", target="export.example.com")
        ev = EvidenceItem(title="Test Ev", description="Desc")
        self.repo.add_evidence(c, ev)
        out_dir = os.path.join(self.temp_dir, "exports")
        status = CaseReportGenerator.generate_all_case_reports(c, include_sensitive_data=False, output_dir=out_dir)
        self.assertTrue(status["html"][0])
        self.assertTrue(status["pdf"][0])
        self.assertTrue(status["json"][0])

    def test_33_case_export_pdf_validity(self):
        c = self.repo.create_case(title="PDF Check Case", target="pdf.example.com")
        out_dir = os.path.join(self.temp_dir, "exports_pdf")
        status = CaseReportGenerator.generate_all_case_reports(c, output_dir=out_dir)
        pdf_path = status["pdf"][1]
        with open(pdf_path, "rb") as f:
            header = f.read(5)
        self.assertEqual(header, b"%PDF-")

    def test_34_case_audit_event_logging(self):
        c = self.repo.create_case(title="Audit Log Case")
        self.repo.add_audit_event(c, AuditEventType.NOTE_ADDED, "Investigating origin server.")
        loaded = self.repo.load_case(c.case_id)
        notes = [a for a in loaded.audit_events if a.event_type == AuditEventType.NOTE_ADDED]
        self.assertGreater(len(notes), 0)

    def test_35_clear_cases_repository(self):
        self.repo.create_case(title="Case A")
        self.repo.create_case(title="Case B")
        self.assertTrue(self.repo.clear_cases())
        self.assertEqual(len(self.repo.list_cases()), 0)

if __name__ == "__main__":
    unittest.main()
