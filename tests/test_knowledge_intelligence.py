import os
import shutil
import unittest
import tempfile
import datetime

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.delta_models import SessionComparison, MetricDelta, DeltaDirection, DeltaSeverity
from models.incident_models import IncidentAssessment, IncidentCategory
from models.root_cause_models import RootCauseIntelligence
from models.investigation_models import InvestigationState, InvestigationStep
from models.case_models import IncidentCase
from models.evidence_models import EvidenceItem, EvidenceType
from models.knowledge_models import KnowledgePattern
from models.remediation_models import RemediationAction, RemediationPriority
from engine.knowledge_repository import KnowledgeRepository
from analyzers.knowledge_extractor import KnowledgeExtractionEngine
from analyzers.incident_similarity import SimilarityEngine, SimilarityMatch
from analyzers.knowledge_recommendation_engine import KnowledgeRecommendationEngine
from analyzers.investigation_engine import InvestigationDecisionEngine
from analyzers.verification_engine import BeforeAfterVerificationEngine

class TestKnowledgeIntelligence(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.repo = KnowledgeRepository(storage_dir=self.temp_dir)

    def tearDown(self):
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir, ignore_errors=True)

    # 1-5: Knowledge Models
    def test_01_knowledge_pattern_defaults(self):
        p = KnowledgePattern(title="DNS Degraded")
        self.assertIsNotNone(p.pattern_id)
        self.assertEqual(p.title, "DNS Degraded")
        self.assertEqual(p.confidence, "HIGH")

    def test_02_knowledge_pattern_serialization(self):
        p = KnowledgePattern(title="HTTP 503 Outage", root_cause="Origin Server Unavailable")
        d = p.to_dict(redact_sensitive=False)
        self.assertEqual(d["root_cause"], "Origin Server Unavailable")

    def test_03_knowledge_pattern_deserialization(self):
        p = KnowledgePattern(title="TLS Cert Expired", category="TLS")
        d = p.to_dict()
        loaded = KnowledgePattern.from_dict(d)
        self.assertEqual(loaded.pattern_id, p.pattern_id)
        self.assertEqual(loaded.category, "TLS")

    def test_04_knowledge_pattern_redaction(self):
        p = KnowledgePattern(title="Internal IP 192.168.1.50", root_cause="Host 10.0.0.1 down")
        d = p.to_dict(redact_sensitive=True)
        self.assertIn("192.168.X.X", d["title"])
        self.assertIn("10.0.X.X", d["root_cause"])

    def test_05_knowledge_pattern_feedback_counts(self):
        p = KnowledgePattern(success_count=5, failure_count=1)
        self.assertEqual(p.success_count, 5)
        self.assertEqual(p.failure_count, 1)

    # 6-10: Remediation Models
    def test_06_remediation_action_defaults(self):
        act = RemediationAction(title="Restart Resolver", priority=RemediationPriority.P1)
        self.assertIsNotNone(act.action_id)
        self.assertEqual(act.priority, RemediationPriority.P1)

    def test_07_remediation_action_serialization(self):
        act = RemediationAction(title="Flush DNS", expected_effect="Clear cache")
        d = act.to_dict()
        self.assertEqual(d["priority"], "P2")
        self.assertEqual(d["expected_effect"], "Clear cache")

    def test_08_remediation_action_deserialization(self):
        act = RemediationAction(title="Renew Cert", priority=RemediationPriority.P1)
        d = act.to_dict()
        loaded = RemediationAction.from_dict(d)
        self.assertEqual(loaded.priority, RemediationPriority.P1)

    def test_09_remediation_action_redaction(self):
        act = RemediationAction(title="Target 192.168.1.1", verification_command="ping 10.0.0.1")
        d = act.to_dict(redact_sensitive=True)
        self.assertIn("192.168.X.X", d["title"])
        self.assertIn("10.0.X.X", d["verification_command"])

    def test_10_remediation_action_approval(self):
        act = RemediationAction(title="Advisory Action", requires_approval=True)
        self.assertTrue(act.requires_approval)

    # 11-18: Knowledge Repository Persistence
    def test_11_repo_save_and_load(self):
        p = KnowledgePattern(title="CDN Bypass Pattern", category="CDN")
        self.assertTrue(self.repo.save_pattern(p))
        loaded = self.repo.load_pattern(p.pattern_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.title, "CDN Bypass Pattern")

    def test_12_repo_list_patterns(self):
        p1 = KnowledgePattern(title="Pattern 1")
        p2 = KnowledgePattern(title="Pattern 2")
        self.repo.save_pattern(p1)
        self.repo.save_pattern(p2)
        patterns = self.repo.list_patterns()
        self.assertEqual(len(patterns), 2)

    def test_13_repo_search_patterns(self):
        p1 = KnowledgePattern(title="WAF Rate Limiting", symptoms=["HTTP 429 Too Many Requests"])
        p2 = KnowledgePattern(title="DNS Resolution Delay", symptoms=["Lookup time 300ms"])
        self.repo.save_pattern(p1)
        self.repo.save_pattern(p2)
        res = self.repo.search_patterns("429")
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0].title, "WAF Rate Limiting")

    def test_14_repo_delete_pattern(self):
        p = KnowledgePattern(title="Temp Pattern")
        self.repo.save_pattern(p)
        self.assertTrue(self.repo.delete_pattern(p.pattern_id))
        self.assertIsNone(self.repo.load_pattern(p.pattern_id))

    def test_15_repo_corrupted_json(self):
        p = KnowledgePattern(title="Corrupt Test")
        self.repo.save_pattern(p)
        fpath = self.repo._get_pattern_filepath(p.pattern_id)
        with open(fpath, "w") as f:
            f.write("{invalid_json_data...")
        self.assertIsNone(self.repo.load_pattern(p.pattern_id))

    def test_16_repo_missing_directory(self):
        c_dir = os.path.join(self.temp_dir, "missing_subdir")
        repo = KnowledgeRepository(storage_dir=c_dir)
        p = KnowledgePattern(title="Subdir Pattern")
        self.assertTrue(repo.save_pattern(p))
        self.assertIsNotNone(repo.load_pattern(p.pattern_id))

    def test_17_repo_import_export(self):
        p = KnowledgePattern(title="Export Pattern", category="NETWORK")
        self.repo.save_pattern(p)
        exp_file = os.path.join(self.temp_dir, "export.json")
        self.assertTrue(self.repo.export_patterns(exp_file))

        repo2 = KnowledgeRepository(storage_dir=os.path.join(self.temp_dir, "repo2"))
        count = repo2.import_patterns(exp_file)
        self.assertEqual(count, 1)

    def test_18_repo_clear_patterns(self):
        p = KnowledgePattern(title="Pattern A")
        self.repo.save_pattern(p)
        self.assertTrue(self.repo.clear_patterns())
        self.assertEqual(len(self.repo.list_patterns()), 0)

    # 19-25: Knowledge Extraction
    def test_19_extract_dns_pattern(self):
        c = IncidentCase(title="DNS Outage Case", target="dns.example.com", state=InvestigationState.VERIFIED)
        ev = EvidenceItem(title="DNS Timeout", description="System resolver unresponsive", severity="ERROR", evidence_type=EvidenceType.DNS)
        c.evidence_items.append(ev)
        p = KnowledgeExtractionEngine.extract_pattern_from_case(c)
        self.assertIn("DNS Timeout", p.symptoms[0])

    def test_20_extract_http_pattern(self):
        c = IncidentCase(title="HTTP Outage Case", target="http.example.com", state=InvestigationState.CLOSED)
        ev = EvidenceItem(title="HTTP 503", description="Service Unavailable", severity="ERROR", evidence_type=EvidenceType.HTTP)
        c.evidence_items.append(ev)
        p = KnowledgeExtractionEngine.extract_pattern_from_case(c)
        self.assertIn("HTTP 503", p.symptoms[0])

    def test_21_extract_tls_pattern(self):
        c = IncidentCase(title="TLS Expiry", target="tls.example.com", state=InvestigationState.VERIFIED)
        ev = EvidenceItem(title="TLS Expired", description="Cert expired 2 days ago", severity="ERROR", evidence_type=EvidenceType.TLS)
        c.evidence_items.append(ev)
        p = KnowledgeExtractionEngine.extract_pattern_from_case(c)
        self.assertEqual(p.severity, "MEDIUM")

    def test_22_extract_cdn_pattern(self):
        c = IncidentCase(title="CDN PoP Fail", target="cdn.example.com", state=InvestigationState.VERIFIED)
        ev = EvidenceItem(title="CDN Miss", description="Origin fetch failed", severity="WARNING", evidence_type=EvidenceType.CDN)
        c.evidence_items.append(ev)
        p = KnowledgeExtractionEngine.extract_pattern_from_case(c)
        self.assertGreater(len(p.symptoms), 0)

    def test_23_extract_waf_pattern(self):
        c = IncidentCase(title="WAF Block", target="waf.example.com", state=InvestigationState.VERIFIED)
        ev = EvidenceItem(title="WAF 403 Forbidden", description="Security rule triggered", severity="ERROR", evidence_type=EvidenceType.WAF)
        c.evidence_items.append(ev)
        p = KnowledgeExtractionEngine.extract_pattern_from_case(c)
        self.assertIn("WAF 403 Forbidden", p.symptoms[0])

    def test_24_extract_mtu_pattern(self):
        c = IncidentCase(title="Path MTU Fragmentation", target="mtu.example.com", state=InvestigationState.VERIFIED)
        ev = EvidenceItem(title="Packet Loss at 1500 bytes", description="Blackhole router", severity="ERROR", evidence_type=EvidenceType.NETWORK)
        c.evidence_items.append(ev)
        p = KnowledgeExtractionEngine.extract_pattern_from_case(c)
        self.assertGreater(len(p.symptoms), 0)

    def test_25_extract_ott_pattern(self):
        c = IncidentCase(title="OTT Manifest Error", target="stream.example.com", state=InvestigationState.VERIFIED)
        ev = EvidenceItem(title="HLS Manifest 404", description="Master playlist missing", severity="ERROR", evidence_type=EvidenceType.MANIFEST)
        c.evidence_items.append(ev)
        p = KnowledgeExtractionEngine.extract_pattern_from_case(c)
        self.assertIn("HLS Manifest 404", p.symptoms[0])

    # 26-30: Similarity Engine
    def test_26_similarity_category_match(self):
        pat = KnowledgePattern(title="DNS Delay", category="DNS", symptoms=["DNS Lookup Timeout"])
        results = [TestResult("DNS Resolution", TestStatus.FAILED, summary="DNS Lookup Timeout")]
        inc = IncidentAssessment(primary_category=IncidentCategory.DNS, severity="HIGH", title="DNS Failure")
        matches = SimilarityEngine.find_similar_patterns(results, incident=inc, knowledge_patterns=[pat])
        self.assertGreater(len(matches), 0)
        self.assertGreaterEqual(matches[0].similarity_score, 40.0)

    def test_27_similarity_root_cause_match(self):
        pat = KnowledgePattern(title="High Latency", root_cause="Upstream ISP Flap", category="NETWORK")
        rci = RootCauseIntelligence(primary_root_cause={"title": "Upstream ISP Flap", "category": "NETWORK"})
        matches = SimilarityEngine.find_similar_patterns([], rci=rci, knowledge_patterns=[pat])
        self.assertGreater(len(matches), 0)

    def test_28_similarity_symptom_match(self):
        pat = KnowledgePattern(title="HTTP 503 Pattern", symptoms=["503 Service Unavailable"])
        results = [TestResult("HTTP Endpoint Test", TestStatus.FAILED, summary="503 Service Unavailable")]
        matches = SimilarityEngine.find_similar_patterns(results, knowledge_patterns=[pat])
        self.assertGreater(len(matches), 0)

    def test_29_similarity_scoring_boundaries(self):
        pat = KnowledgePattern(title="Generic Pattern")
        matches = SimilarityEngine.find_similar_patterns([], knowledge_patterns=[pat], min_score_threshold=0.0)
        self.assertGreaterEqual(matches[0].similarity_score, 0.0)
        self.assertLessEqual(matches[0].similarity_score, 100.0)

    def test_30_similarity_explanation_field(self):
        pat = KnowledgePattern(title="Match Test", category="DNS")
        inc = IncidentAssessment(primary_category=IncidentCategory.DNS)
        matches = SimilarityEngine.find_similar_patterns([], incident=inc, knowledge_patterns=[pat])
        self.assertIn("matches active incident", matches[0].explanation)

    # 31-35: Recommendation Engine
    def test_31_recommendation_prioritization(self):
        pat = KnowledgePattern(
            title="Pattern P1", category="DNS",
            remediation_steps=[{"title": "Action P1", "priority": "P1", "description": "Fix DNS"}]
        )
        match = SimilarityMatch(pattern=pat, similarity_score=80.0)
        recs = KnowledgeRecommendationEngine.generate_recommendations([], similar_matches=[match])
        self.assertEqual(recs[0].priority, RemediationPriority.P1)

    def test_32_recommendation_rci_linkage(self):
        rci = RootCauseIntelligence(remediation_plan=[{"action": "Check Gateway", "priority": "P1", "reason": "Gateway unreachable"}])
        recs = KnowledgeRecommendationEngine.generate_recommendations([], rci=rci)
        self.assertEqual(recs[0].title, "Check Gateway")

    def test_33_recommendation_fallback_diagnostic(self):
        results = [TestResult("Traceroute", TestStatus.FAILED, summary="Hop 5 drop")]
        recs = KnowledgeRecommendationEngine.generate_recommendations(results)
        self.assertGreater(len(recs), 0)
        self.assertIn("Traceroute", recs[0].title)

    def test_34_recommendation_approval_flag(self):
        pat = KnowledgePattern(title="Pattern Test", remediation_steps=[{"title": "Test Step"}])
        match = SimilarityMatch(pattern=pat, similarity_score=50.0)
        recs = KnowledgeRecommendationEngine.generate_recommendations([], similar_matches=[match])
        self.assertTrue(recs[0].requires_approval)

    def test_35_recommendation_verification_step(self):
        pat = KnowledgePattern(
            title="Pattern Ver Test",
            remediation_steps=[{"title": "Flush DNS"}],
            verification_steps=[{"verification_method": "nslookup google.com"}]
        )
        match = SimilarityMatch(pattern=pat, similarity_score=90.0)
        recs = KnowledgeRecommendationEngine.generate_recommendations([], similar_matches=[match])
        self.assertEqual(recs[0].verification_command, "nslookup google.com")

    # 36-40: Knowledge Capture, Feedback Loop & Security Redaction
    def test_36_case_knowledge_capture_approved(self):
        c = IncidentCase(title="Closed Outage Case", state=InvestigationState.VERIFIED)
        pat = InvestigationDecisionEngine.capture_case_knowledge(c, self.repo)
        self.assertIsNotNone(pat)
        self.assertEqual(c.knowledge_capture_status, "CAPTURED")

    def test_37_case_knowledge_capture_unclosed_raises(self):
        c = IncidentCase(title="New Case", state=InvestigationState.NEW)
        with self.assertRaises(ValueError):
            InvestigationDecisionEngine.capture_case_knowledge(c, self.repo)

    def test_38_feedback_loop_positive_update(self):
        p = KnowledgePattern(title="Feedback Pattern", success_count=0)
        self.repo.save_pattern(p)
        res = BeforeAfterVerificationEngine.update_pattern_feedback(p.pattern_id, is_effective=True, knowledge_repo=self.repo)
        self.assertTrue(res)
        updated = self.repo.load_pattern(p.pattern_id)
        self.assertEqual(updated.success_count, 1)

    def test_39_feedback_loop_negative_update(self):
        p = KnowledgePattern(title="Feedback Pattern Fail", failure_count=0)
        self.repo.save_pattern(p)
        res = BeforeAfterVerificationEngine.update_pattern_feedback(p.pattern_id, is_effective=False, knowledge_repo=self.repo)
        self.assertTrue(res)
        updated = self.repo.load_pattern(p.pattern_id)
        self.assertEqual(updated.failure_count, 1)

    def test_40_knowledge_security_redaction(self):
        p = KnowledgePattern(
            title="Host 192.168.1.100 failed",
            description="MAC 00:1A:2B:3C:4D:5E with secret pass123",
            root_cause="Internal router 10.0.0.1 down"
        )
        d = p.to_dict(redact_sensitive=True)
        self.assertNotIn("192.168.1.100", d["title"])
        self.assertNotIn("10.0.0.1", d["root_cause"])
        self.assertNotIn("00:1A:2B:3C:4D:5E", d["description"])

if __name__ == "__main__":
    unittest.main()
