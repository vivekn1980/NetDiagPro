import uuid
import datetime
from typing import List, Dict, Any, Optional

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.delta_models import SessionComparison
from models.incident_models import IncidentAssessment
from models.root_cause_models import RootCauseIntelligence
from models.investigation_models import InvestigationEvidence, EvidenceType

class EvidenceExtractionEngine:
    """
    Consumes test telemetry, analysis findings, historical deltas, incident correlation assessments,
    and root-cause intelligence to build a unified, evidence-based investigation chain.
    """

    @staticmethod
    def extract_evidence(
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        historical_comparison: Optional[SessionComparison] = None,
        incident: Optional[IncidentAssessment] = None,
        rci: Optional[RootCauseIntelligence] = None
    ) -> List[InvestigationEvidence]:
        evidence_chain: List[InvestigationEvidence] = []

        # 1. Direct Evidence from Diagnostic Test Results
        for res in results:
            if res.status == TestStatus.PASS:
                evidence_chain.append(InvestigationEvidence(
                    category=res.test_name.upper().replace(" ", "_"),
                    source_test=res.test_name,
                    observation=res.summary or f"{res.test_name} passed successfully.",
                    evidence_type=EvidenceType.DIRECT,
                    severity="INFO",
                    confidence="HIGH",
                    supports=[f"{res.test_name} Reachability"]
                ))
            elif res.status in [TestStatus.WARNING, TestStatus.FAILED]:
                sev = "ERROR" if res.status == TestStatus.FAILED else "WARNING"
                evidence_chain.append(InvestigationEvidence(
                    category=res.test_name.upper().replace(" ", "_"),
                    source_test=res.test_name,
                    observation=res.summary or (res.raw_output[:120] if res.raw_output else f"{res.test_name} failed"),
                    evidence_type=EvidenceType.DIRECT,
                    severity=sev,
                    confidence="HIGH",
                    supports=[res.test_name]
                ))

                # Extract specialized metrics evidence
                if res.test_name == "Deep DNS Diagnostics" and isinstance(res.metrics, dict):
                    resolver_comps = res.metrics.get("resolver_comparisons", [])
                    if resolver_comps and isinstance(resolver_comps, list):
                        comp = resolver_comps[0]
                        res_list = comp.get("resolver_results", [])
                        sys_res = next((r for r in res_list if r.get("resolver_name") == "System"), None)
                        pub_res = [r for r in res_list if r.get("resolver_name") != "System" and r.get("status") == "SUCCESS"]
                        if sys_res and pub_res:
                            sys_lat = float(sys_res.get("response_time_ms", 0))
                            pub_lat = sum(float(r.get("response_time_ms", 0)) for r in pub_res) / len(pub_res)
                            if sys_lat > pub_lat * 2.0 and sys_lat > 50.0:
                                evidence_chain.append(InvestigationEvidence(
                                    category="DNS",
                                    source_test="Deep DNS Diagnostics",
                                    observation=f"System DNS latency ({sys_lat:.0f} ms) is {sys_lat / max(pub_lat, 1):.1f}x higher than public resolvers ({pub_lat:.0f} ms).",
                                    evidence_type=EvidenceType.DIRECT,
                                    severity="WARNING",
                                    confidence="HIGH",
                                    supports=["Local DNS Resolver Degradation"]
                                ))

                elif res.test_name in ["HTTP/HTTPS Endpoint Test", "Advanced HTTP/HTTPS Analysis"] and isinstance(res.metrics, dict):
                    status_code = res.metrics.get("status_code")
                    if status_code:
                        evidence_chain.append(InvestigationEvidence(
                            category="HTTP",
                            source_test=res.test_name,
                            observation=f"HTTP endpoint returned status code {status_code}.",
                            evidence_type=EvidenceType.DIRECT,
                            severity="ERROR" if status_code >= 500 else "WARNING",
                            confidence="HIGH",
                            supports=[f"HTTP {status_code}"]
                        ))

            elif res.status == TestStatus.SKIPPED:
                evidence_chain.append(InvestigationEvidence(
                    category="DIAGNOSTIC_GAP",
                    source_test=res.test_name,
                    observation=f"Diagnostic module '{res.test_name}' was skipped or missing.",
                    evidence_type=EvidenceType.MISSING,
                    severity="INFO",
                    confidence="MEDIUM"
                ))

        # 2. Correlated Cross-Layer Evidence
        if incident and incident.primary_root_cause:
            prc = incident.primary_root_cause
            for ev in prc.supporting_evidence:
                evidence_chain.append(InvestigationEvidence(
                    category=prc.category.value if hasattr(prc.category, "value") else str(prc.category),
                    source_test=ev.source_test,
                    observation=f"Correlated Evidence: {ev.description} (Observed: {ev.observed_value})",
                    evidence_type=EvidenceType.CORRELATED,
                    severity="WARNING",
                    confidence="HIGH",
                    supports=[prc.title]
                ))

        # 3. Contradicting Evidence Evaluation
        if rci and rci.explanation and rci.explanation.get("contradicting_evidence"):
            for cev in rci.explanation["contradicting_evidence"]:
                evidence_chain.append(InvestigationEvidence(
                    category="CONTRADICTION",
                    source_test=cev.get("source_test", "Module"),
                    observation=f"Contradicting Evidence: {cev.get('observed_value', cev.get('summary', ''))}",
                    evidence_type=EvidenceType.CONTRADICTING,
                    severity="INFO",
                    confidence="MEDIUM",
                    contradicts=[rci.primary_root_cause.get("title", "Primary Cause") if isinstance(rci.primary_root_cause, dict) else str(rci.primary_root_cause)]
                ))

        # 4. Historical Delta Evidence
        if historical_comparison and historical_comparison.metric_deltas:
            for delta in historical_comparison.metric_deltas:
                if delta.direction.value == "DEGRADED":
                    evidence_chain.append(InvestigationEvidence(
                        category="HISTORICAL_SHIFT",
                        source_test="Session Comparator",
                        observation=f"Historical Shift: {delta.metric_name} degraded from {delta.previous_value} to {delta.current_value} ({delta.percentage_delta:+.0f}% change).",
                        evidence_type=EvidenceType.HISTORICAL,
                        severity="WARNING" if delta.severity.value != "CRITICAL" else "ERROR",
                        confidence="HIGH",
                        supports=[f"Degraded {delta.metric_name}"]
                    ))

        return evidence_chain
