import uuid
from typing import List, Dict, Any, Optional

from models.remediation_models import RemediationAction, RemediationPriority
from models.knowledge_models import KnowledgePattern
from analyzers.incident_similarity import SimilarityMatch
from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.incident_models import IncidentAssessment
from models.root_cause_models import RootCauseIntelligence

class KnowledgeRecommendationEngine:
    """
    Generates evidence-linked, prioritized RemediationAction recommendations
    by synthesizing active diagnostic telemetry with historical KnowledgePattern objects.
    """

    @classmethod
    def generate_recommendations(
        cls,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        incident: Optional[IncidentAssessment] = None,
        rci: Optional[RootCauseIntelligence] = None,
        similar_matches: Optional[List[SimilarityMatch]] = None
    ) -> List[RemediationAction]:
        recommendations: List[RemediationAction] = []
        seen_titles = set()

        # 1. Recommendations derived from High-Confidence Similar Historical Patterns
        if similar_matches:
            for match in similar_matches:
                pat = match.pattern
                if match.similarity_score >= 40.0:
                    for idx, step in enumerate(pat.remediation_steps, 1):
                        st_title = step.get("title", f"Remediation Action {idx}")
                        if st_title in seen_titles:
                            continue
                        seen_titles.add(st_title)

                        prio_str = step.get("priority", "P2")
                        try:
                            prio = RemediationPriority(prio_str)
                        except ValueError:
                            prio = RemediationPriority.P2

                        ver_cmd = f"Re-run diagnostic module for {pat.category}"
                        if pat.verification_steps and len(pat.verification_steps) >= idx:
                            ver_cmd = pat.verification_steps[idx - 1].get("verification_method", ver_cmd)

                        recommendations.append(RemediationAction(
                            title=st_title,
                            description=step.get("description", f"Recommended action for {pat.category}."),
                            priority=prio,
                            category=pat.category,
                            expected_effect=f"Resolve {pat.root_cause} as verified in historical pattern '{pat.title}'.",
                            verification_command=ver_cmd,
                            risk="LOW",
                            rollback=f"Revert local configuration changes for {pat.category}.",
                            requires_approval=True,
                            source_patterns=[pat.pattern_id]
                        ))

        # 2. Recommendations derived from Root-Cause Intelligence (Phase 6G/6H)
        if rci and rci.remediation_plan:
            for idx, r_step in enumerate(rci.remediation_plan, 1):
                r_act = r_step.get("action", f"Remediation Step {idx}")
                if r_act in seen_titles:
                    continue
                seen_titles.add(r_act)

                prio_str = r_step.get("priority", "P2")
                try:
                    prio = RemediationPriority(prio_str)
                except ValueError:
                    prio = RemediationPriority.P2

                recommendations.append(RemediationAction(
                    title=r_act,
                    description=f"Reason: {r_step.get('reason', '')}",
                    priority=prio,
                    category="ROOT_CAUSE",
                    expected_effect=r_step.get("expected_effect", "Restore service functionality."),
                    verification_command=r_step.get("verification_step", "Re-run diagnostic test suite."),
                    risk="LOW",
                    rollback="Revert configuration changes.",
                    requires_approval=True,
                    source_patterns=[]
                ))

        # 3. Fallback: Diagnostic Module Telemetry Recommendations
        if not recommendations:
            for res in results:
                if res.status != TestStatus.PASS:
                    t_name = res.test_name
                    if t_name not in seen_titles:
                        seen_titles.add(t_name)
                        recommendations.append(RemediationAction(
                            title=f"Inspect & Diagnose {t_name}",
                            description=res.summary or f"Investigate non-passing diagnostic status for {t_name}.",
                            priority=RemediationPriority.P1 if res.status == TestStatus.FAILED else RemediationPriority.P2,
                            category=t_name.upper().replace(" ", "_"),
                            expected_effect=f"Eliminate {res.status.value} condition in {t_name}.",
                            verification_command=f"Re-run {t_name} Diagnostic Step",
                            risk="LOW",
                            rollback="N/A",
                            requires_approval=False,
                            source_patterns=[]
                        ))

        # Sort recommendations by priority (P1 -> P2 -> P3)
        prio_order = {"P1": 1, "P2": 2, "P3": 3}
        recommendations.sort(key=lambda x: prio_order.get(x.priority.value if hasattr(x.priority, "value") else str(x.priority), 2))
        return recommendations
