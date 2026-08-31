from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional

from models.knowledge_models import KnowledgePattern
from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.incident_models import IncidentAssessment
from models.root_cause_models import RootCauseIntelligence

@dataclass
class SimilarityMatch:
    pattern: KnowledgePattern
    similarity_score: float                # 0.0 to 100.0
    matched_evidence: List[str] = field(default_factory=list)
    unmatched_evidence: List[str] = field(default_factory=list)
    explanation: str = ""

class SimilarityEngine:
    """
    Evaluates current diagnostic session telemetry against stored historical KnowledgePattern objects
    using a deterministic weighted multi-dimensional similarity scoring algorithm.
    """

    @classmethod
    def find_similar_patterns(
        cls,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        incident: Optional[IncidentAssessment] = None,
        rci: Optional[RootCauseIntelligence] = None,
        knowledge_patterns: Optional[List[KnowledgePattern]] = None,
        min_score_threshold: float = 20.0
    ) -> List[SimilarityMatch]:
        if not knowledge_patterns:
            return []

        # Current telemetry properties
        curr_cat = ""
        curr_root_cause = ""
        curr_sev = "MEDIUM"
        curr_findings: List[str] = []

        if incident:
            curr_cat = incident.primary_category.value if hasattr(incident.primary_category, "value") else str(incident.primary_category)
            curr_sev = incident.severity.value if hasattr(incident.severity, "value") else str(incident.severity)
            if incident.title:
                curr_root_cause = incident.title

        if rci and rci.primary_root_cause:
            prc = rci.primary_root_cause if isinstance(rci.primary_root_cause, dict) else {"title": str(rci.primary_root_cause)}
            curr_root_cause = prc.get("title", curr_root_cause)
            curr_cat = prc.get("category", curr_cat)

        for res in results:
            if res.status != TestStatus.PASS:
                curr_findings.append(f"{res.test_name}: {res.summary}")

        matches: List[SimilarityMatch] = []

        for pattern in knowledge_patterns:
            score = 0.0
            matched_ev: List[str] = []
            unmatched_ev: List[str] = []

            # 1. Category Match (Weight: 20)
            if curr_cat and pattern.category and curr_cat.upper() == pattern.category.upper():
                score += 20.0
                matched_ev.append(f"Incident Category Match ({pattern.category})")
            else:
                if pattern.category:
                    unmatched_ev.append(f"Category mismatch: Current ({curr_cat}) vs Historical ({pattern.category})")

            # 2. Root Cause Match (Weight: 25)
            if curr_root_cause and pattern.root_cause:
                if curr_root_cause.lower() in pattern.root_cause.lower() or pattern.root_cause.lower() in curr_root_cause.lower():
                    score += 25.0
                    matched_ev.append(f"Root Cause Match ({pattern.root_cause})")
                else:
                    unmatched_ev.append(f"Root Cause difference: Current '{curr_root_cause}' vs Historical '{pattern.root_cause}'")

            # 3. Symptom Match (Weight: 20)
            matched_sym_count = 0
            if pattern.symptoms and curr_findings:
                for sym in pattern.symptoms:
                    sym_l = sym.lower()
                    for fnd in curr_findings:
                        if sym_l in fnd.lower() or fnd.lower() in sym_l:
                            matched_sym_count += 1
                            matched_ev.append(f"Symptom Match: {sym}")
                            break
                if len(pattern.symptoms) > 0:
                    sym_ratio = min(1.0, matched_sym_count / len(pattern.symptoms))
                    score += 20.0 * sym_ratio

            # 4. Finding Type Match (Weight: 15)
            if results and pattern.observations:
                matched_obs = 0
                for obs in pattern.observations:
                    obs_l = obs.lower()
                    for res in results:
                        if res.test_name.lower() in obs_l or obs_l in res.summary.lower():
                            matched_obs += 1
                            break
                if len(pattern.observations) > 0:
                    score += 15.0 * min(1.0, matched_obs / len(pattern.observations))

            # 5. Severity Match (Weight: 5)
            if curr_sev.upper() == pattern.severity.upper():
                score += 5.0
                matched_ev.append(f"Severity Match ({pattern.severity})")

            # 6. Telemetry Characteristics Match (Weight: 15)
            if analysis and analysis.health_score < 70 and pattern.severity in ["HIGH", "CRITICAL"]:
                score += 15.0
                matched_ev.append("Severe Health Score Degradation Match")

            # Cap max score to 100.0
            final_score = min(100.0, score)

            if final_score >= min_score_threshold:
                expl = f"Historical pattern '{pattern.title}' matches active incident with {final_score:.0f}% confidence."
                matches.append(SimilarityMatch(
                    pattern=pattern,
                    similarity_score=round(final_score, 1),
                    matched_evidence=matched_ev,
                    unmatched_evidence=unmatched_ev,
                    explanation=expl
                ))

        # Sort matches by similarity score descending
        matches.sort(key=lambda x: x.similarity_score, reverse=True)
        return matches
