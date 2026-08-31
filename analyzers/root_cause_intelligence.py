import time
import datetime
from typing import List, Dict, Any, Optional, Callable, Tuple

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.delta_models import SessionComparison
from models.incident_models import IncidentAssessment, IncidentCategory, IncidentSeverity
from models.timeline_model import DiagnosticTimelineEvent, EventType, EventSeverity
from models.root_cause_models import (
    RootCauseIntelligence, RootCauseExplanation, CausalNode, CausalEdge,
    CausalRelationship, EvidenceStrength, RemediationStep
)
from analyzers.rules.causal_rules import CausalRuleMatrix
from analyzers.remediation_engine import RemediationEngine
from analyzers.incident_narrative import IncidentNarrativeGenerator
from utils.logger import logger

class RootCauseIntelligenceEngine:
    """
    Sub-Phase 6G Advanced Root-Cause & Explainable Incident Intelligence Engine.
    Transforms multi-layer diagnostic evidence into a deterministic, explainable causal graph,
    contradiction-tested confidence score, primary vs secondary cause separation,
    remediation plan, and natural language narrative.
    """

    def analyze(
        self,
        assessment: Optional[IncidentAssessment],
        analysis: Optional[DiagnosticAnalysis],
        results: List[TestResult],
        historical_comparison: Optional[SessionComparison] = None,
        timeline_events: Optional[List[Any]] = None,
        event_callback: Optional[Callable[[DiagnosticTimelineEvent], None]] = None
    ) -> RootCauseIntelligence:
        start_time = time.time()

        def emit_event(e_type: EventType, sev: EventSeverity, msg: str):
            if event_callback:
                try:
                    evt = DiagnosticTimelineEvent(
                        session_id=assessment.incident_id if assessment else "",
                        event_type=e_type,
                        severity=sev,
                        test_name="Root Cause Intelligence",
                        message=msg
                    )
                    event_callback(evt)
                except Exception as ex:
                    logger.warning(f"Failed to emit root cause timeline event: {ex}")

        emit_event(EventType.ROOT_CAUSE_ANALYSIS_STARTED, EventSeverity.INFO, "Initiating Sub-Phase 6G Causal Dependency & Contradiction Reasoning Engine")

        rci = RootCauseIntelligence()
        rci.generated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Extract Evidence List
        evidence = assessment.evidence if assessment else []

        # 1. Build Causal Dependency Graph via CausalRuleMatrix
        nodes, edges = CausalRuleMatrix.evaluate_causal_graph(results, assessment, evidence)
        rci.causal_nodes = [n.to_dict() for n in nodes]
        rci.causal_edges = [e.to_dict() for e in edges]

        if nodes:
            emit_event(EventType.CAUSAL_GRAPH_BUILT, EventSeverity.INFO, f"Constructed deterministic causal graph with {len(nodes)} nodes and {len(edges)} edges")

        # Determine Primary Category and Candidates from IncidentAssessment or results
        primary_cat = assessment.primary_category if assessment else IncidentCategory.NETWORK
        primary_title = assessment.title if assessment else "All Network Layers Healthy"
        raw_candidates = assessment.root_cause_candidates if assessment else []

        # 2. Contradiction Engine & Confidence Refinement
        confidence_level, confidence_factors, supporting_ev, contradicting_ev = self._evaluate_confidence_and_contradictions(
            primary_cat, primary_title, results, evidence, historical_comparison, emit_event
        )

        rci.primary_confidence = confidence_level

        # 3. Classify Primary, Secondary, and Alternative Causes
        primary_dict, secondary_list, alt_list = self._classify_causes(
            primary_cat, primary_title, confidence_level, raw_candidates, supporting_ev, contradicting_ev, nodes
        )

        rci.primary_root_cause = primary_dict
        rci.secondary_causes = secondary_list
        rci.alternative_causes = alt_list

        # Construct RootCauseExplanation
        explanation_obj = RootCauseExplanation(
            cause=primary_title,
            why_selected=f"Selected as primary root cause because it accounts for observed {primary_cat.value if hasattr(primary_cat, 'value') else primary_cat} evidence with {confidence_level} confidence.",
            supporting_evidence=supporting_ev,
            contradicting_evidence=contradicting_ev,
            downstream_effects=[s.get("title", "") for s in secondary_list],
            alternative_causes=[a.get("title", "") for a in alt_list],
            confidence=confidence_level,
            confidence_factors=confidence_factors
        )
        rci.explanation = explanation_obj.to_dict()

        # 4. Remediation Engine
        remediation_steps = RemediationEngine.generate_plan(primary_cat, primary_title, confidence_level, assessment, nodes)
        rci.remediation_plan = [s.to_dict() for s in remediation_steps]
        emit_event(EventType.REMEDIATION_GENERATED, EventSeverity.INFO, f"Generated {len(remediation_steps)} prioritized remediation steps")

        # 5. Incident Narrative Generator
        narrative_text = IncidentNarrativeGenerator.generate_narrative(
            primary_title=primary_title,
            primary_category=primary_cat,
            confidence=confidence_level,
            confidence_factors=confidence_factors,
            supporting_evidence=supporting_ev,
            contradicting_evidence=contradicting_ev,
            secondary_causes=secondary_list,
            alternative_causes=alt_list,
            causal_nodes=nodes,
            causal_edges=edges
        )
        rci.incident_narrative = narrative_text

        dur = time.time() - start_time
        emit_event(EventType.ROOT_CAUSE_ANALYSIS_COMPLETED, EventSeverity.SUCCESS, f"Completed Root-Cause Intelligence analysis in {dur:.3f} seconds ({confidence_level} Confidence)")

        return rci

    def _evaluate_confidence_and_contradictions(
        self,
        category: IncidentCategory,
        title: str,
        results: List[TestResult],
        evidence: List[Any],
        historical: Optional[SessionComparison],
        emit_event_fn: Callable
    ) -> Tuple[str, List[str], List[Dict[str, Any]], List[Dict[str, Any]]]:

        supporting: List[Dict[str, Any]] = []
        contradicting: List[Dict[str, Any]] = []
        factors: List[str] = []

        raw_cat = category.value if isinstance(category, IncidentCategory) else str(category)

        # Baseline Score: 50.0
        score = 50.0

        # Check direct test failures matching category
        cat_results = [r for r in results if r.status in [TestStatus.FAILED, TestStatus.WARNING]]

        if not cat_results:
            factors.append("+ All diagnostic modules operating within normal parameters")
            return "HIGH", factors, [], []

        for r in results:
            r_dict = r.to_dict()
            if r.status in [TestStatus.FAILED, TestStatus.WARNING]:
                supporting.append(r_dict)

        # Category specific confidence calculation
        if raw_cat == "DNS":
            dns_deep = next((r for r in results if r.test_name == "Deep DNS Diagnostics"), None)
            tcp_res = next((r for r in results if r.test_name in ["TCP Connectivity", "TCP Service Ports"]), None)

            if dns_deep and dns_deep.metrics:
                m = dns_deep.metrics
                comparisons = m.get("resolver_comparisons", [])
                if comparisons:
                    score += 25.0
                    factors.append("+ Public resolver comparison benchmark supports system resolver latency hypothesis")

            if tcp_res and tcp_res.status == TestStatus.PASS:
                score += 15.0
                factors.append("+ TCP transport connectivity remains healthy, isolating fault to DNS layer")
            elif tcp_res and tcp_res.status == TestStatus.FAILED:
                score -= 20.0
                contradicting.append(tcp_res.to_dict())
                factors.append("- TCP connectivity also failed, suggesting general transport reachability issue")
                emit_event_fn(EventType.CONTRADICTION_DETECTED, EventSeverity.WARNING, "Contradiction detected: TCP failure contradicts pure DNS resolver hypothesis")

        elif raw_cat == "HTTP":
            http_res = next((r for r in results if "HTTP" in r.test_name), None)
            tcp_res = next((r for r in results if "TCP" in r.test_name), None)

            if http_res and "503" in (http_res.raw_output or http_res.summary):
                score += 20.0
                factors.append("+ HTTP 503 response code confirms application-layer availability issue")
                if tcp_res and tcp_res.status == TestStatus.PASS:
                    score += 15.0
                    factors.append("+ TCP connectivity healthy to origin server")
            elif http_res and "404" in (http_res.raw_output or http_res.summary):
                score += 25.0
                factors.append("+ HTTP 404 response isolates issue to client request URI path")

        elif raw_cat == "TLS":
            tls_res = next((r for r in results if "TLS" in r.test_name), None)
            if tls_res and tls_res.status in [TestStatus.FAILED, TestStatus.WARNING]:
                score += 30.0
                factors.append("+ Direct TLS socket handshake failure or certificate validation error observed")

        # Historical corroboration
        if historical and historical.metric_deltas:
            for md in historical.metric_deltas:
                if md.severity in ["DEGRADED", "CRITICAL"]:
                    score += 10.0
                    factors.append(f"+ Historical degradation in {md.metric_name} strengthens root cause hypothesis")

        # Contradiction penalty
        if contradicting:
            score -= len(contradicting) * 15.0

        score = max(5.0, min(95.0, score))

        if score >= 80.0:
            level = "VERY_HIGH"
        elif score >= 60.0:
            level = "HIGH"
        elif score >= 30.0:
            level = "MEDIUM"
        else:
            level = "LOW"

        emit_event_fn(EventType.ROOT_CAUSE_CONFIDENCE_UPDATED, EventSeverity.INFO, f"Refined root-cause confidence score: {score:.1f} ({level})")

        return level, factors, supporting, contradicting

    def _classify_causes(
        self,
        category: IncidentCategory,
        title: str,
        confidence: str,
        raw_candidates: List[Any],
        supporting: List[Dict[str, Any]],
        contradicting: List[Dict[str, Any]],
        causal_nodes: List[CausalNode]
    ) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:

        cat_val = category.value if isinstance(category, IncidentCategory) else str(category)

        primary = {
            "title": title,
            "category": cat_val,
            "confidence": confidence,
            "why_selected": f"Ranked as primary root cause with {confidence} confidence based on correlated evidence.",
            "supporting_evidence": supporting[:3],
            "contradicting_evidence": contradicting[:2]
        }

        secondary: List[Dict[str, Any]] = []
        alternative: List[Dict[str, Any]] = []

        if raw_candidates and len(raw_candidates) > 1:
            for c in raw_candidates[1:]:
                c_title = getattr(c, "title", str(c))
                c_cat = getattr(c, "category", "UNKNOWN")
                c_cat_val = c_cat.value if hasattr(c_cat, "value") else str(c_cat)
                c_conf = getattr(c, "confidence", "MEDIUM")

                # If candidate is downstream symptom (e.g. HTTP slowdown from DNS)
                if c_cat_val in ["HTTP", "PERFORMANCE"] and cat_val in ["DNS", "TLS", "NETWORK"]:
                    secondary.append({
                        "title": c_title,
                        "category": c_cat_val,
                        "relationship": "DOWNSTREAM_SYMPTOM",
                        "explanation": f"{c_title} is likely a downstream symptom caused by {title}."
                    })
                else:
                    alternative.append({
                        "title": c_title,
                        "category": c_cat_val,
                        "confidence": c_conf,
                        "explanation": f"Plausible alternative root cause ({c_title}) with lower confidence."
                    })

        return primary, secondary, alternative
