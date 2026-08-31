import uuid
import datetime
from typing import List, Dict, Any, Optional

from models.result_models import TestResult, TestStatus
from models.analysis_models import DiagnosticAnalysis
from models.delta_models import SessionComparison
from models.incident_models import IncidentAssessment
from models.root_cause_models import RootCauseIntelligence
from models.evidence_models import EvidenceItem, EvidenceType

class CaseEvidenceExtractionEngine:
    """
    Extracts multi-layer EvidenceItem objects from diagnostic results, timeline events,
    session comparisons, incident assessments, Phase 5 telemetry, and root-cause intelligence.
    """

    @classmethod
    def extract_case_evidence(
        cls,
        case_id: str,
        results: List[TestResult],
        analysis: Optional[DiagnosticAnalysis] = None,
        historical_comparison: Optional[SessionComparison] = None,
        incident: Optional[IncidentAssessment] = None,
        rci: Optional[RootCauseIntelligence] = None,
        timeline_events: Optional[List[Any]] = None
    ) -> List[EvidenceItem]:
        evidence_list: List[EvidenceItem] = []

        # 1. Diagnostic Test Results Evidence
        for res in results:
            t_name = res.test_name
            summary = res.summary or f"Test '{t_name}' executed."
            raw = res.raw_output or ""
            comb = f"{t_name} {summary} {raw}".upper()

            # Categorize Evidence Type
            if "DNS" in comb:
                ev_type = EvidenceType.DNS
            elif "TLS" in comb or "CERTIFICATE" in comb:
                ev_type = EvidenceType.TLS
            elif "CDN" in comb or "CACHE" in comb:
                ev_type = EvidenceType.CDN
            elif "WAF" in comb or "RATE" in comb or "429" in comb or "403" in comb:
                ev_type = EvidenceType.WAF
            elif "HLS" in comb or "DASH" in comb or "OTT" in comb or "DRM" in comb:
                ev_type = EvidenceType.MANIFEST
            elif "HTTP" in comb or "503" in comb or "404" in comb:
                ev_type = EvidenceType.HTTP
            else:
                ev_type = EvidenceType.NETWORK

            # Severity Mapping
            if res.status == TestStatus.FAILED:
                sev = "ERROR"
            elif res.status == TestStatus.WARNING:
                sev = "WARNING"
            elif res.status == TestStatus.SKIPPED:
                sev = "INFO"
            else:
                sev = "INFO"

            evidence_list.append(EvidenceItem(
                case_id=case_id,
                evidence_type=ev_type,
                title=f"Diagnostic Result: {t_name}",
                description=summary,
                source=f"Module ({t_name})",
                severity=sev,
                confidence="HIGH",
                content={
                    "status": res.status.value,
                    "execution_time_ms": getattr(res, "duration_ms", getattr(res, "execution_time_ms", 0.0)),
                    "metrics": res.metrics or {},

                    "raw_output_snippet": raw[:200] if raw else ""
                }
            ))

        # 2. Historical Delta Evidence
        if historical_comparison and historical_comparison.metric_deltas:
            for delta in historical_comparison.metric_deltas:
                if delta.direction.value == "DEGRADED":
                    evidence_list.append(EvidenceItem(
                        case_id=case_id,
                        evidence_type=EvidenceType.HISTORICAL_COMPARISON,
                        title=f"Historical Degradation: {delta.metric_name}",
                        description=f"{delta.metric_name} shifted from {delta.previous_value} to {delta.current_value} ({delta.percentage_delta:+.0f}% change).",
                        source="Session Comparator",
                        severity="WARNING" if delta.severity.value != "CRITICAL" else "ERROR",
                        confidence="HIGH",
                        content={
                            "metric_name": delta.metric_name,
                            "previous": delta.previous_value,
                            "current": delta.current_value,
                            "delta_pct": delta.percentage_delta
                        }
                    ))

        # 3. Root Cause Intelligence Evidence
        if rci and rci.primary_root_cause:
            prc = rci.primary_root_cause if isinstance(rci.primary_root_cause, dict) else {"title": str(rci.primary_root_cause)}
            r_title = prc.get("title", "Root Cause")
            r_conf = rci.primary_confidence or "HIGH"

            evidence_list.append(EvidenceItem(
                case_id=case_id,
                evidence_type=EvidenceType.ROOT_CAUSE,
                title=f"Primary Root-Cause Hypothesis: {r_title}",
                description=rci.incident_narrative or f"Selected as primary root cause with {r_conf} confidence.",
                source="Root-Cause Reasoning Engine",
                severity="ERROR",
                confidence=r_conf,
                content={
                    "primary_root_cause": prc,
                    "alternative_causes": rci.alternative_causes or [],
                    "limitations": rci.limitations or []
                }
            ))

        # 4. Timeline Events Evidence
        if timeline_events:
            for te in timeline_events:
                te_type = te.get("event_type", "EVENT") if isinstance(te, dict) else getattr(te, "event_type", "EVENT")
                te_desc = te.get("description", "") if isinstance(te, dict) else getattr(te, "description", "")
                te_sev = te.get("severity", "INFO") if isinstance(te, dict) else getattr(te, "severity", "INFO")

                evidence_list.append(EvidenceItem(
                    case_id=case_id,
                    evidence_type=EvidenceType.TIMELINE_EVENT,
                    title=f"Timeline Event: {te_type}",
                    description=te_desc,
                    source="Incident Timeline",
                    severity=te_sev,
                    confidence="HIGH",
                    content={"event_type": str(te_type)}
                ))

        return evidence_list
