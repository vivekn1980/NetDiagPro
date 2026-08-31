import uuid
import datetime
from typing import Dict, Any, List, Optional

from models.case_models import IncidentCase
from models.knowledge_models import KnowledgePattern
from models.investigation_models import InvestigationState

class KnowledgeExtractionEngine:
    """
    Extracts structured, reusable KnowledgePattern instances from verified or closed IncidentCase objects.
    """

    @classmethod
    def extract_pattern_from_case(cls, case: IncidentCase) -> KnowledgePattern:
        symptoms: List[str] = []
        observations: List[str] = []
        rem_steps: List[Dict[str, Any]] = []
        ver_steps: List[Dict[str, Any]] = []

        # Extract symptoms & observations from evidence registry
        for ev in case.evidence_items:
            e_desc = f"{ev.title}: {ev.description}" if (ev.title and ev.description and ev.title != ev.description) else (ev.description or ev.title)
            if ev.severity in ["WARNING", "ERROR", "CRITICAL"]:
                if e_desc not in symptoms:
                    symptoms.append(e_desc)
            else:
                if e_desc not in observations:
                    observations.append(e_desc)


        # Extract remediation and verification steps
        for step in case.investigation_steps:
            rem_steps.append({
                "sequence": step.sequence,
                "title": step.title,
                "description": step.description,
                "reason": step.reason,
                "priority": step.priority,
                "status": step.status
            })
            if step.verification_method:
                ver_steps.append({
                    "step_title": step.title,
                    "verification_method": step.verification_method
                })

        # Root cause extraction
        rc_info = case.root_cause
        if isinstance(rc_info, dict):
            rc_title = rc_info.get("title", "Root cause identified during investigation.")
            rc_cat = rc_info.get("category", case.category)
        else:
            rc_title = str(rc_info) if rc_info else f"Root cause identified for {case.title}."
            rc_cat = case.category

        pattern_title = f"Pattern: {rc_title}" if rc_title else f"Knowledge Pattern for {case.title}"

        pattern = KnowledgePattern(
            title=pattern_title,
            description=case.resolution_summary or case.description or f"Verified remediation pattern for {case.target}.",
            category=rc_cat.upper() if isinstance(rc_cat, str) else "GENERAL",
            symptoms=symptoms if symptoms else [f"Degraded performance observed for {case.target}"],
            observations=observations,
            root_cause=rc_title,
            confidence="HIGH",
            severity=case.severity,
            remediation_steps=rem_steps,
            verification_steps=ver_steps,
            success_count=1 if case.state in [InvestigationState.VERIFIED, InvestigationState.CLOSED] else 0,
            failure_count=0,
            source_case_ids=[case.case_id],
            tags=list(case.tags) if case.tags else [rc_cat.lower()],
            limitations=[
                "Valid for similar network environment and configuration.",
                "Verify local system DNS, proxy, and security settings before applying changes."
            ],
            metadata={
                "extracted_from_target": case.target,
                "extracted_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            }
        )

        return pattern
