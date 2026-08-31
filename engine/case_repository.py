import os
import json
import uuid
import datetime
from typing import List, Dict, Any, Optional

from models.case_models import IncidentCase
from models.evidence_models import EvidenceItem
from models.audit_models import AuditEvent, AuditEventType
from utils.logger import logger

class CaseRepository:
    """
    Manages atomic file-based persistence for IncidentCase objects under sessions/cases/.
    Includes robust error isolation, graceful handling of missing directories and corrupt JSON,
    and automatic creation of audit trail events.
    """

    def __init__(self, storage_dir: Optional[str] = None):
        if not storage_dir:
            project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            storage_dir = os.path.join(project_root, "sessions", "cases")
        
        self.storage_dir = storage_dir
        os.makedirs(self.storage_dir, exist_ok=True)

    def _get_case_filepath(self, case_id: str) -> str:
        safe_id = "".join(c for c in case_id if c.isalnum() or c in ("-", "_"))
        return os.path.join(self.storage_dir, f"case_{safe_id}.json")

    def create_case(
        self,
        title: str = "Production Incident Case",
        target: str = "",
        session_id: str = "",
        severity: str = "MEDIUM",
        category: str = "GENERAL",
        owner: str = "L1/L2 Incident Engineer"
    ) -> IncidentCase:
        case = IncidentCase(
            title=title,
            target=target,
            session_id=session_id,
            initial_session_id=session_id,
            severity=severity,
            category=category,
            owner=owner
        )
        case.add_audit_event(
            event_type=AuditEventType.CASE_CREATED,
            message=f"Incident Case '{title}' created for target '{target}'.",
            actor=owner
        )
        self.save_case(case)
        return case

    def save_case(self, case: IncidentCase, redact: bool = False) -> bool:
        """
        Saves the IncidentCase to disk atomically using a temporary file + replace.
        """
        try:
            os.makedirs(self.storage_dir, exist_ok=True)
            filepath = self._get_case_filepath(case.case_id)
            temp_filepath = f"{filepath}.tmp_{uuid.uuid4().hex[:6]}"

            case.updated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            data_dict = case.to_dict(redact_sensitive=redact)

            with open(temp_filepath, "w", encoding="utf-8") as f:
                json.dump(data_dict, f, indent=2, ensure_ascii=False)

            os.replace(temp_filepath, filepath)
            logger.info(f"Saved case {case.case_id} to {filepath}")
            return True

        except Exception as err:
            logger.error(f"Failed to save case {case.case_id}: {err}", exc_info=True)
            if 'temp_filepath' in locals() and os.path.exists(temp_filepath):
                try:
                    os.remove(temp_filepath)
                except Exception:
                    pass
            return False

    def load_case(self, case_id: str) -> Optional[IncidentCase]:
        filepath = self._get_case_filepath(case_id)
        if not os.path.exists(filepath):
            logger.warning(f"Case file not found: {filepath}")
            return None

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)

            case = IncidentCase.from_dict(data)
            case.add_audit_event(
                event_type=AuditEventType.CASE_OPENED,
                message=f"Case '{case.title}' opened from disk repository."
            )
            return case

        except Exception as err:
            logger.error(f"Error loading corrupted case file {filepath}: {err}", exc_info=True)
            return None

    def list_cases(self) -> List[Dict[str, Any]]:
        cases_summary: List[Dict[str, Any]] = []
        if not os.path.exists(self.storage_dir):
            return cases_summary

        try:
            for fname in os.listdir(self.storage_dir):
                if fname.startswith("case_") and fname.endswith(".json"):
                    fpath = os.path.join(self.storage_dir, fname)
                    try:
                        with open(fpath, "r", encoding="utf-8") as f:
                            data = json.load(f)
                        st_val = data.get("state", "NEW")
                        cases_summary.append({
                            "case_id": data.get("case_id", ""),
                            "title": data.get("title", "Untitled Case"),
                            "target": data.get("target", ""),
                            "severity": data.get("severity", "MEDIUM"),
                            "state": st_val,
                            "created_at": data.get("created_at", ""),
                            "updated_at": data.get("updated_at", ""),
                            "evidence_count": len(data.get("evidence_items", [])),
                            "audit_count": len(data.get("audit_events", []))
                        })
                    except Exception as err:
                        logger.warning(f"Corrupt case file skipped '{fname}': {err}")
        except Exception as err:
            logger.error(f"Error listing cases in {self.storage_dir}: {err}", exc_info=True)

        # Sort by updated_at descending
        cases_summary.sort(key=lambda x: x.get("updated_at", ""), reverse=True)
        return cases_summary

    def delete_case(self, case_id: str) -> bool:
        filepath = self._get_case_filepath(case_id)
        if os.path.exists(filepath):
            try:
                os.remove(filepath)
                logger.info(f"Deleted case file {filepath}")
                return True
            except Exception as err:
                logger.error(f"Failed to delete case file {filepath}: {err}")
                return False
        return False

    def attach_session(self, case: IncidentCase, session_id: str, is_verification: bool = False) -> bool:
        if is_verification:
            case.verification_session_id = session_id
            msg = f"Attached post-remediation verification session {session_id[:8]}."
        else:
            case.session_id = session_id
            msg = f"Attached diagnostic session {session_id[:8]}."

        case.add_audit_event(
            event_type=AuditEventType.SESSION_ATTACHED,
            message=msg,
            metadata={"session_id": session_id, "is_verification": is_verification}
        )
        return self.save_case(case)

    def add_evidence(self, case: IncidentCase, item: EvidenceItem, actor: str = "System/Operator") -> bool:
        case.add_evidence(item, actor=actor)
        return self.save_case(case)

    def add_audit_event(self, case: IncidentCase, event_type: AuditEventType, message: str, actor: str = "System/Operator", metadata: Optional[Dict[str, Any]] = None) -> bool:
        case.add_audit_event(event_type=event_type, message=message, actor=actor, metadata=metadata)
        return self.save_case(case)

    def clear_cases(self) -> bool:
        if not os.path.exists(self.storage_dir):
            return True
        try:
            for fname in os.listdir(self.storage_dir):
                if fname.startswith("case_") and fname.endswith(".json"):
                    os.remove(os.path.join(self.storage_dir, fname))
            return True
        except Exception as err:
            logger.error(f"Error clearing cases directory: {err}")
            return False
