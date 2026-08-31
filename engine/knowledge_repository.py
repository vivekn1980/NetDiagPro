import os
import json
import uuid
import datetime
from typing import List, Dict, Any, Optional

from models.knowledge_models import KnowledgePattern
from utils.logger import logger

class KnowledgeRepository:
    """
    Manages local JSON persistence for KnowledgePattern objects under sessions/knowledge/.
    Includes atomic file writes, missing directory tolerance, corrupted JSON handling,
    search, import, and export capabilities.
    """

    def __init__(self, storage_dir: Optional[str] = None):
        if not storage_dir:
            project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            storage_dir = os.path.join(project_root, "sessions", "knowledge")

        self.storage_dir = storage_dir
        os.makedirs(self.storage_dir, exist_ok=True)

    def _get_pattern_filepath(self, pattern_id: str) -> str:
        safe_id = "".join(c for c in pattern_id if c.isalnum() or c in ("-", "_"))
        return os.path.join(self.storage_dir, f"pattern_{safe_id}.json")

    def save_pattern(self, pattern: KnowledgePattern, redact: bool = False) -> bool:
        try:
            os.makedirs(self.storage_dir, exist_ok=True)
            filepath = self._get_pattern_filepath(pattern.pattern_id)
            temp_filepath = f"{filepath}.tmp_{uuid.uuid4().hex[:6]}"

            pattern.updated_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            data_dict = pattern.to_dict(redact_sensitive=redact)

            with open(temp_filepath, "w", encoding="utf-8") as f:
                json.dump(data_dict, f, indent=2, ensure_ascii=False)

            os.replace(temp_filepath, filepath)
            logger.info(f"Saved knowledge pattern {pattern.pattern_id} to {filepath}")
            return True

        except Exception as err:
            logger.error(f"Failed to save knowledge pattern {pattern.pattern_id}: {err}", exc_info=True)
            if 'temp_filepath' in locals() and os.path.exists(temp_filepath):
                try:
                    os.remove(temp_filepath)
                except Exception:
                    pass
            return False

    def load_pattern(self, pattern_id: str) -> Optional[KnowledgePattern]:
        filepath = self._get_pattern_filepath(pattern_id)
        if not os.path.exists(filepath):
            logger.warning(f"Knowledge pattern file not found: {filepath}")
            return None

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
            return KnowledgePattern.from_dict(data)
        except Exception as err:
            logger.error(f"Error loading corrupted knowledge pattern {filepath}: {err}", exc_info=True)
            return None

    def list_patterns(self) -> List[KnowledgePattern]:
        patterns: List[KnowledgePattern] = []
        if not os.path.exists(self.storage_dir):
            return patterns

        try:
            for fname in os.listdir(self.storage_dir):
                if fname.startswith("pattern_") and fname.endswith(".json"):
                    fpath = os.path.join(self.storage_dir, fname)
                    try:
                        with open(fpath, "r", encoding="utf-8") as f:
                            data = json.load(f)
                        patterns.append(KnowledgePattern.from_dict(data))
                    except Exception as err:
                        logger.warning(f"Corrupt knowledge pattern file skipped '{fname}': {err}")
        except Exception as err:
            logger.error(f"Error listing knowledge patterns in {self.storage_dir}: {err}", exc_info=True)

        patterns.sort(key=lambda x: x.updated_at, reverse=True)
        return patterns

    def delete_pattern(self, pattern_id: str) -> bool:
        filepath = self._get_pattern_filepath(pattern_id)
        if os.path.exists(filepath):
            try:
                os.remove(filepath)
                logger.info(f"Deleted knowledge pattern file {filepath}")
                return True
            except Exception as err:
                logger.error(f"Failed to delete knowledge pattern file {filepath}: {err}")
                return False
        return False

    def search_patterns(self, query: str) -> List[KnowledgePattern]:
        all_patterns = self.list_patterns()
        if not query or not query.strip():
            return all_patterns

        q_clean = query.strip().lower()
        results = []
        for p in all_patterns:
            comb = f"{p.title} {p.description} {p.category} {p.root_cause} {' '.join(p.symptoms)} {' '.join(p.tags)}".lower()
            if q_clean in comb:
                results.append(p)

        return results

    def clear_patterns(self) -> bool:
        if not os.path.exists(self.storage_dir):
            return True
        try:
            for fname in os.listdir(self.storage_dir):
                if fname.startswith("pattern_") and fname.endswith(".json"):
                    os.remove(os.path.join(self.storage_dir, fname))
            return True
        except Exception as err:
            logger.error(f"Error clearing knowledge patterns directory: {err}")
            return False

    def export_patterns(self, export_filepath: str, redact: bool = True) -> bool:
        try:
            patterns = self.list_patterns()
            serialized = [p.to_dict(redact_sensitive=redact) for p in patterns]
            os.makedirs(os.path.dirname(os.path.abspath(export_filepath)), exist_ok=True)
            with open(export_filepath, "w", encoding="utf-8") as f:
                json.dump({"knowledge_patterns": serialized, "exported_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}, f, indent=2, ensure_ascii=False)
            logger.info(f"Exported {len(patterns)} knowledge patterns to {export_filepath}")
            return True
        except Exception as err:
            logger.error(f"Failed to export knowledge patterns: {err}", exc_info=True)
            return False

    def import_patterns(self, import_filepath: str) -> int:
        if not os.path.exists(import_filepath):
            logger.warning(f"Import file not found: {import_filepath}")
            return 0

        imported_count = 0
        try:
            with open(import_filepath, "r", encoding="utf-8") as f:
                data = json.load(f)

            raw_patterns = data.get("knowledge_patterns", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
            for p_dict in raw_patterns:
                if isinstance(p_dict, dict):
                    pat = KnowledgePattern.from_dict(p_dict)
                    if self.save_pattern(pat):
                        imported_count += 1
            logger.info(f"Successfully imported {imported_count} knowledge patterns from {import_filepath}")
        except Exception as err:
            logger.error(f"Failed to import knowledge patterns from {import_filepath}: {err}", exc_info=True)

        return imported_count
