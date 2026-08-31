import os
import json
import re
import glob
import datetime
from typing import Dict, Any, List, Optional
from utils.logger import logger

class SessionRepository:
    """
    Lightweight, portable local file-based repository for persisting and loading historical diagnostic sessions.
    Maintains session snapshots under 'sessions/' directory with privacy redaction and fault-tolerant error handling.
    """
    _SESSIONS_DIR: Optional[str] = None

    @classmethod
    def get_sessions_dir(cls) -> str:
        if cls._SESSIONS_DIR is None:
            # Base directory relative to project root / executable directory
            base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            cls._SESSIONS_DIR = os.path.join(base_dir, "sessions")

        try:
            os.makedirs(cls._SESSIONS_DIR, exist_ok=True)
        except Exception as e:
            logger.warning(f"Could not create sessions directory '{cls._SESSIONS_DIR}': {e}")
        return cls._SESSIONS_DIR

    @classmethod
    def save_session(cls, session: Any) -> bool:
        """
        Saves a DiagnosticSession (or session dict) safely to disk.
        """
        try:
            sessions_dir = cls.get_sessions_dir()
            if not os.path.exists(sessions_dir):
                return False

            if hasattr(session, "to_dict"):
                session_dict = session.to_dict(redact_sensitive=True)
            elif isinstance(session, dict):
                session_dict = session
            else:
                return False

            session_id = session_dict.get("session_id", "unknown")
            hostname = session_dict.get("hostname", "unknown_target") or "target"
            clean_host = re.sub(r'[^a-zA-Z0-9_-]', '_', hostname)
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

            filename = f"session_{clean_host}_{timestamp}_{session_id[:8]}.json"
            filepath = os.path.join(sessions_dir, filename)

            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(session_dict, f, indent=2)

            logger.info(f"Saved historical session snapshot to: {filepath}")
            return True
        except Exception as e:
            logger.warning(f"Failed to save historical session snapshot: {e}")
            return False

    @classmethod
    def load_previous_session(cls, target_hostname: str, current_session_id: str = "") -> Optional[Dict[str, Any]]:
        """
        Finds and returns the most recent comparable completed session for the specified target hostname.
        """
        try:
            sessions_dir = cls.get_sessions_dir()
            if not os.path.exists(sessions_dir):
                return None

            pattern = os.path.join(sessions_dir, "*.json")
            session_files = glob.glob(pattern)

            if not session_files:
                return None

            matching_sessions: List[Tuple[str, Dict[str, Any]]] = []
            target_norm = target_hostname.strip().lower()

            for filepath in session_files:
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        data = json.load(f)

                    if not isinstance(data, dict):
                        continue

                    sess_id = data.get("session_id", "")
                    if current_session_id and sess_id == current_session_id:
                        continue

                    # Check target hostname match
                    sess_host = (data.get("hostname") or data.get("target_input") or "").strip().lower()
                    target_info = data.get("target", {})
                    if isinstance(target_info, dict) and target_info.get("hostname"):
                        sess_host = target_info.get("hostname", "").strip().lower()

                    if sess_host == target_norm or sess_host in target_norm or target_norm in sess_host:
                        created_at = data.get("completed_at") or data.get("created_at") or ""
                        matching_sessions.append((created_at, data))
                except Exception as file_err:
                    logger.debug(f"Could not read session snapshot file '{filepath}': {file_err}")
                    continue

            if not matching_sessions:
                return None

            # Sort by timestamp descending
            matching_sessions.sort(key=lambda x: x[0], reverse=True)
            return matching_sessions[0][1]

        except Exception as e:
            logger.warning(f"Failed to load previous session for target '{target_hostname}': {e}")
            return None

    @classmethod
    def list_sessions(cls) -> List[Dict[str, Any]]:
        """
        Lists all saved historical session snapshots.
        """
        sessions = []
        try:
            sessions_dir = cls.get_sessions_dir()
            if not os.path.exists(sessions_dir):
                return []

            for filepath in glob.glob(os.path.join(sessions_dir, "*.json")):
                try:
                    with open(filepath, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if isinstance(data, dict):
                        sessions.append(data)
                except Exception:
                    continue
        except Exception as e:
            logger.warning(f"Error listing session history: {e}")
        return sessions

    @classmethod
    def clear_history(cls) -> bool:
        """
        Clears all stored historical session JSON files.
        """
        try:
            sessions_dir = cls.get_sessions_dir()
            if os.path.exists(sessions_dir):
                for filepath in glob.glob(os.path.join(sessions_dir, "*.json")):
                    try:
                        os.remove(filepath)
                    except Exception:
                        pass
            return True
        except Exception as e:
            logger.warning(f"Error clearing session history: {e}")
            return False
