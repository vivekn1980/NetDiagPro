import os
import re

RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
}

class FilenameSanitizer:
    """
    Sanitizes target strings and timestamps into safe Windows filenames and paths.
    Prevents path traversal, invalid characters, and reserved device names.
    """

    @staticmethod
    def sanitize_filename(target_str: str, timestamp_str: str, extension: str) -> str:
        # Strip URL scheme prefix
        cleaned = re.sub(r"^https?://", "", target_str, flags=re.IGNORECASE)

        # Replace path separators, query parameters, invalid chars with underscore
        cleaned = re.sub(r"[\:\/\Wait\*\"<\>\|\?\\\s]+", "_", cleaned)
        cleaned = cleaned.strip("._")

        # Truncate hostname part to 60 chars max
        if len(cleaned) > 60:
            cleaned = cleaned[:60].rstrip("._")

        # Handle Windows reserved names
        if cleaned.upper() in RESERVED_NAMES:
            cleaned = f"target_{cleaned}"

        if not cleaned:
            cleaned = "diagnostic_target"

        # Format timestamp safely (replacing spaces and colons)
        safe_ts = timestamp_str.replace(" ", "_").replace(":", "-")

        ext = extension.lstrip(".")
        filename = f"NetDiagPro_{cleaned}_{safe_ts}.{ext}"

        # Additional pass to strip any remaining path separators or traversal tokens
        filename = os.path.basename(filename)
        filename = filename.replace("..", "_")

        return filename

    @staticmethod
    def get_safe_filepath(base_dir: str, filename: str) -> str:
        """
        Guarantees that the resolved path is strictly located inside base_dir.
        """
        # Ensure base_dir is absolute
        abs_base = os.path.abspath(base_dir)
        # Strip path components from filename to prevent traversal
        safe_name = os.path.basename(filename)
        full_path = os.path.abspath(os.path.join(abs_base, safe_name))

        # Security check: Common path prefix validation
        if not full_path.startswith(abs_base):
            raise ValueError(f"Path traversal detected! Resolved path '{full_path}' is outside base directory '{abs_base}'.")

        return full_path
