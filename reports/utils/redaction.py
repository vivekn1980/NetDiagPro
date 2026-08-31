import ipaddress
import re
from typing import Dict, Any, List, Union

MAC_REGEX = re.compile(r"([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})")
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

class SensitiveDataRedactor:
    """
    Utility for redacting local network configuration, MAC addresses,
    and private IP blocks while preserving public diagnostic targets.
    Operates on a presentation copy; never mutates original TestResult objects.
    """

    @staticmethod
    def redact_text(text: str, public_target_host: str = "") -> str:
        if not text:
            return ""

        redacted = text

        # 1. Redact MAC addresses
        redacted = MAC_REGEX.sub("XX-XX-XX-XX-XX-XX", redacted)

        # 2. Redact Private IP Addresses using ipaddress module
        def replace_ip(match):
            ip_str = match.group(0)
            # Skip if match is the public target host
            if public_target_host and ip_str == public_target_host:
                return ip_str
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                    parts = ip_str.split(".")
                    return f"{parts[0]}.{parts[1]}.X.X"
            except ValueError:
                pass
            return ip_str

        redacted = IPV4_REGEX.sub(replace_ip, redacted)

        # 3. Redact local computer hostname lines in ipconfig (Host Name . . . : DESKTOP-ABC)
        redacted = re.sub(
            r"(Host Name[\s\.]*:\s*)([^\r\n]+)",
            r"\1[REDACTED_HOST]",
            redacted,
            flags=re.IGNORECASE
        )

        return redacted

    @staticmethod
    def _redact_single_dict(d: Dict[str, Any], public_target: str = "") -> Dict[str, Any]:
        r_copy = {}
        for k, v in d.items():
            if isinstance(v, str):
                r_copy[k] = SensitiveDataRedactor.redact_text(v, public_target)
            elif isinstance(v, dict):
                r_copy[k] = SensitiveDataRedactor._redact_single_dict(v, public_target)
            elif isinstance(v, list):
                r_copy[k] = [
                    SensitiveDataRedactor._redact_single_dict(item, public_target) if isinstance(item, dict)
                    else (SensitiveDataRedactor.redact_text(item, public_target) if isinstance(item, str) else item)
                    for item in v
                ]
            else:
                r_copy[k] = v
        return r_copy

    @staticmethod
    def apply_redaction(data: Union[List[Dict[str, Any]], Dict[str, Any]], public_target: str = "") -> Union[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Returns a deep presentation copy of test_results or dict with sensitive local data redacted.
        """
        if isinstance(data, dict):
            return SensitiveDataRedactor._redact_single_dict(data, public_target)
        elif isinstance(data, list):
            return [
                SensitiveDataRedactor._redact_single_dict(item, public_target) if isinstance(item, dict) else item
                for item in data
            ]
        return data
