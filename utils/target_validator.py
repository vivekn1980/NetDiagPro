import ipaddress
import re
from typing import Optional
from urllib.parse import urlparse
from models.result_models import TargetInfo

class TargetValidator:
    """
    Validates and normalizes diagnostic targets (domains, IPs, URLs).
    """

    @staticmethod
    def validate_and_normalize(target_input: str) -> TargetInfo:
        if not target_input or not target_input.strip():
            return TargetInfo(
                raw_input=target_input or "",
                is_valid=False,
                error_message="Target input cannot be empty."
            )

        raw = target_input.strip()

        # Check if URL scheme is present
        if "://" in raw:
            try:
                parsed = urlparse(raw)
                scheme = parsed.scheme.lower()
                if scheme not in ("http", "https"):
                    return TargetInfo(
                        raw_input=raw,
                        is_valid=False,
                        error_message=f"Unsupported URL scheme '{scheme}'. Only http and https are supported."
                    )

                hostname = parsed.hostname or ""
                port = parsed.port if parsed.port else (443 if scheme == "https" else 80)
                path = parsed.path if parsed.path else "/"
                if parsed.query:
                    path += "?" + parsed.query
            except ValueError as ve:
                return TargetInfo(
                    raw_input=raw,
                    is_valid=False,
                    error_message=f"Invalid URL target: {ve}"
                )

        else:
            # Plain hostname, domain, or IP address
            scheme = ""
            path = "/"

            # Handle host:port syntax (e.g. example.com:8080 or 8.8.8.8:443)
            if ":" in raw and not TargetValidator._is_ipv6(raw):
                parts = raw.rsplit(":", 1)
                hostname = parts[0]
                try:
                    port = int(parts[1])
                except ValueError:
                    return TargetInfo(
                        raw_input=raw,
                        is_valid=False,
                        error_message=f"Invalid port number in target: {parts[1]}"
                    )
            else:
                hostname = raw
                port = 443  # Default port for network connectivity tests on plain hostnames

        if not hostname:
            return TargetInfo(
                raw_input=raw,
                is_valid=False,
                error_message="Invalid target: Could not extract valid hostname or IP address."
            )

        # Validate if hostname is IP address or Domain Name
        ip_version = TargetValidator._get_ip_version(hostname)
        if ip_version is not None:
            return TargetInfo(
                raw_input=raw,
                hostname=hostname,
                scheme=scheme or ("https" if port == 443 else "http"),
                port=port,
                path=path,
                ip_version=ip_version,
                is_valid=True
            )

        # Validate domain format
        if TargetValidator._is_valid_domain(hostname):
            return TargetInfo(
                raw_input=raw,
                hostname=hostname.lower(),
                scheme=scheme or ("https" if port == 443 else "http"),
                port=port,
                path=path,
                ip_version=None,
                is_valid=True
            )

        return TargetInfo(
            raw_input=raw,
            is_valid=False,
            error_message=f"Invalid target format '{raw}'. Please enter a valid IP, domain (e.g., example.com), or URL."
        )

    @staticmethod
    def _is_ipv6(val: str) -> bool:
        try:
            ipaddress.IPv6Address(val.strip("[]"))
            return True
        except ValueError:
            return False

    @staticmethod
    def _get_ip_version(val: str) -> Optional[int]:
        cleaned = val.strip("[]")
        try:
            ip = ipaddress.ip_address(cleaned)
            return ip.version
        except ValueError:
            return None

    @staticmethod
    def _is_valid_domain(val: str) -> bool:
        if len(val) > 253 or not val:
            return False
        if val.endswith("."):
            val = val[:-1]
        domain_regex = re.compile(
            r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
        )
        return bool(domain_regex.match(val)) or val.lower() == "localhost"
