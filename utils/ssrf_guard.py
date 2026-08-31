import urllib.parse
import urllib.request
import socket
import ipaddress
from typing import Tuple, Optional
from utils.logger import logger

class SSRFGuard:
    """
    Mandatory SSRF Protection Guard.
    Resolves target hostnames and validates that original target and redirect destinations
    do NOT point to private, loopback, link-local, or multicast IP addresses.
    """

    PRIVATE_NETWORKS = [
        ipaddress.ip_network("0.0.0.0/8"),
        ipaddress.ip_network("127.0.0.0/8"),
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("169.254.0.0/16"),
        ipaddress.ip_network("224.0.0.0/4"),
        ipaddress.ip_network("::1/128"),
        ipaddress.ip_network("fe80::/10"),
        ipaddress.ip_network("fc00::/7"),
    ]

    @staticmethod
    def is_ip_private(ip_str: str) -> bool:
        """
        Checks if an IP string belongs to a private/loopback/link-local network.
        """
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return any(ip_obj in net for net in SSRFGuard.PRIVATE_NETWORKS) or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
        except ValueError:
            return False

    @staticmethod
    def validate_url(url: str, allow_local_explicit: bool = False) -> Tuple[bool, str]:
        """
        Validates target URL against SSRF rules.
        """
        try:
            parsed = urllib.parse.urlparse(url)
            if not parsed.scheme or parsed.scheme not in ["http", "https"]:
                return False, f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed."

            hostname = parsed.hostname
            if not hostname:
                return False, "URL missing valid hostname."

            # Allow local explicit targets (e.g., 127.0.0.1 testing) if explicitly flagged
            if allow_local_explicit and (hostname in ["127.0.0.1", "localhost"] or SSRFGuard.is_ip_private(hostname)):
                return True, "Explicit local target allowed."

            # Resolve hostname to IPv4/IPv6 address
            try:
                addr_info = socket.getaddrinfo(hostname, None)
                for family, _, _, _, sockaddr in addr_info:
                    ip_addr = sockaddr[0]
                    if SSRFGuard.is_ip_private(ip_addr) and not allow_local_explicit:
                        return False, f"Target hostname '{hostname}' resolved to private/loopback IP '{ip_addr}' (SSRF Restricted)."
            except socket.gaierror as ge:
                logger.info(f"Hostname resolution warning for SSRF check '{hostname}': {ge}")

            return True, "URL validated successfully."
        except Exception as e:
            return False, f"URL SSRF validation error: {str(e)}"
