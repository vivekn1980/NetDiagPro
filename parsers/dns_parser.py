import re
from typing import Dict, Any, Tuple, List
from models.result_models import TestStatus

class DNSParser:
    """
    Parses Windows nslookup CLI output and Python socket resolution data.
    """

    @staticmethod
    def parse(
        raw_nslookup_output: str,
        socket_ips: List[str],
        exit_code: int
    ) -> Tuple[TestStatus, Dict[str, Any], str, List[str], List[str]]:
        metrics: Dict[str, Any] = {
            "dns_server": "Unknown",
            "resolved_ips": list(set(socket_ips)),
            "ipv4_addresses": [],
            "ipv6_addresses": [],
        }
        warnings = []
        recommendations = []

        # Parse DNS server from nslookup output (e.g. Server:  UnKnown / Address:  192.168.1.1)
        server_match = re.search(r"Server:\s*(.+)", raw_nslookup_output, re.IGNORECASE)
        if server_match:
            metrics["dns_server"] = server_match.group(1).strip()

        # Parse IP addresses from nslookup output if socket failed
        addresses_found = set(socket_ips)
        for line in raw_nslookup_output.splitlines():
            line_str = line.strip()
            if line_str.startswith("Address:") or line_str.startswith("Addresses:"):
                parts = line_str.split(":", 1)
                if len(parts) > 1:
                    ip_candidate = parts[1].strip()
                    if ip_candidate and not ip_candidate.startswith("127.0.0."):
                        addresses_found.add(ip_candidate)

        # Categorize IPv4 and IPv6
        ipv4_list = [ip for ip in addresses_found if ":" not in ip]
        ipv6_list = [ip for ip in addresses_found if ":" in ip]

        metrics["resolved_ips"] = sorted(list(addresses_found))
        metrics["ipv4_addresses"] = sorted(ipv4_list)
        metrics["ipv6_addresses"] = sorted(ipv6_list)

        if not addresses_found:
            status = TestStatus.FAILED
            summary = "DNS Resolution Failed (Name or service not known)"
            warnings.append("Could not resolve domain name to an IP address.")
            recommendations.append("Check DNS server settings, domain spelling, or internet connection.")
        else:
            status = TestStatus.PASS
            ip_summary_str = ", ".join(metrics["resolved_ips"][:3])
            if len(metrics["resolved_ips"]) > 3:
                ip_summary_str += f" (+{len(metrics['resolved_ips']) - 3} more)"
            summary = f"Resolved {len(metrics['resolved_ips'])} IP(s): {ip_summary_str} via Server [{metrics['dns_server']}]"

        return status, metrics, summary, warnings, recommendations
