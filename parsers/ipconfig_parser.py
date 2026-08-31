import re
from typing import Dict, Any, Tuple, List
from models.result_models import TestStatus

class IPConfigParser:
    """
    Parses Windows ipconfig /all output into structured network adapter configurations.
    """

    @staticmethod
    def parse(raw_output: str, exit_code: int) -> Tuple[TestStatus, Dict[str, Any], str, List[str], List[str]]:
        adapters: List[Dict[str, Any]] = []
        warnings = []
        recommendations = []

        current_adapter: Dict[str, Any] = {}
        
        lines = raw_output.splitlines()
        for line in lines:
            line_raw = line.rstrip()
            if not line_raw:
                continue

            # Detect adapter header line e.g., "Ethernet adapter Ethernet:" or "Wireless LAN adapter Wi-Fi:"
            if not line.startswith(" ") and ("adapter" in line or "Adapter" in line):
                if current_adapter and current_adapter.get("name"):
                    adapters.append(current_adapter)
                adapter_name = line_raw.strip().rstrip(":")
                current_adapter = {
                    "name": adapter_name,
                    "description": "",
                    "mac_address": "",
                    "dhcp_enabled": False,
                    "ipv4": [],
                    "ipv6": [],
                    "subnet_mask": "",
                    "default_gateway": [],
                    "dns_servers": []
                }
                continue

            if not current_adapter:
                continue

            # Parse key-value properties
            if ":" in line_raw:
                parts = line_raw.split(":", 1)
                key = parts[0].replace(".", "").strip().lower()
                val = parts[1].strip()

                if "description" in key:
                    current_adapter["description"] = val
                elif "physical address" in key:
                    current_adapter["mac_address"] = val
                elif "dhcp enabled" in key:
                    current_adapter["dhcp_enabled"] = (val.lower() == "yes")
                elif "ipv4 address" in key or "ip address" in key:
                    ip_val = re.sub(r"\(Preferred\)", "", val).strip()
                    if ip_val:
                        current_adapter["ipv4"].append(ip_val)
                elif "ipv6 address" in key:
                    ip_val = re.sub(r"\(Preferred\)", "", val).strip()
                    if ip_val:
                        current_adapter["ipv6"].append(ip_val)
                elif "subnet mask" in key:
                    current_adapter["subnet_mask"] = val
                elif "default gateway" in key:
                    if val:
                        current_adapter["default_gateway"].append(val)
                elif "dns servers" in key:
                    if val:
                        current_adapter["dns_servers"].append(val)
            else:
                # Indented continuation lines (e.g. additional DNS servers or default gateways)
                val_cont = line_raw.strip()
                if val_cont and re.match(r"^[\d\.\:]+$", val_cont):
                    if current_adapter.get("dns_servers"):
                        current_adapter["dns_servers"].append(val_cont)

        if current_adapter and current_adapter.get("name"):
            adapters.append(current_adapter)

        # Filter active adapters that have IPv4 or IPv6 assigned
        active_adapters = [
            a for a in adapters if a["ipv4"] or a["ipv6"]
        ]

        metrics: Dict[str, Any] = {
            "total_adapters_found": len(adapters),
            "active_adapters_count": len(active_adapters),
            "adapters": active_adapters if active_adapters else adapters
        }

        if active_adapters:
            first_active = active_adapters[0]
            ipv4_str = first_active["ipv4"][0] if first_active["ipv4"] else "No IPv4"
            gw_str = first_active["default_gateway"][0] if first_active["default_gateway"] else "No Gateway"
            status = TestStatus.PASS
            summary = f"Found {len(active_adapters)} active adapter(s). Primary IP: {ipv4_str}, Gateway: {gw_str}"
        else:
            status = TestStatus.WARNING
            summary = "No active network adapters with assigned IP addresses were detected."
            warnings.append("No active network adapter found.")
            recommendations.append("Ensure network cable is connected or Wi-Fi adapter is enabled.")

        return status, metrics, summary, warnings, recommendations
