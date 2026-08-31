import re
from typing import Dict, Any, Tuple, List
from models.result_models import TestStatus

class TracerouteParser:
    """
    Parses Windows tracert CLI output into structured hop metrics.
    """

    @staticmethod
    def parse(raw_output: str, target_host: str, exit_code: int) -> Tuple[TestStatus, Dict[str, Any], str, List[str], List[str]]:
        hops: List[Dict[str, Any]] = []
        warnings = []
        recommendations = []

        # Example line: 1     2 ms     1 ms     1 ms  192.168.1.1
        # Example line: 5     *        *        *     Request timed out.
        # Example line: 3   <1 ms    <1 ms    <1 ms  10.0.0.1
        line_regex = re.compile(
            r"^\s*(\d+)\s+([\d\s\*\<\>ms]+?)\s+([a-zA-Z0-9\.\:\-]+|\*|Request timed out\.?)$"
        )

        timeout_count = 0

        for line in raw_output.splitlines():
            line_clean = line.strip()
            # Match hop line starting with hop number
            if not line_clean or not line_clean[0].isdigit():
                continue

            parts = line_clean.split(maxsplit=4)
            if len(parts) >= 2 and parts[0].isdigit():
                hop_num = int(parts[0])
                rest = " ".join(parts[1:])
                
                # Check for timeout line
                if "*" in rest or "Request timed out" in rest:
                    is_timeout = True
                    ip_or_host = "*"
                    latencies = ["*"]
                    timeout_count += 1
                else:
                    is_timeout = False
                    # Extract IP / hostname at end of line
                    tokens = rest.split()
                    ip_or_host = tokens[-1]
                    latencies = tokens[:-1]

                hops.append({
                    "hop": hop_num,
                    "target": ip_or_host,
                    "latencies": latencies,
                    "timed_out": is_timeout
                })

        hop_count = len(hops)
        final_reached = False
        if hops:
            last_hop = hops[-1]
            if not last_hop["timed_out"]:
                final_reached = True

        metrics: Dict[str, Any] = {
            "hop_count": hop_count,
            "timeout_hops": timeout_count,
            "final_destination_reached": final_reached,
            "hops": hops,
        }

        if hop_count == 0:
            status = TestStatus.FAILED
            summary = "Traceroute failed to initialize or execute."
            recommendations.append("Ensure target hostname is valid and ICMP outbound traffic is permitted by firewall.")
        elif not final_reached and timeout_count == hop_count:
            status = TestStatus.FAILED
            summary = f"Traceroute timed out on all {hop_count} hops."
            warnings.append("All hops timed out. Network pathway or destination firewall is blocking probe packets.")
        elif timeout_count > 0:
            status = TestStatus.WARNING if not final_reached else TestStatus.PASS
            summary = f"Reached destination in {hop_count} hops ({timeout_count} intermediate timeouts)"
            if not final_reached:
                warnings.append("Target destination was not reached within maximum hop limit.")
        else:
            status = TestStatus.PASS
            summary = f"Completed trace to destination in {hop_count} hops."

        return status, metrics, summary, warnings, recommendations
