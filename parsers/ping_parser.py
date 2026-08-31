import re
from typing import Dict, Any, Tuple
from models.result_models import TestStatus

class PingParser:
    """
    Parses Windows CLI ping output into structured metrics.
    """

    @staticmethod
    def parse(raw_output: str, exit_code: int) -> Tuple[TestStatus, Dict[str, Any], str, list, list]:
        metrics: Dict[str, Any] = {
            "packets_sent": 0,
            "packets_received": 0,
            "packet_loss_pct": 100.0,
            "min_latency_ms": None,
            "avg_latency_ms": None,
            "max_latency_ms": None,
        }
        warnings = []
        recommendations = []

        if not raw_output or exit_code != 0:
            if "Destination host unreachable" in raw_output or "Request timed out" in raw_output or exit_code != 0:
                summary = "Host is unreachable or request timed out."
                recommendations.append("Verify target IP/hostname and ensure host is powered on and firewall permits ICMP echo requests.")
                return TestStatus.FAILED, metrics, summary, warnings, recommendations

        # Parse Packet Statistics (e.g. Packets: Sent = 4, Received = 4, Lost = 0 (0% loss))
        packets_match = re.search(
            r"Sent = (\d+),\s*Received = (\d+),\s*Lost = (\d+)\s*\(([\d.]+)%\s*loss\)",
            raw_output,
            re.IGNORECASE
        )
        if packets_match:
            metrics["packets_sent"] = int(packets_match.group(1))
            metrics["packets_received"] = int(packets_match.group(2))
            metrics["packet_loss_pct"] = float(packets_match.group(4))

        # Parse RTT Latencies (e.g. Minimum = 12ms, Maximum = 28ms, Average = 18ms)
        rtt_match = re.search(
            r"Minimum = (\d+)ms,\s*Maximum = (\d+)ms,\s*Average = (\d+)ms",
            raw_output,
            re.IGNORECASE
        )
        if rtt_match:
            metrics["min_latency_ms"] = int(rtt_match.group(1))
            metrics["max_latency_ms"] = int(rtt_match.group(2))
            metrics["avg_latency_ms"] = int(rtt_match.group(3))

        loss = metrics["packet_loss_pct"]
        avg_lat = metrics["avg_latency_ms"]

        if metrics["packets_received"] == 0 or loss == 100.0:
            status = TestStatus.FAILED
            summary = "100% packet loss (Host Unreachable)"
            recommendations.append("Check host firewall rules, local router gateway, or ICMP blocking policies.")
        elif loss > 0.0:
            status = TestStatus.WARNING
            summary = f"{loss:.0f}% packet loss detected ({metrics['packets_received']}/{metrics['packets_sent']} received, avg {avg_lat} ms)"
            warnings.append(f"Intermittent packet loss of {loss:.0f}% observed.")
            recommendations.append("Investigate network congestion, faulty cabling, or wireless interference.")
        else:
            status = TestStatus.PASS
            summary = f"0% packet loss, avg latency {avg_lat if avg_lat is not None else 0} ms"

        return status, metrics, summary, warnings, recommendations
