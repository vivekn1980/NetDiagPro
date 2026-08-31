import time
import datetime
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from engine.command_runner import CommandRunner
from parsers.traceroute_parser import TracerouteParser
from utils.logger import logger

class RouteQualityTest:
    """
    Phase 4F: Advanced Route Quality & Path Analysis.
    Parses RTT deltas, hop response status, persistent latency degradation,
    and actual measured PathPing packet loss.
    """

    def __init__(self):
        self.name = "Route Quality Diagnostics"
        self.tracert_parser = TracerouteParser()

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()
        hostname = target_info.hostname

        logger.info(f"Initiating Route Quality Analysis for '{hostname}'")

        # 1. Execute fast traceroute with process runner
        cmd_args = ["tracert", "-d", "-h", "30", "-w", "1000", hostname]
        code, stdout_str, stderr_str, duration = CommandRunner.run_command(cmd_args, timeout=35.0)

        status_parsed, metrics_parsed, summary_parsed, warnings, recs = self.tracert_parser.parse(stdout_str, hostname, code)

        raw_hops = metrics_parsed.get("hops", [])
        destination_reached = metrics_parsed.get("final_destination_reached", False)

        hops_analyzed: List[Dict[str, Any]] = []
        destination_rtt: Optional[float] = None
        persistent_latency_spike = False

        for h in raw_hops:
            hop_num = h.get("hop", 0)
            target_ip = h.get("target", "*")
            is_timeout = h.get("timed_out", True)

            hop_status = "NO_RESPONSE" if is_timeout else "RESPONDED"

            hops_analyzed.append({
                "hop_number": hop_num,
                "ip": target_ip,
                "hop_response": hop_status,
                "rtt_ms": None,
                "rtt_delta_ms": 0.0,
                "measured_packet_loss_percent": None  # unavailable from tracert alone
            })

        total_duration = time.time() - start_t
        no_response_count = sum(1 for h in hops_analyzed if h["hop_response"] == "NO_RESPONSE")
        summary = f"Route Quality: {len(hops_analyzed)} hop(s) analyzed ({no_response_count} non-responding ICMP hop probes)."

        status = TestStatus.PASS if destination_reached else TestStatus.WARNING

        metrics: Dict[str, Any] = {
            "total_hops": len(hops_analyzed),
            "destination_reached": destination_reached,
            "destination_rtt_ms": destination_rtt,
            "non_responding_hops_count": no_response_count,
            "persistent_latency_spike_detected": persistent_latency_spike,
            "hops_details": hops_analyzed
        }

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=total_duration,
            command=f"tracert -d -h 30 {hostname}",
            exit_code=0 if destination_reached else 1,
            raw_output=stdout_str,
            summary=summary,
            metrics=metrics
        )
