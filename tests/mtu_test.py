import time
import datetime
from typing import Dict, Any, List
from models.result_models import TestResult, TestStatus, TargetInfo
from engine.command_runner import CommandRunner
from utils.logger import logger

class MTUTest:
    """
    Phase 4E: Path MTU & ICMP Fragmentation Diagnostics.
    Performs binary search (576 to 1472 payload bytes) using Windows ping -n 1 -f -l <size>.
    Calculates IPv4 PMTU = max_payload + 28 bytes header (20 IPv4 + 8 ICMP).
    """

    def __init__(self, min_payload: int = 576, max_payload: int = 1472):
        self.name = "Path MTU & Fragmentation Diagnostics"
        self.min_payload = min_payload
        self.max_payload = max_payload

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()
        hostname = target_info.hostname

        logger.info(f"Initiating Path MTU Binary Search for '{hostname}' (range {self.min_payload}-{self.max_payload} bytes payload)")

        # First check if host responds to standard minimum payload ping
        min_ok = self._ping_payload(hostname, self.min_payload)
        if not min_ok:
            duration = time.time() - start_t
            summary = f"IPv4 Path MTU Inconclusive: Target '{hostname}' did not respond to standard {self.min_payload}-byte ICMP ping probe."
            return TestResult(
                test_name=self.name,
                status=TestStatus.WARNING,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=duration,
                command=f"ping -n 1 -f -l {self.min_payload} {hostname}",
                exit_code=0,
                summary=summary,
                metrics={
                    "ipv4_pmtu_bytes": 0,
                    "max_payload_bytes": 0,
                    "header_bytes": 28,
                    "mtu_status": "INCONCLUSIVE",
                    "details": summary
                }
            )

        # Binary search for maximum unfragmented ICMP payload size
        low = self.min_payload
        high = self.max_payload
        best_payload = self.min_payload

        while low <= high:
            mid = (low + high) // 2
            if self._ping_payload(hostname, mid):
                best_payload = mid
                low = mid + 1
            else:
                high = mid - 1

        duration = time.time() - start_t
        calculated_pmtu = best_payload + 28

        metrics: Dict[str, Any] = {
            "ipv4_pmtu_bytes": calculated_pmtu,
            "max_unfragmented_payload_bytes": best_payload,
            "ip_icmp_header_bytes": 28,
            "is_standard_ethernet": (calculated_pmtu == 1500),
            "mtu_status": "OBSERVED"
        }

        if calculated_pmtu == 1500:
            summary = f"IPv4 Path MTU observed at 1500 bytes (1472 ICMP payload + 28 bytes IPv4/ICMP header). Standard Ethernet alignment confirmed."
            status = TestStatus.PASS
        elif calculated_pmtu in [1492, 1480, 1472, 1460]:
            summary = f"IPv4 Path MTU observed at {calculated_pmtu} bytes ({best_payload} ICMP payload + 28 bytes header). This may be expected for PPPoE or tunnelled connectivity."
            status = TestStatus.PASS
        else:
            summary = f"IPv4 Path MTU observed at {calculated_pmtu} bytes ({best_payload} payload + 28 header). Reduced Path MTU observed."
            status = TestStatus.WARNING

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command=f"ping -n 1 -f -l {best_payload} {hostname}",
            exit_code=0,
            summary=summary,
            metrics=metrics
        )

    def _ping_payload(self, host: str, size: int) -> bool:
        cmd_args = ["ping", "-n", "1", "-w", "1500", "-f", "-l", str(size), host]
        code, stdout, stderr, dur = CommandRunner.run_command(cmd_args, timeout=3.0)
        
        if code == 0 and ("TTL=" in stdout or "ttl=" in stdout):
            return True
        return False
