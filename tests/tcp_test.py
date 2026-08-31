import datetime
import socket
import time
from typing import Dict, Any, Optional, Tuple
from tests.base_test import BaseTest
from models.result_models import TestResult, TestStatus, TargetInfo

class TCPTest(BaseTest):
    """
    Tests TCP socket connectivity to specified host and port using standard socket calls.
    """
    def __init__(self, port: Optional[int] = None, timeout: float = 5.0):
        super().__init__(name="TCP Connectivity")
        self.custom_port = port
        self.timeout = timeout

    def test_tcp(self, host: str, port: int) -> Tuple[bool, float, str]:
        """
        Low-level socket connection test.
        
        Returns:
            Tuple of (is_connected, duration_seconds, error_message)
        """
        start = time.time()
        try:
            sock = socket.create_connection((host, port), timeout=self.timeout)
            duration = time.time() - start
            sock.close()
            return True, duration, ""
        except socket.timeout:
            duration = time.time() - start
            return False, duration, f"Connection to {host}:{port} timed out after {self.timeout}s"
        except ConnectionRefusedError:
            duration = time.time() - start
            return False, duration, f"Connection refused by {host}:{port}"
        except Exception as e:
            duration = time.time() - start
            return False, duration, str(e)

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if not target_info.is_valid or not target_info.hostname:
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=0.0,
                command="",
                summary="Invalid target for TCP connectivity test.",
                warnings=["Target validation failed prior to execution."]
            )

        # Determine target port
        target_port = self.custom_port if self.custom_port is not None else target_info.port
        if not target_port:
            target_port = 443 if target_info.scheme == "https" else 80

        success, duration, error_msg = self.test_tcp(target_info.hostname, target_port)
        end_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        metrics: Dict[str, Any] = {
            "host": target_info.hostname,
            "port": target_port,
            "connected": success,
            "connection_time_ms": round(duration * 1000, 2),
            "error": error_msg
        }

        if success:
            status = TestStatus.PASS
            summary = f"Successfully connected to {target_info.hostname}:{target_port} in {metrics['connection_time_ms']} ms"
            warnings = []
            recommendations = []
        else:
            status = TestStatus.FAILED
            summary = f"Failed to connect to {target_info.hostname}:{target_port} ({error_msg})"
            warnings = [f"TCP port {target_port} connection failed."]
            recommendations = [
                f"Verify service on port {target_port} is active.",
                "Check firewall rules and network routing policies."
            ]

        raw_output = f"TCP Connect Test:\nHost: {target_info.hostname}\nPort: {target_port}\nResult: {'SUCCESS' if success else 'FAILED'}\nLatency: {metrics['connection_time_ms']} ms\nError: {error_msg if error_msg else 'None'}"

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=end_time_str,
            duration=duration,
            command=f"tcp_connect({target_info.hostname}:{target_port})",
            exit_code=0 if success else 1,
            raw_output=raw_output,
            error_output=error_msg,
            summary=summary,
            warnings=warnings,
            recommendations=recommendations,
            metrics=metrics
        )
