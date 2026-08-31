import datetime
import socket
import time
from typing import List
from tests.base_test import BaseTest
from models.result_models import TestResult, TestStatus, TargetInfo
from engine.command_runner import CommandRunner
from parsers.dns_parser import DNSParser

class DNSTest(BaseTest):
    def __init__(self):
        super().__init__(name="DNS Resolution")

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_time = time.time()

        if not target_info.is_valid or not target_info.hostname:
            return TestResult(
                test_name=self.name,
                status=TestStatus.FAILED,
                start_time=start_time_str,
                end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=0.0,
                command="",
                summary="Invalid target for DNS resolution.",
                warnings=["Target validation failed prior to execution."]
            )

        # 1. Standard Python socket resolution (fast & native)
        socket_ips: List[str] = []
        try:
            addr_info = socket.getaddrinfo(target_info.hostname, None)
            for item in addr_info:
                ip = item[4][0]
                if ip not in socket_ips:
                    socket_ips.append(ip)
        except Exception:
            pass

        # 2. Windows nslookup command
        cmd_args = ["nslookup", target_info.hostname]
        command_str = " ".join(cmd_args)

        exit_code, stdout_str, stderr_str, duration = CommandRunner.run_command(cmd_args, timeout=10.0)
        end_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        status, metrics, summary, warnings, recommendations = DNSParser.parse(
            stdout_str, socket_ips, exit_code
        )

        # Store resolved IPs back into target_info for subsequent tests if applicable
        if metrics.get("resolved_ips"):
            target_info.resolved_ips = metrics["resolved_ips"]

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=end_time_str,
            duration=duration,
            command=command_str,
            exit_code=exit_code,
            raw_output=stdout_str,
            error_output=stderr_str,
            summary=summary,
            warnings=warnings,
            recommendations=recommendations,
            metrics=metrics
        )
