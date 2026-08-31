import datetime
import time
from tests.base_test import BaseTest
from models.result_models import TestResult, TestStatus, TargetInfo
from engine.command_runner import CommandRunner
from parsers.traceroute_parser import TracerouteParser

class TracerouteTest(BaseTest):
    def __init__(self, max_hops: int = 30):
        super().__init__(name="Traceroute")
        self.max_hops = max_hops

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
                summary="Invalid target for Traceroute.",
                warnings=["Target validation failed prior to execution."]
            )

        # Command: tracert -d -h 30 <target> (-d skips DNS lookup for faster execution)
        cmd_args = ["tracert", "-d", "-h", str(self.max_hops), target_info.hostname]
        command_str = " ".join(cmd_args)

        exit_code, stdout_str, stderr_str, duration = CommandRunner.run_command(cmd_args, timeout=35.0)
        end_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        status, metrics, summary, warnings, recommendations = TracerouteParser.parse(
            stdout_str, target_info.hostname, exit_code
        )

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
