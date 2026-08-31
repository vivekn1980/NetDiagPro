import datetime
import time
from tests.base_test import BaseTest
from models.result_models import TestResult, TestStatus, TargetInfo
from engine.command_runner import CommandRunner
from parsers.ping_parser import PingParser

class PingTest(BaseTest):
    def __init__(self, count: int = 4):
        super().__init__(name="Ping Execution")
        self.count = count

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
                summary="Invalid or missing target hostname for Ping test.",
                warnings=["Target validation failed prior to execution."]
            )

        # Build ping command: ping -n 4 <hostname>
        cmd_args = ["ping", "-n", str(self.count), target_info.hostname]
        command_str = " ".join(cmd_args)

        exit_code, stdout_str, stderr_str, duration = CommandRunner.run_command(cmd_args, timeout=15.0)
        end_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        status, metrics, summary, warnings, recommendations = PingParser.parse(stdout_str, exit_code)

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
