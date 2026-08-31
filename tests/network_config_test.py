import datetime
import time
from tests.base_test import BaseTest
from models.result_models import TestResult, TestStatus, TargetInfo
from engine.command_runner import CommandRunner
from parsers.ipconfig_parser import IPConfigParser

class NetworkConfigTest(BaseTest):
    def __init__(self):
        super().__init__(name="Local Network Configuration")

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Command: ipconfig /all
        cmd_args = ["ipconfig", "/all"]
        command_str = " ".join(cmd_args)

        exit_code, stdout_str, stderr_str, duration = CommandRunner.run_command(cmd_args, timeout=10.0)
        end_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        status, metrics, summary, warnings, recommendations = IPConfigParser.parse(
            stdout_str, exit_code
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
