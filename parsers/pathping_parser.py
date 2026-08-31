from typing import Dict, Any, Tuple, List
from models.result_models import TestStatus

class PathPingParser:
    """
    Parses Windows pathping CLI output.
    """

    @staticmethod
    def parse(raw_output: str, exit_code: int) -> Tuple[TestStatus, Dict[str, Any], str, List[str], List[str]]:
        metrics: Dict[str, Any] = {
            "raw_lines": len(raw_output.splitlines()),
            "parsed_hops": [],
        }
        warnings = []
        recommendations = []

        if exit_code != 0 or not raw_output.strip():
            status = TestStatus.SKIPPED
            summary = "PathPing test skipped or failed to execute."
            return status, metrics, summary, warnings, recommendations

        lines = raw_output.splitlines()
        hop_data = []
        for line in lines:
            line_str = line.strip()
            if line_str and line_str[0].isdigit() and ("ms" in line_str or "%" in line_str or "*" in line_str):
                hop_data.append(line_str)

        metrics["parsed_hops"] = hop_data

        if "Computing statistics" in raw_output or hop_data:
            status = TestStatus.PASS
            summary = f"PathPing completed across {len(hop_data)} nodes."
        else:
            status = TestStatus.WARNING
            summary = "PathPing completed with incomplete telemetry."
            warnings.append("PathPing finished without generating full statistical loss breakdown.")

        return status, metrics, summary, warnings, recommendations
