import time
import re
import socket
import datetime
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from engine.command_runner import CommandRunner
from utils.logger import logger

class AdvancedDNSTest:
    """
    Phase 4A: Advanced DNS Record Analyzer.
    Queries A, AAAA, CNAME, NS, MX, TXT, and SOA records via stdlib socket
    and native Windows nslookup CLI parsing.
    """
    def __init__(self):
        self.name = "Advanced DNS Analysis"

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()
        hostname = target_info.hostname

        logger.info(f"Initiating Advanced DNS Analysis for '{hostname}'")

        records: Dict[str, Any] = {
            "A": [],
            "AAAA": [],
            "CNAME": [],
            "NS": [],
            "MX": [],
            "TXT": [],
            "SOA": None,
            "cname_chain": [],
            "dual_stack_supported": False,
            "lookup_duration_ms": 0.0
        }

        # 1. Stdlib IPv4 / IPv6 Resolution
        try:
            addr_info = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for item in addr_info:
                family = item[0]
                ip_addr = item[4][0]
                if family == socket.AF_INET and ip_addr not in records["A"]:
                    records["A"].append(ip_addr)
                elif family == socket.AF_INET6 and ip_addr not in records["AAAA"]:
                    records["AAAA"].append(ip_addr)
        except Exception as e:
            logger.warning(f"socket.getaddrinfo failed for '{hostname}': {e}")

        # 2. Query record types via native Windows nslookup CLI
        record_types = ["A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA"]
        raw_outputs = []

        for r_type in record_types:
            cmd_args = ["nslookup", f"-type={r_type}", hostname]
            exit_code, stdout_str, stderr_str, dur = CommandRunner.run_command(cmd_args, timeout=8.0)
            if stdout_str:
                raw_outputs.append(f"=== NSLOOKUP TYPE={r_type} ===\n{stdout_str}")
                self._parse_nslookup_type(r_type, stdout_str, records)

        duration = time.time() - start_t
        records["lookup_duration_ms"] = round(duration * 1000.0, 2)
        records["dual_stack_supported"] = bool(records["A"] and records["AAAA"])

        # Determine test status
        total_records_found = len(records["A"]) + len(records["AAAA"]) + len(records["CNAME"]) + len(records["NS"]) + len(records["MX"]) + len(records["TXT"]) + (1 if records["SOA"] else 0)

        if total_records_found > 0:
            status = TestStatus.PASS
            summary = f"Retrieved {total_records_found} record(s): {len(records['A'])} A, {len(records['AAAA'])} AAAA, {len(records['CNAME'])} CNAME, {len(records['NS'])} NS, {len(records['MX'])} MX, {len(records['TXT'])} TXT."
        else:
            status = TestStatus.FAILED
            summary = f"Failed to resolve DNS records for '{hostname}' (NXDOMAIN or DNS Server Unreachable)."

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command=f"nslookup -type=<ALL> {hostname}",
            exit_code=0 if status == TestStatus.PASS else 1,
            raw_output="\n\n".join(raw_outputs),
            summary=summary,
            metrics=records
        )

    def _parse_nslookup_type(self, r_type: str, raw_output: str, records: Dict[str, Any]):
        """
        Safely parses Windows nslookup output lines for specific record types.
        """
        lines = [line.strip() for line in raw_output.splitlines() if line.strip()]

        for line in lines:
            if "Address:" in line or "Addresses:" in line:
                m = re.search(r"(?:Address|Addresses):\s*([0-9a-fA-F\.:]+)", line)
                if m:
                    ip = m.group(1).strip()
                    if ":" in ip and ip not in records["AAAA"]:
                        records["AAAA"].append(ip)
                    elif "." in ip and ip not in records["A"]:
                        records["A"].append(ip)

            elif "canonical name" in line.lower() or "cname" in line.lower():
                m = re.search(r"(?:canonical name|cname)\s*=\s*([^\s]+)", line, re.IGNORECASE)
                if m:
                    cname = m.group(1).rstrip(".")
                    if cname not in records["CNAME"]:
                        records["CNAME"].append(cname)
                    if cname not in records["cname_chain"]:
                        records["cname_chain"].append(cname)

            elif "nameserver" in line.lower() or "ns" in line.lower():
                m = re.search(r"(?:nameserver|ns)\s*=\s*([^\s]+)", line, re.IGNORECASE)
                if m:
                    ns = m.group(1).rstrip(".")
                    if ns not in records["NS"]:
                        records["NS"].append(ns)

            elif "mail exchanger" in line.lower() or "preference" in line.lower():
                m_host = re.search(r"mail exchanger\s*=\s*([^\s,]+)", line, re.IGNORECASE)
                m_pref = re.search(r"preference\s*=\s*(\d+)", line, re.IGNORECASE)
                if m_host:
                    pref = int(m_pref.group(1)) if m_pref else 10
                    mx_host = m_host.group(1).rstrip(".")
                    mx_entry = {"preference": pref, "host": mx_host}
                    if mx_entry not in records["MX"]:
                        records["MX"].append(mx_entry)

            elif "text" in line.lower() or "txt" in line.lower() or "v=spf1" in line.lower():
                m = re.search(r"text\s*=\s*\"?([^\"]+)\"?", line, re.IGNORECASE)
                if m:
                    txt_val = m.group(1)
                    if txt_val not in records["TXT"]:
                        records["TXT"].append(txt_val)
                elif "v=spf1" in line.lower():
                    txt_val = line.strip('"')
                    if txt_val not in records["TXT"]:
                        records["TXT"].append(txt_val)

            if "primary name server" in line.lower() or "primary" in line.lower():
                m_primary = re.search(r"primary name server\s*=\s*([^\s]+)", line, re.IGNORECASE)
                m_mail = re.search(r"responsible mail addr\s*=\s*([^\s]+)", line, re.IGNORECASE)
                if m_primary:
                    if not records["SOA"]:
                        records["SOA"] = {}
                    records["SOA"]["primary_ns"] = m_primary.group(1).rstrip(".")
                if m_mail:
                    if not records["SOA"]:
                        records["SOA"] = {}
                    records["SOA"]["admin_email"] = m_mail.group(1).rstrip(".")
