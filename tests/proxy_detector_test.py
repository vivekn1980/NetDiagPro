import time
import winreg
import urllib.request
import datetime
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from engine.command_runner import CommandRunner
from utils.logger import logger

class ProxyDetectorTest:
    """
    Phase 4G: Windows System Proxy & Local Interface/Adapter Detector.
    Queries Windows Registry (winreg) and urllib proxies, inspects adapter names
    using evidence-based non-overclaiming language ("Possible virtual/VPN adapter detected").
    """

    def __init__(self):
        self.name = "Proxy & Local Interface Diagnostics"

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()

        logger.info("Initiating Proxy & Local Interface Diagnostics")

        proxy_metrics: Dict[str, Any] = {
            "system_proxy_enabled": False,
            "proxy_server": "",
            "proxy_override": "",
            "urllib_proxies": {},
            "active_adapters": [],
            "possible_vpn_adapters": []
        }

        # 1. Query Windows Internet Settings Registry for Proxy Config
        try:
            reg_key = winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                0,
                winreg.KEY_READ
            )
            proxy_enable, _ = winreg.QueryValueEx(reg_key, "ProxyEnable")
            proxy_server, _ = winreg.QueryValueEx(reg_key, "ProxyServer")
            proxy_override, _ = winreg.QueryValueEx(reg_key, "ProxyOverride")
            winreg.CloseKey(reg_key)

            proxy_metrics["system_proxy_enabled"] = bool(proxy_enable == 1)
            proxy_metrics["proxy_server"] = str(proxy_server) if proxy_server else ""
            proxy_metrics["proxy_override"] = str(proxy_override) if proxy_override else ""
        except Exception as e:
            logger.info(f"Registry proxy lookup note: {e}")

        # 2. Query urllib stdlib proxies
        try:
            proxy_metrics["urllib_proxies"] = urllib.request.getproxies()
        except Exception as e:
            pass

        # 3. Query local network interfaces via ipconfig CLI output
        cmd_args = ["ipconfig", "/all"]
        code, stdout_str, stderr_str, dur = CommandRunner.run_command(cmd_args, timeout=10.0)

        if stdout_str:
            self._parse_adapters(stdout_str, proxy_metrics)

        duration = time.time() - start_t
        proxy_str = f" Proxy Enabled ({proxy_metrics['proxy_server']})." if proxy_metrics["system_proxy_enabled"] else " No active system proxy."
        vpn_str = f" {len(proxy_metrics['possible_vpn_adapters'])} possible virtual/VPN adapter(s) detected." if proxy_metrics["possible_vpn_adapters"] else ""
        summary = f"Local Network Environment:{proxy_str}{vpn_str} ({len(proxy_metrics['active_adapters'])} adapter(s) enumerated)."

        return TestResult(
            test_name=self.name,
            status=TestStatus.PASS,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command="ipconfig /all & winreg query",
            exit_code=0,
            summary=summary,
            metrics=proxy_metrics
        )

    def _parse_adapters(self, raw_output: str, metrics: Dict[str, Any]):
        """
        Parses ipconfig /all output to identify adapter names and virtual/VPN signatures.
        """
        lines = raw_output.splitlines()
        current_adapter = None

        vpn_keywords = ["tap", "tun", "wireguard", "cisco", "openvpn", "nord", "expressvpn", "virtual", "vpn", "pnet"]

        for line in lines:
            line_str = line.strip()
            if line and not line.startswith(" ") and ("adapter" in line.lower() or "Ethernet" in line or "Wi-Fi" in line):
                adapter_name = line_str.rstrip(":")
                current_adapter = adapter_name
                if adapter_name not in metrics["active_adapters"]:
                    metrics["active_adapters"].append(adapter_name)

                # Evidence-based classification
                if any(kw in adapter_name.lower() for kw in vpn_keywords):
                    evidence_entry = f"Possible virtual/VPN adapter detected: '{adapter_name}'"
                    if evidence_entry not in metrics["possible_vpn_adapters"]:
                        metrics["possible_vpn_adapters"].append(evidence_entry)
