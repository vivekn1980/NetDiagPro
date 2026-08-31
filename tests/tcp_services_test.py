import time
import socket
import datetime
import concurrent.futures
from typing import Dict, Any, List, Optional, Tuple
from models.result_models import TestResult, TestStatus, TargetInfo
from utils.logger import logger

class TCPServicesTest:
    """
    Phase 4B: Curated TCP Infrastructure Service Ports Probe.
    Safely probes 13 common enterprise service ports with 5-worker bounded concurrency.
    """

    DEFAULT_PORTS: List[Tuple[int, str]] = [
        (21, "FTP"),
        (22, "SSH"),
        (25, "SMTP"),
        (53, "DNS"),
        (80, "HTTP"),
        (110, "POP3"),
        (143, "IMAP"),
        (443, "HTTPS"),
        (587, "SMTP-Submission"),
        (993, "IMAPS"),
        (995, "POP3S"),
        (8080, "HTTP-Alt"),
        (8443, "HTTPS-Alt")
    ]

    def __init__(self, ports: Optional[List[Tuple[int, str]]] = None):
        self.name = "TCP Service Ports Diagnostics"
        self.ports = ports if ports is not None else self.DEFAULT_PORTS

    def execute(self, target_info: TargetInfo) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()
        hostname = target_info.hostname

        logger.info(f"Initiating TCP Service Ports Diagnostics for '{hostname}' across {len(self.ports)} ports")

        port_results: List[Dict[str, Any]] = []

        # Bounded concurrency: max 5 concurrent socket probes
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
            future_to_port = {
                executor.submit(self._probe_single_port, hostname, port_num, service_name): (port_num, service_name)
                for port_num, service_name in self.ports
            }
            for future in concurrent.futures.as_completed(future_to_port):
                p_num, s_name = future_to_port[future]
                try:
                    res = future.result()
                    port_results.append(res)
                except Exception as e:
                    port_results.append({
                        "port": p_num,
                        "service": s_name,
                        "status": "ERROR",
                        "latency_ms": 0.0,
                        "details": f"Probe exception: {str(e)}"
                    })

        # Sort port results by port number ascending
        port_results = sorted(port_results, key=lambda x: x["port"])

        duration = time.time() - start_t
        open_ports = [p for p in port_results if p["status"] == "OPEN"]
        refused_ports = [p for p in port_results if p["status"] == "REFUSED"]
        timed_out_ports = [p for p in port_results if p["status"] == "TIMED_OUT"]

        open_summary = ", ".join([f"{p['port']} ({p['service']})" for p in open_ports]) if open_ports else "None"
        summary = f"Probed {len(self.ports)} ports: {len(open_ports)} OPEN ({open_summary}), {len(refused_ports)} REFUSED, {len(timed_out_ports)} TIMED_OUT."

        status = TestStatus.PASS if len(open_ports) > 0 else TestStatus.WARNING

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command=f"tcp_probe({hostname}, ports={len(self.ports)})",
            exit_code=0,
            summary=summary,
            metrics={
                "probed_ports_count": len(self.ports),
                "open_ports_count": len(open_ports),
                "refused_ports_count": len(refused_ports),
                "timed_out_ports_count": len(timed_out_ports),
                "port_details": port_results
            }
        )

    def _probe_single_port(self, host: str, port: int, service: str) -> Dict[str, Any]:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(3.0)
        p_start = time.time()

        try:
            sock.connect((host, port))
            lat = round((time.time() - p_start) * 1000.0, 2)
            sock.close()
            return {
                "port": port,
                "service": service,
                "status": "OPEN",
                "latency_ms": lat,
                "details": f"TCP connection accepted on port {port} in {lat} ms."
            }
        except socket.timeout:
            sock.close()
            return {
                "port": port,
                "service": service,
                "status": "TIMED_OUT",
                "latency_ms": 3000.0,
                "details": f"TCP connection to port {port} timed out after 3.0 s."
            }
        except ConnectionRefusedError:
            sock.close()
            return {
                "port": port,
                "service": service,
                "status": "REFUSED",
                "latency_ms": round((time.time() - p_start) * 1000.0, 2),
                "details": f"TCP RST connection refused on port {port}."
            }
        except Exception as e:
            sock.close()
            return {
                "port": port,
                "service": service,
                "status": "UNREACHABLE",
                "latency_ms": 0.0,
                "details": f"Network unreachable or socket error on port {port}: {str(e)}"
            }
