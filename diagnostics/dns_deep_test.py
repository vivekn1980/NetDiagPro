import time
import socket
import re
import datetime
from typing import Dict, Any, List, Optional
from models.result_models import TestResult, TestStatus, TargetInfo
from models.dns_deep_models import (
    ResolverType, ResolverStatus, ResolverResult, DNSComparison, DNSDeepAnalysis
)
from utils.dns_wire import DNSWireClient
from engine.command_runner import CommandRunner
from utils.logger import logger

PUBLIC_RESOLVERS = [
    {"name": "Cloudflare", "address": "1.1.1.1", "type": ResolverType.CLOUDFLARE},
    {"name": "Google", "address": "8.8.8.8", "type": ResolverType.GOOGLE},
    {"name": "Quad9", "address": "9.9.9.9", "type": ResolverType.QUAD9}
]

class DNSDeepTest:
    """
    Sub-Phase 6E: Deep DNS Diagnostics & Optional Resolver Comparison.
    Queries system resolver & public DNS resolvers (Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9 9.9.9.9),
    performs A/AAAA/CNAME/NS/MX/TXT/SOA/DNSKEY record analysis, CNAME chain tracing,
    DNSSEC evidence detection, CDN/GeoDNS-aware consistency analysis, and latency profiling.
    """
    def __init__(self, enable_resolver_comparison: bool = True):
        self.name = "Deep DNS Diagnostics"
        self.enable_resolver_comparison = enable_resolver_comparison

    def execute(self, target_info: TargetInfo, cancel_event: Optional[Any] = None) -> TestResult:
        start_time_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        start_t = time.time()
        hostname = target_info.hostname

        logger.info(f"Initiating Deep DNS Diagnostics for '{hostname}' (Resolver Comparison: {self.enable_resolver_comparison})")

        analysis = DNSDeepAnalysis(target=hostname)

        # 1. System Resolver Detection & Query
        system_dns_ip = self._detect_system_dns_ip()
        analysis.system_resolver = system_dns_ip

        # 2. Collect Full DNS Record Types (A, AAAA, CNAME, NS, MX, TXT, SOA)
        record_types = ["A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA"]
        record_results: Dict[str, List[Any]] = {rt: [] for rt in record_types}
        record_results["SOA"] = []
        record_results["TXT_security"] = []

        # System query for record types
        for r_type in record_types:
            if cancel_event and cancel_event.is_set():
                break
            wire_res = DNSWireClient.query(hostname, record_type=r_type, server_ip=system_dns_ip, timeout=3.0, cancel_event=cancel_event)
            if wire_res.get("status") == "SUCCESS":
                for rec in wire_res.get("records", []):
                    data_val = rec.get("data")
                    if data_val and data_val not in record_results[r_type]:
                        record_results[r_type].append(data_val)

        # Fallback to nslookup / socket if system UDP to detected DNS IP was blocked
        if not record_results["A"] and not record_results["AAAA"]:
            self._fill_system_fallback(hostname, record_results)

        # Parse TXT for SPF, DKIM, DMARC evidence
        for txt in record_results.get("TXT", []):
            if "v=spf1" in txt.lower():
                record_results["TXT_security"].append(f"SPF Record: {txt}")
            elif "v=dkim1" in txt.lower():
                record_results["TXT_security"].append(f"DKIM Evidence: {txt}")
            elif "v=dmarc1" in txt.lower():
                record_results["TXT_security"].append(f"DMARC Evidence: {txt}")

        analysis.record_results = record_results

        # 3. CNAME Chain Tracing (up to 10 hops, loop detection)
        cname_chain = self._trace_cname_chain(hostname, system_dns_ip, cancel_event=cancel_event)
        analysis.cname_chain = cname_chain

        # 4. Conservative DNSSEC Evidence Detection
        dnssec_info = self._check_dnssec_evidence(hostname, system_dns_ip, cancel_event=cancel_event)
        analysis.dnssec_results = dnssec_info

        # 5. Public Resolver Comparison (System, Cloudflare, Google, Quad9)
        comparisons: List[DNSComparison] = []
        if self.enable_resolver_comparison:
            comp_a = self._execute_resolver_comparison(hostname, "A", system_dns_ip, cancel_event=cancel_event)
            comparisons.append(comp_a)

        analysis.resolver_comparisons = comparisons

        # 6. CDN & Consistency Assessment
        is_cdn = self._detect_cdn_backed(hostname, cname_chain)
        self._evaluate_consistency_and_health(analysis, is_cdn)

        duration = time.time() - start_t

        # Build execution summary and test status
        if analysis.overall_status == "PASS":
            status = TestStatus.PASS
        elif analysis.overall_status == "WARNING":
            status = TestStatus.WARNING
        else:
            status = TestStatus.FAILED

        total_recs = sum(len(record_results[k]) for k in record_results if k != "TXT_security")
        summary = f"DNS Analysis ({analysis.consistency_status}): {total_recs} record(s) resolved via System DNS [{system_dns_ip}]."
        if comparisons:
            comp = comparisons[0]
            summary += f" Resolver Latency: System {comp.resolver_results[0].response_time_ms:.0f}ms vs Public Avg {comp.average_latency_ms:.0f}ms."

        raw_telemetry = [
            f"=== DEEP DNS ANALYSIS FOR {hostname} ===",
            f"System DNS Resolver: {system_dns_ip}",
            f"Consistency Status: {analysis.consistency_status}",
            f"CDN Backed Infrastructure: {is_cdn}",
            f"CNAME Chain: {' -> '.join(cname_chain) if cname_chain else 'Direct / No CNAME'}",
            f"DNSSEC Evidence: {dnssec_info.get('summary', 'NOT_OBSERVED')}",
            f"\n--- RECORD RESULTS ---",
        ]
        for rt, vals in record_results.items():
            if vals:
                raw_telemetry.append(f"{rt}: {vals}")

        if comparisons:
            raw_telemetry.append("\n--- RESOLVER COMPARISON (Type A) ---")
            for rres in comparisons[0].resolver_results:
                raw_telemetry.append(f"{rres.resolver_name:<12} [{rres.resolver_address:<15}] | Status: {rres.status:<10} | Latency: {rres.response_time_ms:6.1f}ms | Answers: {', '.join(rres.answers)}")

        return TestResult(
            test_name=self.name,
            status=status,
            start_time=start_time_str,
            end_time=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            duration=duration,
            command=f"DeepDNS(target={hostname}, resolvers=4)",
            exit_code=0 if status != TestStatus.FAILED else 1,
            raw_output="\n".join(raw_telemetry),
            summary=summary,
            metrics=analysis.to_dict(),
            warnings=analysis.warnings,
            recommendations=analysis.recommendations
        )

    def _detect_system_dns_ip(self) -> str:
        """
        Detects primary configured system DNS resolver IP via ipconfig /all or fallback.
        """
        try:
            exit_code, stdout_str, _, _ = CommandRunner.run_command(["ipconfig", "/all"], timeout=5.0)
            if stdout_str:
                matches = re.findall(r"DNS Servers[^\:]*:\s*([0-9a-fA-F\.:]+)", stdout_str, re.IGNORECASE)
                for ip in matches:
                    ip_clean = ip.strip()
                    if ip_clean and ip_clean != "127.0.0.1" and not ip_clean.startswith("fe80"):
                        return ip_clean
        except Exception:
            pass

        # Fallback to standard Google or local resolver
        return "1.1.1.1"

    def _fill_system_fallback(self, hostname: str, record_results: Dict[str, Any]):
        try:
            addr_info = socket.getaddrinfo(hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for item in addr_info:
                ip = item[4][0]
                if item[0] == socket.AF_INET and ip not in record_results["A"]:
                    record_results["A"].append(ip)
                elif item[0] == socket.AF_INET6 and ip not in record_results["AAAA"]:
                    record_results["AAAA"].append(ip)
        except Exception as e:
            logger.debug(f"System DNS fallback resolution exception: {e}")

    def _trace_cname_chain(self, hostname: str, server_ip: str, cancel_event: Optional[Any] = None) -> List[str]:
        chain = []
        curr = hostname
        visited = set([hostname.lower()])

        for _ in range(10): # max 10 hops
            if cancel_event and cancel_event.is_set():
                break
            wire_res = DNSWireClient.query(curr, record_type="CNAME", server_ip=server_ip, timeout=2.5, cancel_event=cancel_event)
            cname = wire_res.get("canonical_name")
            if not cname:
                break
            cname_norm = cname.rstrip(".").lower()
            if cname_norm in visited:
                break # loop detected
            chain.append(cname)
            visited.add(cname_norm)
            curr = cname

        return chain

    def _check_dnssec_evidence(self, hostname: str, server_ip: str, cancel_event: Optional[Any] = None) -> Dict[str, Any]:
        """
        Conservative DNSSEC evidence detection. Checks AD flag and DNSKEY/DS records.
        """
        res = {
            "status": "NOT_OBSERVED",
            "ad_flag_observed": False,
            "dnskey_observed": False,
            "ds_observed": False,
            "summary": "DNSSEC validation not performed; no DNSSEC records/flags were observed."
        }
        if cancel_event and cancel_event.is_set():
            return res

        # Query A record to check AD (Authentic Data) flag
        wire_a = DNSWireClient.query(hostname, record_type="A", server_ip=server_ip, timeout=2.5, cancel_event=cancel_event)
        if wire_a.get("ad_flag"):
            res["ad_flag_observed"] = True

        # Query DNSKEY
        wire_key = DNSWireClient.query(hostname, record_type="DNSKEY", server_ip=server_ip, timeout=2.5, cancel_event=cancel_event)
        if wire_key.get("records"):
            res["dnskey_observed"] = True

        # Query DS
        wire_ds = DNSWireClient.query(hostname, record_type="DS", server_ip=server_ip, timeout=2.5, cancel_event=cancel_event)
        if wire_ds.get("records"):
            res["ds_observed"] = True

        if res["ad_flag_observed"] or res["dnskey_observed"] or res["ds_observed"]:
            res["status"] = "SIGNED_EVIDENCE"
            res["summary"] = "DNSSEC validation not performed; DNSSEC-related records/flags were observed."

        return res

    def _execute_resolver_comparison(
        self,
        hostname: str,
        record_type: str,
        system_dns_ip: str,
        cancel_event: Optional[Any] = None
    ) -> DNSComparison:
        comp = DNSComparison(query_name=hostname, record_type=record_type)

        resolvers_to_test = [
            {"name": "System", "address": system_dns_ip, "type": ResolverType.SYSTEM}
        ] + PUBLIC_RESOLVERS

        valid_latencies = []
        differing = {}

        for r_info in resolvers_to_test:
            if cancel_event and cancel_event.is_set():
                break

            w_res = DNSWireClient.query(hostname, record_type=record_type, server_ip=r_info["address"], timeout=3.0, cancel_event=cancel_event)

            res_obj = ResolverResult(
                resolver_name=r_info["name"],
                resolver_address=r_info["address"],
                resolver_type=r_info["type"],
                query_name=hostname,
                query_type=record_type,
                status=ResolverStatus.SUCCESS if w_res["status"] == "SUCCESS" else (ResolverStatus.TIMEOUT if w_res["status"] == "TIMEOUT" else ResolverStatus.ERROR),
                response_time_ms=w_res["response_time_ms"],
                answers=sorted(w_res["answers"]),
                canonical_name=w_res.get("canonical_name"),
                ttl=w_res["records"][0]["ttl"] if w_res.get("records") else None,
                server=r_info["address"],
                error=w_res.get("error"),
                dnssec_available=w_res.get("dnssec_evidence", False),
                raw_evidence=w_res.get("raw_evidence", "")
            )

            comp.resolver_results.append(res_obj)
            if res_obj.status == ResolverStatus.SUCCESS and res_obj.answers:
                valid_latencies.append((r_info["name"], res_obj.response_time_ms))
                ans_key = ", ".join(res_obj.answers)
                differing.setdefault(ans_key, []).append(r_info["name"])

        comp.differing_answers = differing
        comp.consistent = len(differing) <= 1

        if valid_latencies:
            valid_latencies.sort(key=lambda x: x[1])
            comp.fastest_resolver = f"{valid_latencies[0][0]} ({valid_latencies[0][1]:.0f}ms)"
            comp.slowest_resolver = f"{valid_latencies[-1][0]} ({valid_latencies[-1][1]:.0f}ms)"
            comp.average_latency_ms = sum(l[1] for l in valid_latencies) / len(valid_latencies)
            comp.latency_spread_ms = valid_latencies[-1][1] - valid_latencies[0][1]

        if comp.consistent:
            comp.summary = f"All tested DNS resolvers returned consistent {record_type} records (Avg Latency: {comp.average_latency_ms:.0f}ms)."
        else:
            comp.summary = f"Resolver answers differ across tested resolvers ({len(differing)} distinct answer set(s))."

        return comp

    def _detect_cdn_backed(self, hostname: str, cname_chain: List[str]) -> bool:
        cdn_domains = ["cloudflare", "cloudfront", "akamai", "fastly", "azureedge", "cdn", "trafficmanager", "edgekey"]
        for c in cname_chain:
            if any(d in c.lower() for d in cdn_domains):
                return True
        return False

    def _evaluate_consistency_and_health(self, analysis: DNSDeepAnalysis, is_cdn: bool):
        sys_res = next((c for c in analysis.resolver_comparisons if c.record_type == "A"), None)
        if not sys_res:
            analysis.consistency_status = "CONSISTENT" if analysis.record_results.get("A") else "UNAVAILABLE"
            analysis.overall_status = "PASS" if analysis.record_results.get("A") else "FAILED"
            return

        if sys_res.consistent:
            analysis.consistency_status = "CONSISTENT"
            analysis.observations.append("DNS resolver responses are 100% consistent across tested public resolvers.")
        else:
            if is_cdn:
                analysis.consistency_status = "MOSTLY_CONSISTENT"
                analysis.observations.append("Resolver answers differ. This is consistent with CDN/GeoDNS behavior; resolver-specific geographic routing should be considered.")
            else:
                analysis.consistency_status = "INCONSISTENT"
                analysis.warnings.append("Resolver answers differ across public DNS resolvers. Further DNS investigation may be required.")

        # Latency check: System vs Public
        sys_r = next((r for r in sys_res.resolver_results if r.resolver_name == "System"), None)
        pub_latencies = [r.response_time_ms for r in sys_res.resolver_results if r.resolver_name != "System" and r.status == ResolverStatus.SUCCESS]

        if sys_r and sys_r.status == ResolverStatus.SUCCESS and pub_latencies:
            pub_avg = sum(pub_latencies) / len(pub_latencies)
            if sys_r.response_time_ms >= 150.0 and sys_r.response_time_ms >= (pub_avg * 2.5):
                analysis.warnings.append(f"System resolver response time ({sys_r.response_time_ms:.0f}ms) is substantially higher than tested public resolvers (Avg {pub_avg:.0f}ms).")
                analysis.recommendations.append("Review local DNS configuration or upstream resolver path to optimize resolution latency.")

        # Overall Status
        if not analysis.record_results.get("A") and not analysis.record_results.get("AAAA"):
            analysis.overall_status = "FAILED"
            analysis.primary_finding = "DNS Resolution Failure: Unable to resolve A or AAAA records for target domain."
        elif analysis.warnings:
            analysis.overall_status = "WARNING"
        else:
            analysis.overall_status = "PASS"
