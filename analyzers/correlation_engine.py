from typing import List
from models.result_models import TestResult
from models.analysis_models import Finding, Observation, RulePriority
from analyzers.rules.dns_rules import DNSRules
from analyzers.rules.dns_deep_rules import DNSDeepRules
from analyzers.rules.connectivity_rules import ConnectivityRules
from analyzers.rules.http_rules import HTTPRules
from analyzers.rules.latency_rules import LatencyRules
from analyzers.rules.routing_rules import RoutingRules
from analyzers.rules.tls_rules import TLSRules
from analyzers.rules.mtu_rules import MTURules
from analyzers.rules.tcp_service_rules import TCPServiceRules
from analyzers.rules.cdn_rules import CDNRules
from analyzers.rules.waf_rules import WAFRules
from analyzers.rules.ott_rules import OTTRules

class CorrelationEngine:
    """
    Extensible rule correlation engine that evaluates modular diagnostic rules
    and ranks findings by RulePriority.
    """
    def __init__(self):
        self.rule_modules = [
            DNSRules,
            DNSDeepRules,
            ConnectivityRules,
            HTTPRules,
            LatencyRules,
            RoutingRules,
            TLSRules,
            MTURules,
            TCPServiceRules,
            CDNRules,
            WAFRules,
            OTTRules
        ]

    def analyze(self, results: List[TestResult], observations: List[Observation]) -> List[Finding]:
        all_findings: List[Finding] = []

        # Run each rule module
        for rule_mod in self.rule_modules:
            try:
                mod_findings = rule_mod.evaluate(results, observations)
                all_findings.extend(mod_findings)
            except Exception as e:
                # Rule execution failure should never crash correlation engine
                pass

        # Sort findings by RulePriority descending (CRITICAL -> HIGH -> MEDIUM -> LOW)
        sorted_findings = sorted(
            all_findings,
            key=lambda f: f.priority.value,
            reverse=True
        )

        return sorted_findings
