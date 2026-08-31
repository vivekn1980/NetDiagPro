from typing import List, Tuple, Dict, Any
from models.result_models import TestResult, TestStatus

class HealthScorer:
    """
    Computes mathematically consistent 0-100 health scores and independent multi-category sub-scores.
    Excludes SKIPPED tests dynamically to avoid distorting underlying network reachability.
    """

    WEIGHTS = {
        "DNS Resolution": 15,
        "Advanced DNS Analysis": 15,
        "Ping Execution": 25,
        "TCP Connectivity": 20,
        "TCP Service Ports Diagnostics": 15,
        "HTTP/HTTPS Endpoint Test": 25,
        "Advanced HTTP/HTTPS Analysis": 20,
        "TLS / SSL Security Diagnostics": 10,
        "Path MTU & Fragmentation Diagnostics": 5,
        "Traceroute": 10,
        "Route Quality Diagnostics": 10,
        "Local Network Configuration": 5,
        "Proxy & Local Interface Diagnostics": 5
    }

    @staticmethod
    def calculate_score(results: List[TestResult]) -> Tuple[int, str]:
        max_available_points = 0
        earned_points = 0.0

        res_dict = {r.test_name: r for r in results}

        # 1. DNS Resolution (Base 15 pts)
        dns_key = "Advanced DNS Analysis" if "Advanced DNS Analysis" in res_dict else "DNS Resolution"
        if dns_key in res_dict:
            r = res_dict[dns_key]
            if r.status != TestStatus.SKIPPED:
                weight = HealthScorer.WEIGHTS.get(dns_key, 15)
                max_available_points += weight
                if r.status == TestStatus.PASS:
                    earned_points += weight
                elif r.status == TestStatus.WARNING:
                    earned_points += weight * 0.5

        # 2. Network Reachability / Ping (25 pts)
        if "Ping Execution" in res_dict:
            r = res_dict["Ping Execution"]
            if r.status != TestStatus.SKIPPED:
                max_available_points += HealthScorer.WEIGHTS["Ping Execution"]
                loss = r.metrics.get("packet_loss_pct", 100.0) if r.metrics else 100.0
                if loss == 0.0 and r.status == TestStatus.PASS:
                    earned_points += 25
                elif loss < 100.0:
                    earned_points += 12.5

        # 3. TCP Connectivity (20 pts)
        if "TCP Connectivity" in res_dict:
            r = res_dict["TCP Connectivity"]
            if r.status != TestStatus.SKIPPED:
                max_available_points += HealthScorer.WEIGHTS["TCP Connectivity"]
                if r.status == TestStatus.PASS:
                    earned_points += 20
                elif r.status == TestStatus.WARNING:
                    earned_points += 10.0

        if "TCP Service Ports Diagnostics" in res_dict:
            r = res_dict["TCP Service Ports Diagnostics"]
            if r.status != TestStatus.SKIPPED:
                max_available_points += HealthScorer.WEIGHTS["TCP Service Ports Diagnostics"]
                if r.status in [TestStatus.PASS, TestStatus.WARNING]:
                    earned_points += 15

        # 4. HTTP / Application Endpoint (25 pts)
        http_key = "Advanced HTTP/HTTPS Analysis" if "Advanced HTTP/HTTPS Analysis" in res_dict else "HTTP/HTTPS Endpoint Test"
        if http_key in res_dict:
            r = res_dict[http_key]
            if r.status != TestStatus.SKIPPED:
                weight = HealthScorer.WEIGHTS.get(http_key, 25)
                max_available_points += weight
                status_code = r.metrics.get("status_code", 0) if r.metrics else 0
                if 200 <= status_code < 400 or r.status == TestStatus.PASS:
                    earned_points += weight
                elif 400 <= status_code < 500:
                    earned_points += weight * 0.8
                elif 500 <= status_code < 600:
                    earned_points += 0.0

        # 5. TLS / SSL Security (10 pts)
        if "TLS / SSL Security Diagnostics" in res_dict:
            r = res_dict["TLS / SSL Security Diagnostics"]
            if r.status != TestStatus.SKIPPED:
                max_available_points += HealthScorer.WEIGHTS["TLS / SSL Security Diagnostics"]
                if r.status == TestStatus.PASS:
                    earned_points += 10
                elif r.status == TestStatus.WARNING:
                    earned_points += 5.0

        # 6. Path MTU (5 pts)
        if "Path MTU & Fragmentation Diagnostics" in res_dict:
            r = res_dict["Path MTU & Fragmentation Diagnostics"]
            if r.status != TestStatus.SKIPPED:
                max_available_points += HealthScorer.WEIGHTS["Path MTU & Fragmentation Diagnostics"]
                if r.status in [TestStatus.PASS, TestStatus.WARNING]:
                    earned_points += 5

        # 7. Routing (10 pts)
        route_key = "Route Quality Diagnostics" if "Route Quality Diagnostics" in res_dict else "Traceroute"
        if route_key in res_dict:
            r = res_dict[route_key]
            if r.status != TestStatus.SKIPPED:
                weight = HealthScorer.WEIGHTS.get(route_key, 10)
                max_available_points += weight
                if r.status == TestStatus.PASS or (r.metrics and r.metrics.get("destination_reached")):
                    earned_points += weight
                elif r.status == TestStatus.WARNING:
                    earned_points += weight * 0.5

        # 8. Local Config (5 pts)
        config_key = "Proxy & Local Interface Diagnostics" if "Proxy & Local Interface Diagnostics" in res_dict else "Local Network Configuration"
        if config_key in res_dict:
            r = res_dict[config_key]
            if r.status != TestStatus.SKIPPED:
                weight = HealthScorer.WEIGHTS.get(config_key, 5)
                max_available_points += weight
                if r.status == TestStatus.PASS:
                    earned_points += weight

        if max_available_points == 0:
            return 100, "HEALTHY"

        final_score = int(round((earned_points / max_available_points) * 100))
        final_score = max(0, min(100, final_score))

        if final_score >= 90:
            status_str = "HEALTHY"
        elif final_score >= 70:
            status_str = "DEGRADED"
        else:
            status_str = "FAULTY"

        return final_score, status_str

    @staticmethod
    def calculate_sub_scores(results: List[TestResult]) -> Dict[str, Any]:
        """
        Phase 5M: Calculates 5 independent sub-scores to prevent optional OTT/CDN tests
        from distorting network reachability scores.
        """
        res_dict = {r.test_name: r for r in results}

        # 1. Network Health (DNS, Ping, TCP)
        net_score, _ = HealthScorer.calculate_score([
            r for r in results if r.test_name in ["DNS Resolution", "Advanced DNS Analysis", "Ping Execution", "TCP Connectivity", "Traceroute", "Route Quality Diagnostics", "Path MTU & Fragmentation Diagnostics"]
        ])

        # 2. Web Endpoint Score
        web_score = 100
        if "HTTP/HTTPS Endpoint Test" in res_dict or "Advanced HTTP/HTTPS Analysis" in res_dict:
            r = res_dict.get("Advanced HTTP/HTTPS Analysis", res_dict.get("HTTP/HTTPS Endpoint Test"))
            st_code = r.metrics.get("status_code", 0) if r.metrics else 0
            if r.status == TestStatus.FAILED and st_code >= 500:
                web_score = 40
            elif st_code == 404:
                web_score = 80
            elif r.status == TestStatus.WARNING:
                web_score = 75

        # 3. CDN Delivery Score
        cdn_score = 100
        if "CDN Cache Diagnostics" in res_dict:
            c_st = res_dict["CDN Cache Diagnostics"].metrics.get("cache_status", "CACHE_UNKNOWN")
            if c_st == "CACHE_MISS":
                cdn_score = 85  # Cache Miss penalty is modest; network transport remains healthy!

        # 4. OTT Stream Score
        ott_score = 100
        if "OTT Manifest & DRM Diagnostics" in res_dict:
            r = res_dict["OTT Manifest & DRM Diagnostics"]
            if r.status == TestStatus.FAILED:
                ott_score = 30
            elif r.status == TestStatus.WARNING:
                ott_score = 75

        # 5. Security & Protection Status
        sec_status = "NORMAL"
        if "WAF & Rate Limit Diagnostics" in res_dict:
            waf_cls = res_dict["WAF & Rate Limit Diagnostics"].metrics.get("waf_classification", "")
            if waf_cls == "WAF_INDICATOR":
                sec_status = "WAF_FILTERED"
            elif waf_cls in ["RATE_LIMIT_INDICATOR", "CHALLENGE_INDICATOR"]:
                sec_status = "RATE_LIMITED"

        return {
            "network_health_score": net_score,
            "web_endpoint_score": web_score,
            "cdn_delivery_score": cdn_score,
            "ott_manifest_score": ott_score,
            "security_status": sec_status
        }
