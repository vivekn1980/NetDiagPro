# NetDiagPro Troubleshooting Guide

## Frequently Asked Questions & Common Resolutions

### 1. Diagnostic Step Timeout or Failure
- **Symptom**: Ping or Traceroute displays "Timeout" or "Skipped".
- **Cause**: Local Windows Firewall or network security policy blocks ICMP Echo requests or outgoing UDP/ICMP traceroute probes.
- **Resolution**: NetDiagPro automatically falls back to TCP transport probes (e.g. port 80/443). Review the **Raw Output** tab for detailed Windows command output.

### 2. High System DNS Latency Alert
- **Symptom**: NetDiagPro reports "System DNS Resolver Degradation".
- **Cause**: Configured DNS server (e.g. ISP router DNS) is experiencing latency higher than public benchmarks (Google 8.8.8.8, Cloudflare 1.1.1.1).
- **Resolution**: Check the **DNS Deep Analysis** tab for side-by-side resolver comparison.

### 3. WAF / 403 Forbidden Detection
- **Symptom**: Web tests show HTTP 403 or WAF Challenge.
- **Cause**: Target security gateway (Cloudflare, AWS WAF, Akamai) triggered access rules based on client IP or user-agent headers.
- **Resolution**: Review the **Incident Knowledge** tab for advisory remediation steps.

### 4. Application Does Not Launch on Windows 10/11
- **Symptom**: Double-clicking `NetDiagPro.exe` shows no window.
- **Cause**: Windows SmartScreen or anti-malware scanner scanning un-signed executable on first launch.
- **Resolution**: Right-click `NetDiagPro.exe` -> Properties -> Unblock, or run directly from folder.
