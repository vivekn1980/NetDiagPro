# NetDiagPro Security Policy & Architecture

## Security & Privacy Commitment

NetDiagPro is engineered as a secure, offline, zero-telemetry network diagnostic and incident-intelligence platform designed for Windows enterprise environments.

---

## Key Security Defenses & Principles

### 1. 100% Offline & Zero-Telemetry Architecture
- **No Remote Telemetry**: NetDiagPro performs diagnostic probes strictly against operator-specified target hostnames or URLs.
- **Zero Cloud Dependencies**: No user data, session metrics, diagnostic logs, or crash reports are transmitted to external servers or third-party cloud services.
- **No Background Network Activity**: Diagnostic connections execute exclusively when triggered by the operator.

### 2. Server-Side Request Forgery (SSRF) Protection Engine
NetDiagPro enforces strict client-side SSRF validation via `SSRFGuard`:
- **Blocked Target Ranges**: Diagnostic probes to internal loopback (`127.0.0.0/8`, `::1`), RFC1918 private IPv4 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local addresses (`169.254.0.0/16`), and multicast/reserved ranges are blocked unless explicitly allowed for local loopback testing.
- **Protocol Scheme Restrictions**: Rejects non-web protocol schemes (`file://`, `ftp://`, `gopher://`, `dict://`).
- **Redirect Target Validation**: Validates every intermediate URL in an HTTP redirect chain before initiating socket connections (`curl -L` redirect protection).

### 3. Automated Privacy & Sensitive Header Redaction
- **Sensitive HTTP Header Redaction**: Connection traces (`curl -v`), report exports, and UI inspectors automatically redact sensitive headers including `Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, and `Bearer` tokens.
- **Report Redaction Engine**: Export generators (HTML, PDF, JSON) purge private IPv4/IPv6 addresses, MAC addresses, and local Windows user directory paths when `Redact Sensitive Information` is enabled.

### 4. Client-Side Operational Boundaries & DDoS Disclaimer
- **Passive Diagnostic Probing**: NetDiagPro diagnostic modules (WAF analyzer, CDN detector, DDoS symptom inspector) perform passive single-request or low-rate protocol probes.
- **Defensive Symptom Detection Disclaimer**: NetDiagPro does NOT perform active traffic stress testing, denial-of-service attacks, or load generation. All overload indicators are derived passively from single-request latency, packet loss, and status code distributions.

---

## Reporting Vulnerabilities

If you discover a security vulnerability or security concern in NetDiagPro:

1. **Internal Security Contact**: Report issues to your organization's security response team or project maintainer.
2. **Responsible Disclosure**: Please provide a clear proof-of-concept description, diagnostic profile details, and steps to reproduce.
