# NetDiagPro Security Policy

## Security & Privacy Commitment

NetDiagPro is designed with privacy-first, zero-telemetry architecture:

### 1. Offline Operation
- NetDiagPro performs network probes strictly against the operator-specified target host or URL.
- NetDiagPro NEVER sends telemetry, metrics, diagnostics, usage data, or crashes to external servers.

### 2. SSRF Defenses
- Built-in validation blocks unintended diagnostic probes to internal loopback (`127.0.0.0/8`, `::1`), private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), and link-local addresses (`169.254.0.0/16`).
- Unsupported URL schemes (`file://`, `ftp://`, `gopher://`) are rejected immediately.

### 3. Report Privacy Redaction
- All report export generators (HTML, PDF, JSON) automatically redact private IPv4/IPv6 addresses, MAC addresses, bearer tokens, and local Windows file paths when `include_sensitive_data = False`.

### 4. Security Vulnerability Reporting
- To report security concerns or issues, submit report documentation to your organization's internal security engineering contact.
