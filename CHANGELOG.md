# Changelog

All notable changes to the **NetDiagPro** project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.0] - 2026-08-30

### Added
- **Core Diagnostic Suite**: Multi-threaded DNS wire parser, ICMP Ping RTT engine, TCP multi-port handshake scanner, Traceroute & PathPing hop-by-hop bottleneck analyzer, Path MTU Discovery, and Local NetConfig inspector.
- **Native Curl-Style HTTP Engine**: Pure Python low-level socket diagnostic supporting `curl -v`, `curl -I`, `curl -L`, and `curl -w` without requiring `curl.exe`. Computes millisecond timing breakdown (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `transfer_ms`, `total_ms`), tracks 5-hop redirect chains, redacts sensitive headers, and captures verbose trace logs.
- **Web & Edge Security Diagnostics**: Passive CDN edge vendor detector, Cache hit/miss header inspector, WAF challenge & rate-limiting throttling detector (`HTTP 429`), and defensive DDoS overload symptom analyzer.
- **Media & OTT Diagnostics**: HLS (M3U8) and DASH (MPD) manifest syntax validator, bitrate tier checker, and DRM key signaling validator (Widevine, FairPlay, PlayReady).
- **Incident Intelligence**:
  - **Historical Delta Analyzer**: Automatic session comparison highlighting latency shifts, newly failing tests, and IP changes.
  - **Cross-Layer Incident Correlation Engine**: Cross-layer dependency evaluation across DNS, IP, TCP, TLS, and HTTP.
  - **Explainable Root-Cause Intelligence (RCI)**: Primary/secondary hypothesis generator, directional causal dependency chain visualization, contradiction engine, and transparent confidence scoring (`HIGH`/`MEDIUM`/`LOW`).
- **Incident Management Workspace**:
  - **Session Lifecycle & Safe Abort**: Thread-safe, non-blocking diagnostic cancellation mechanism.
  - **Live Incident Timeline**: Real-time event log with severity filtering (`ALL`, `ERRORS`, `WARNINGS`).
  - **Production Investigation Workspace**: Interactive step-by-step investigation checklists attached to active sessions.
  - **Case Management & Audit Trail**: Persistent incident cases (`sessions/cases/`), evidence item registry, and immutable timestamped audit logs.
  - **Incident Knowledge Base**: Similarity search against past incident cases and evidence-based remediation recommendations.
- **Multi-Format Report Exporter**: Interactive dark-themed offline HTML dashboard, vector ReportLab PDF report, and structured JSON telemetry export.

### Security
- **100% Offline & Zero Telemetry**: Zero remote telemetry, zero cloud tracking, zero external network calls.
- **SSRF Defense Engine (`SSRFGuard`)**: Strict host resolution validation blocking probes to loopback (`127.0.0.0/8`), RFC1918 private IPv4 subnets, link-local addresses (`169.254.0.0/16`), and non-web protocol schemes (`file://`, `ftp://`).
- **Privacy Redaction Engine (`SensitiveDataRedactor`)**: Automatic redaction of sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Bearer`), private IP subnets, MAC addresses, and local file paths.

### Verification
- **Automated Test Suite**: 340 / 340 unit tests PASS (0 failures, 0 errors, 0 regressions).
- **Standalone Portable EXE**: Compiled PyInstaller Windows executable (`release/NetDiagPro.exe`) with zero external runtime dependencies.
