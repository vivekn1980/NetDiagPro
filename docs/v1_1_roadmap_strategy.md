# NetDiagPro — Post-v1.0.0 Architecture Assessment & v1.1 Strategy Roadmap

## 1. Current Product Assessment

NetDiagPro v1.0.0 is a production-verified, 100% standalone portable Windows 10/11 network diagnostic and incident-investigation application.

### Key Production Achievements (v1.0.0 Baseline)
- **Zero Host Dependencies**: Operates without requiring Python, pip, virtualenv, Node.js, PySide6, or administrative runtime installers (`release\NetDiagPro.exe`, ~55.89 MB).
- **Comprehensive Diagnostic Engine**: 10 diagnostic layers including DNS, Deep DNS Resolver Comparison, Ping, TCP, TLS, HTTP, Traceroute, Path MTU, CDN/WAF detection, and HLS/DASH OTT manifest parsing.
- **Incident Intelligence**: Explainable causal engine, multi-level health scoring, historical session shift analysis, case management, audit trail, and reusable troubleshooting patterns.
- **Security & Privacy**: Client-side SSRF protection against loopback/private IP ranges, HTML XSS escaping, and automated privacy redaction for exported reports.
- **Verified Regression Suite**: **324 / 324 Unit Tests PASS (100% PASS)** with zero failures or regressions.

---

## 2. Current Architecture Assessment

```text
       ┌────────────────────────────────────────────────────────┐
       │               PySide6 GUI (10 Workspace Tabs)           │
       └───────────────────────────┬────────────────────────────┘
                                   │
                     ┌─────────────▼──────────────┐
                     │ DiagnosticWorker (QThread)  │
                     └─────────────┬──────────────┘
                                   │
                     ┌─────────────▼──────────────┐
                     │     Diagnostic Engine      │
                     └─────────────┬──────────────┘
                                   │
          ┌────────────────────────┼────────────────────────┐
          │                        │                        │
┌─────────▼─────────┐    ┌─────────▼─────────┐    ┌─────────▼─────────┐
│ Diagnostic Tests  │    │ Result Analyzer   │    │ Causal Correlator │
│ (DNS/Ping/TCP/...)│    │ & Health Scorer   │    │ & Incident Engine │
└─────────┬─────────┘    └─────────┬─────────┘    └─────────┬─────────┘
          │                        │                        │
          └────────────────────────┼────────────────────────┘
                                   │
         ┌─────────────────────────┼─────────────────────────┐
         │                         │                         │
┌────────▼────────┐       ┌────────▼────────┐       ┌────────▼────────┐
│ Session Repo    │       │ Case Repo       │       │ Knowledge Repo  │
│ (sessions/)     │       │ (cases/)        │       │ (knowledge/)    │
└────────┬────────┘       └────────┬────────┘       └────────┬────────┘
         │                         │                         │
         └─────────────────────────┼─────────────────────────┘
                                   │
                   ┌───────────────▼───────────────┐
                   │ ReportManager (HTML/PDF/JSON) │
                   └───────────────────────────────┘
```

### Architectural Strengths
1. **Decoupled Engine Layer**: The `DiagnosticEngine` operates independently of PySide6 GUI elements, allowing thread-safe execution via `QThread`.
2. **Atomic Persistence**: `SessionRepository`, `CaseRepository`, and `KnowledgeRepository` execute atomic writes (`.tmp` file creation + `os.replace`) to prevent file corruption during sudden application exits.
3. **Structured Domain Models**: Dataclass contracts (`TestResult`, `DiagnosticSession`, `IncidentCase`, `KnowledgePattern`) strictly define entity schemas across the pipeline.

### Architectural Areas for Refactoring (v1.1 Tech Debt)
- **Model Dataclass Coupling**: Mild duplication exists between `Finding` dataclasses in `models/analysis_models.py` and `models/correlation_models.py`.
- **Report Generator Formatting**: Report generators format dictionary representations separately; centralizing report context builders will simplify adding new diagnostic metrics.

---

## 3. Capability Coverage Matrix (v1.0.0 Inventory)

| Domain | Feature Area | Coverage Status | Implementation Detail |
| :--- | :--- | :---: | :--- |
| **A. Network Diagnostics** | DNS, Ping, TCP, TLS, HTTP, Traceroute, MTU | **FULL** | Built-in Windows socket & CLI wrappers (`nslookup`, `ping`, `tracert`, `pathping`). |
| **B. CDN Intelligence** | CDN Provider, POP Evidence, Cache Behavior | **FULL** | CNAME header heuristics, `Server`/`X-Cache` inspection, and TTFB calculation. |
| **C. Security Diagnostics** | WAF Indicators, Rate Limit, SSRF, Redaction | **FULL** | Blocked private IPs/loopbacks; automatic redaction of IP/MAC/tokens in exports. |
| **D. OTT Diagnostics** | HLS / DASH Manifest & DRM Key Signaling | **FULL** | Passive m3u8/mpd parser evaluating variant streams and DRM encryption tags. |
| **E. DNS Intelligence** | Deep DNS & Multi-Resolver Comparison | **FULL** | Benchmarks System Resolver against Cloudflare (1.1.1.1), Google (8.8.8.8), Quad9 (9.9.9.9). |
| **F. Incident Intelligence**| Causal Correlation & Root-Cause Intelligence| **FULL** | Cross-layer causal tree, confidence levels, and evidence-grounded narratives. |
| **G. Incident Management** | Sessions, Cases, Audit Trail, Knowledge | **FULL** | Multi-case management, immutable audit trail, and reusable incident patterns. |
| **H. Reporting** | HTML, PDF, JSON Export | **FULL** | Self-contained dark-themed HTML, vector ReportLab PDF, and structured JSON. |
| **I. Operational UX** | 10 PySide6 Workspace Tabs | **FULL** | Segoe UI dark theme (`#0F172A`), non-blocking GUI progress, timeline event logging. |

---

## 4. Gap Analysis

| Proposed Gap / Capability | Target Audience | Problem Solved | Priority | Justification |
| :--- | :--- | :--- | :---: | :--- |
| **Headless CLI & Automation Mode** | SRE / NOC / DevOps | Scripting diagnostics in CI/CD or background scripts without launching PySide6 GUI. | **CRITICAL (P0)** | Essential for automation; trivial to expose via stdlib `argparse`. |
| **Interface & Wi-Fi Metrics** | L1/L2 Support Engineers | Diagnosing local Wi-Fi signal dropouts, adapter disconnects, and DHCP lease failures. | **HIGH (P1)** | Native Windows `netsh` / `ipconfig` parsing provides high operational value. |
| **IPv4 vs IPv6 Asymmetry** | Network / CDN Engineers | Identifying targets where IPv6 fails while IPv4 passes (or vice versa). | **HIGH (P1)** | Major source of dual-stack network incidents; zero external deps. |
| **Deep TLS Cert Chain Inspector** | Security / Web Engineers | Validating SAN match, issuer chain, and expiration warnings before cert expiry breaks web endpoints. | **HIGH (P1)** | Extends existing socket TLS parser using Python `ssl` stdlib. |
| **Sanitized Support Case Bundle** | Support / Escalation Engineers| Exporting an anonymized, single `.zip` package containing case evidence and sessions for escalation. | **MEDIUM (P2)** | Streamlines L1 -> L3 incident handoff safely. |
| **Hop-by-Hop Path Viz (MTR style)**| Network Engineers | Continuous jitter/loss visualization per hop. | **LOW (P3)** | Requires raw sockets or WinPcap driver; deferred to preserve zero-dep portability. |
| **Cloud Telemetry & Sync** | Enterprise IT | Centralized cloud dashboard. | **NOT WORTH BUILDING** | Violates core product promise (100% offline, zero-telemetry, portable safety). |
| **Automatic System Remediation** | IT Admins | Auto-flushing DNS, resetting TCP/IP stack without user confirmation. | **NOT WORTH BUILDING** | High security risk. NetDiagPro must remain advisory unless operator explicitly approves. |

---

## 5. Recommended v1.1 Features (Focused Scope)

Maximum 5 high-impact, portable capabilities for **v1.1**:

1. **Sub-Phase 1.1A — Headless CLI & Automation Engine**
   - Command-line entry point (`NetDiagPro.exe --target example.com --profile standard --output-dir ./reports --json`).
   - Machine-readable exit codes (`0=HEALTHY`, `1=DEGRADED`, `2=CRITICAL`, `3=ERROR`).
2. **Sub-Phase 1.1B — Local Network Interface & Wi-Fi Intelligence**
   - Native Windows inspection of Wi-Fi RSSI (Signal strength %), SSID, BSSID, adapter link speed, DHCP server responsiveness, and default gateway ARP status.
3. **Sub-Phase 1.1C — IPv4 vs IPv6 Dual-Stack Asymmetry Engine**
   - Side-by-side comparative execution of DNS A/AAAA resolution, ICMP ping, TCP handshake, TLS negotiation, and HTTP GET latency.
4. **Sub-Phase 1.1D — Advanced TLS Certificate & Protocol Chain Inspector**
   - Full certificate chain hierarchy validation, Subject Alternative Name (SAN) match checking, expiration countdown (days remaining), and weak cipher suite detection.
5. **Sub-Phase 1.1E — Support Engineer Bundle & Sanitized Package Export**
   - One-click export of a compressed `.zip` bundle containing sanitized diagnostic sessions, incident case notes, timeline events, and redacted evidence files.

---

## 6. Features WE SHOULD NOT BUILD

> [!CAUTION]
> The following capabilities violate NetDiagPro's product principles and MUST NOT be built:

1. **Cloud Telemetry & External SaaS Dependencies**: NetDiagPro must remain 100% offline and privacy-first. No phone-home calls.
2. **Automatic Destructive System Remediation**: Executing `ipconfig /release`, modifying Windows Registry, or resetting network adapters without explicit operator action is prohibited.
3. **Raw Packet Capture (WinPcap/Npcap driver requirements)**: Bundling kernel drivers violates the single-file, zero-installer portable executable rule.
4. **Cloud AI / External LLM API Integrations**: Requires internet access, API keys, and external service contracts. All analysis engines must remain local and deterministic.
5. **Third-Party Heavy Python Runtime Dependencies**: Avoid adding heavy PyPI packages (such as `requests`, `numpy`, `scapy`) that inflate binary size or introduce C-extension DLL linkage risks.

---

## 7. v1.1 Sub-Phase Roadmap

```text
                    ┌──────────────────────────────────────┐
                    │       NetDiagPro v1.0.0 Baseline      │
                    │   (324/324 PASS - Frozen Production) │
                    └──────────────────┬───────────────────┘
                                       │
                    ┌──────────────────▼───────────────────┐
                    │ 1.1A: Headless CLI & Automation Mode │
                    └──────────────────┬───────────────────┘
                                       │
                    ┌──────────────────▼───────────────────┐
                    │ 1.1B: Interface & Wi-Fi Intelligence │
                    └──────────────────┬───────────────────┘
                                       │
                    ┌──────────────────▼───────────────────┐
                    │ 1.1C: IPv4 vs IPv6 Dual-Stack Engine │
                    └──────────────────┬───────────────────┘
                                       │
                    ┌──────────────────▼───────────────────┐
                    │ 1.1D: Advanced TLS Chain Inspector   │
                    └──────────────────┬───────────────────┘
                                       │
                    ┌──────────────────▼───────────────────┐
                    │ 1.1E: Support Case Package Exporter  │
                    └──────────────────┬───────────────────┘
                                       │
                    ┌──────────────────▼───────────────────┐
                    │    v1.1 Release Candidate Validation │
                    └──────────────────────────────────────┘
```

---

## 8. Security & SSRF Roadmap

### Already Protected (v1.0.0 Baseline)
- Client-side SSRF validation blocking IPv4 loopback (`127.0.0.0/8`), private IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local (`169.254.0.0/16`), IPv6 loopback (`::1`), and dangerous schemes (`file://`, `ftp://`).
- Automatic HTML entity escaping to prevent report XSS.
- Sensitive data redactor masking private IP/MAC addresses and bearer tokens.

### Planned v1.1 Hardening Controls
- **DNS Rebinding Defense**: Verify resolved IP addresses immediately prior to executing HTTP/TLS socket connects.
- **HTTP Redirect Boundary Validation**: Enforce SSRF target checking on HTTP `Location:` redirects to prevent redirection to private IPs.
- **Decompression & XML Safety**: Enforce strict size caps (max 5 MB) on HTTP responses and HLS/DASH manifests to prevent zip bomb / XML entity expansion attacks.

---

## 9. Testing & Portability Strategy

### Test Baseline Protection
- All v1.1 sub-phases must maintain **100% PASS** on the existing **324 unit tests**.
- New test modules will be added for each v1.1 sub-phase:
  - `tests/test_cli_automation.py`
  - `tests/test_wifi_interface.py`
  - `tests/test_ipv4_ipv6_asymmetry.py`
  - `tests/test_advanced_tls_chain.py`
  - `tests/test_support_bundle.py`

### Zero-Dependency Portability Guarantee
- All network and system probes will rely strictly on:
  - Python standard library (`socket`, `ssl`, `urllib.request`, `zipfile`, `argparse`, `ctypes`).
  - Windows native system utilities (`netsh.exe`, `ipconfig.exe`, `nslookup.exe`).
- Binary size constraint: Maintain `dist\NetDiagPro.exe` file size under **65 MB**.

---

## 10. 12-Month Product Roadmap Overview

- **v1.0.0 (Current Baseline)**: Feature-Complete Portable Network Diagnostic & Incident Investigation Platform.
- **v1.1.0 (Q3 2026)**: Operational Diagnostics Enhancement (Headless CLI, Wi-Fi Metrics, Dual-Stack IPv4/IPv6, Deep TLS Chain, Support Package Exporter).
- **v1.2.0 (Q4 2026)**: Advanced Network Path Intelligence & Local Baseline Anomaly Detector (Passive latency drift analysis).
- **v2.0.0 (2027 Evaluation)**: Enterprise Fleet Case Synchronizer (Optional local peer-to-peer case sharing without public cloud).

---

## 11. Final Recommendation & Recommended Next Action

### RECOMMENDED NEXT ACTION

> [!TIP]
> **Proceed with Sub-Phase 1.1A — Headless CLI & Automation Engine**.
> 
> **Rationale**: Exposing a headless CLI interface (`NetDiagPro.exe --target <target> --profile <profile> --json`) requires minimal code changes, leverages existing engine/reporting modules, provides immediate automation value for NOC/SRE scripting, and does not alter the PySide6 GUI or existing v1.0.0 user experience.
