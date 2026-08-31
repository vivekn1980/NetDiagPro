# Portfolio Case Study: NetDiagPro v1.0.0

**Project Name**: NetDiagPro — Network Diagnostics & Incident Intelligence Platform  
**Target Platform**: Windows 10 / Windows 11 (64-bit)  
**Technology Stack**: Python 3.13 | PySide6 (Qt6) | Sockets | ReportLab | PyInstaller  
**Status**: Production Release v1.0.0 (340 / 340 Unit Tests Passing)

---

## 1. Problem & Context

In modern IT, enterprise network, site reliability, and security teams frequently face service disruptions affecting web applications, CDN edges, DNS resolvers, media streaming endpoints, and internal microservices.

Troubleshooting these incidents efficiently requires answering critical questions:
- *Is the failure caused by local DNS resolution, ISP routing, TCP handshake drops, TLS negotiation, CDN edge caching, or origin application errors?*
- *Has this specific host degraded compared to previous historical baseline runs?*
- *What concrete remediation actions should the incident response team take right now?*

---

## 2. Why Existing Troubleshooting Tools Fall Short

1. **Fragmentation of Tools**: Engineers must execute individual CLI utilities (`ping`, `nslookup`, `tracert`, `curl`, `pathping`, `ipconfig`) in separate terminals.
2. **Manual Correlation Overhead**: Correlate outputs across different OSI model layers manually, leading to diagnostic errors and high Mean-Time-To-Resolution (MTTR).
3. **Lack of Explainability**: Standard network tools dump raw text without indicating *why* a downstream connection timed out or *which* layer triggered the primary failure.
4. **Environment & Dependency Bloat**: Third-party tools often require complex runtime dependencies (Python, Node.js, WinPcap/Npcap installers) or send proprietary telemetry to external cloud services.

---

## 3. The NetDiagPro Solution

NetDiagPro brings diagnostic execution, live timeline tracking, cross-layer correlation, explainable root-cause intelligence, investigation checklists, case management, and publication-grade reporting into a single **100% portable Windows application**.

Key operational benefits:
- **Zero Runtime Dependencies**: Packaged into a standalone single-file EXE running directly on target PCs without installers.
- **Low-Level Native Telemetry**: Implements `curl -v`, `curl -I`, `curl -L`, and `curl -w` timing metrics via pure Python sockets without invoking `curl.exe`.
- **Explainable Incident Intelligence**: Formulates primary/secondary root cause hypotheses, constructs directional causal graphs, and computes confidence scores.
- **Enterprise Security & Privacy**: Operates 100% offline with SSRF defenses and automated sensitive header redaction.

---

## 4. Architectural Overview

NetDiagPro utilizes a clean multi-tier architecture designed for separation of concerns:

```text
GUI Layer (PySide6 Main Window & 10 Inspector Tabs)
  ↓ (Signal/Slot Async Communication)
Diagnostic Worker (QThread Execution Controller & Abort Flag)
  ↓
Diagnostic Engine (Orchestrates Probe Execution Across Profiles)
  ↓
Diagnostic Modules (DNS Wire, ICMP Ping, TCP, Curl HTTP, TLS, CDN, WAF, MTU, OTT)
  ↓
Model Layer (Dataclass Data Schemas)
  ↓
Intelligence Pipeline (Health Scorer → Delta Analyzer → Correlation → RCI Engine)
  ↓
Incident Management (Investigation Workspace → Case Repository → Audit Log → Knowledge Base)
  ↓
Report Exporters (Offline Interactive HTML, Vector PDF via ReportLab, Structured JSON)
```

---

## 5. Key Engineering Challenges & Solutions

### Challenge 1: Millisecond HTTP Timing Breakdown Without External Binaries
- **Goal**: Measure precise timing metrics (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `transfer_ms`, `total_ms`) without invoking external `curl.exe` or third-party C libraries.
- **Solution**: Built a low-level Python socket engine (`diagnostics/http_diagnostic.py`) using `time.perf_counter()`. Monitored socket creation, `connect()`, SSL wrapping, request header transmission, initial response byte reception, and chunked body downloading.

### Challenge 2: Non-Blocking UI & Instant Diagnostic Cancellation
- **Goal**: Maintain 60 FPS UI responsiveness while running blocking network socket calls, and allow instant cancellation.
- **Solution**: Moved all diagnostic execution to a separate `QThread` (`DiagnosticWorker`). Implemented atomic cancellation flags checked prior to and during socket reads.

### Challenge 3: Eliminating Diagnostic False Positives
- **Goal**: Prevent misidentifying an HTTP application timeout when the root cause is actually DNS resolution failure.
- **Solution**: Developed `CrossLayerCorrelationEngine` to evaluate lower-layer dependencies first before assessing upper-layer application health.

### Challenge 4: Client-Side Security & SSRF Defense
- **Goal**: Prevent operators or malicious URLs from triggering SSRF probes against internal enterprise loopback or private management subnets.
- **Solution**: Implemented `SSRFGuard`, validating IP host resolution and URL schemes (`http`, `https`) on initial request URLs and every intermediate HTTP redirect target.

---

## 6. Verification & Quality Metrics

- **Automated Regression Suite**: **340 / 340 Unit Tests PASS (100%)**
- **Test Coverage**: Diagnostics, protocol parsers, heuristic analysis, historical delta engine, correlation algorithms, RCI hypothesis engine, case repository, report generators, and security guards.
- **Binary Checksum**: `release/NetDiagPro.exe` SHA-256: `22CDE44661F5F2A0541232780BAB40EDFB5F2AAFB4D5A0E6F82AAD2AC367835A`.

---

## 7. Business & Operational Impact

NetDiagPro reduces Mean-Time-To-Resolution (MTTR) by enabling L1/L2 support staff to capture complete, verified diagnostic evidence, run deterministic correlation, generate publication-grade vector PDF reports, and attach immutable audit trails to incident tickets—all from a single portable executable.
