# NetDiagPro v1.0.0

**Portable Windows Network Diagnostics, Incident Intelligence & Root-Cause Analysis Platform**

[![Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-blue.svg)](https://microsoft.com)
[![Python](https://img.shields.io/badge/Python-3.13-3776AB.svg)](https://python.org)
[![PySide6](https://img.shields.io/badge/UI-PySide6%20%2F%20Qt6-41CD52.svg)](https://qt.io)
[![Tests](https://img.shields.io/badge/Tests-340%2F340%20PASS-brightgreen.svg)]()
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20Runtime-orange.svg)]()
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

NetDiagPro is a standalone, portable Windows application designed for L1/L2/L3 Network Engineers, Site Reliability Engineers (SREs), System Administrators, and Security Engineers. It transforms standard network troubleshooting into an evidence-driven incident investigation workflow.

---

## 🎯 The Operational Problem

Traditional network diagnostic workflows force engineers to manually execute disconnected CLI utilities (`ping`, `nslookup`, `tracert`, `curl`, `pathping`, `ipconfig`), manually correlate outputs across DNS, TCP, TLS, CDN, and WAF layers, guess root causes, compare metrics against past baseline logs, and spend hours writing incident reports.

**NetDiagPro** unifies multi-layer diagnostics, live event execution, cross-layer correlation, deterministic root-cause intelligence, investigation checklists, case management, and publication-grade reporting into a single **100% portable Windows application**.

---

## ✨ Key Capabilities

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│                             NetDiagPro Architecture                              │
├───────────────────┬───────────────────┬───────────────────┬──────────────────────┤
│ Network Probes    │ Web & Edge        │ Incident Intel    │ Management & Export  │
│ • DNS Wire        │ • Curl HTTP (w/v) │ • Historical Delta│ • Session Lifecycle  │
│ • ICMP Ping       │ • DNS/TCP/TLS ms  │ • Cross Correlation│ • Incident Timeline │
│ • TCP Ports       │ • TTFB & Transfer │ • Root Cause (RCI)│ • Investigation Workspace
│ • Traceroute      │ • Redirect Chain  │ • Causal Chain    │ • Case Management    │
│ • PathPing        │ • CDN & WAF Detect│ • Contradiction   │ • Knowledge Base     │
│ • Path MTU        │ • OTT HLS/DASH    │ • Confidence Score│ • HTML / PDF / JSON  │
└───────────────────┴───────────────────┴───────────────────┴──────────────────────┘
```

### 📡 Network Diagnostics
- **DNS Diagnostics**: Standard DNS query execution, wire format parser, record types (A, AAAA, CNAME, MX, TXT, NS, SOA), and optional multi-resolver benchmark comparisons (System vs. Google 8.8.8.8 / Cloudflare 1.1.1.1).
- **ICMP Ping**: Latency distribution, packet loss calculation, jitter variance, and RTT min/max/avg telemetry.
- **TCP Connectivity**: Multi-port reachability verification, handshake timing, and connection state checks.
- **Traceroute & PathPing**: Hop-by-hop latency mapping, intermediate packet loss detection, and route stability inspection.
- **Path MTU Discovery (PMTU)**: Packet fragmentation boundary testing using DF (Don't Fragment) ICMP probes.
- **Local Network Configuration**: Network adapter enumerator, default gateway identification, and DNS resolver discovery.

### 🌐 Web, CDN & Edge Intelligence
- **Curl-Style HTTP Diagnostic Engine**: Low-level, native Python socket implementation of `curl -v`, `curl -I`, `curl -L`, and `curl -w` without requiring `curl.exe` or external binaries.
  - **Millisecond Timing Breakdown**: Measures DNS resolution (`dns_ms`), TCP connect (`tcp_ms`), TLS handshake (`tls_ms`), time-to-first-byte (`ttfb_ms`), content transfer (`transfer_ms`), and total duration (`total_ms`).
  - **Redirect Tracking**: Follows up to 5 HTTP redirects (`301`, `302`, `307`, `308`) with per-hop status codes and latency.
  - **Verbose Connection Trace**: Displays request/response headers and raw connection socket logs (`curl -v`).
- **CDN Edge & Cache Diagnostics**: Detects CDN providers (Cloudflare, CloudFront, Akamai, Fastly), inspects cache headers (`X-Cache`, `CF-Cache-Status`), and identifies edge node locations.
- **WAF & Threat Inspection**: Identifies Web Application Firewall challenges (Cloudflare, AWS WAF), rate-limiting (`429 Too Many Requests`), and HTTP blocking rules.
- **DDoS Symptom Engine**: Defensive detection of high packet loss, latency spikes, and server overload indicators with built-in operational disclaimers.

### 🎬 Media & OTT Streaming Diagnostics
- **HLS / DASH Manifest Analyzer**: Validates M3U8 and MPD manifest structure, playlist variants, target segment duration, and stream bitrate tiers.
- **DRM Key Signaling**: Verifies digital rights management signaling (Widevine, FairPlay, PlayReady) and key server URI reachability.

### 🧠 Incident Correlation & Root-Cause Intelligence (RCI)
- **Historical Session Delta Analysis**: Compares current metrics against past sessions to highlight latency shifts, newly failed tests, or IP routing changes.
- **Cross-Layer Incident Correlation**: Correlates evidence across DNS, IP routing, TCP, TLS, and HTTP application layers to eliminate false positives.
- **Explainable Root-Cause Intelligence**: Generates primary and secondary root-cause hypotheses, causal dependency chains, contradiction detection metrics, confidence scores (HIGH / MEDIUM / LOW), and concrete remediation steps.

### 🗂️ Incident Management & Evidence Workspace
- **Session Lifecycle & Cancellation**: Safe execution thread model allowing instant, non-blocking diagnostic aborts.
- **Live Incident Timeline**: Real-time event log tracking diagnostic execution events, warnings, errors, and timing milestones.
- **Production Investigation Workspace**: Interactive step-by-step investigation checklists attached to active diagnostic sessions.
- **Case Management & Immutable Audit Trail**: Record incident cases, assign severity, attach diagnostic evidence items, and maintain audit logs.
- **Incident Knowledge Base**: Offline repository of reusable troubleshooting patterns, historical case resolutions, and remediation strategies.

### 📄 Multi-Format Report Generation
- **Interactive Offline HTML Dashboard**: Styled, self-contained HTML report with dynamic tabs and health scores.
- **Publication-Grade Vector PDF**: High-resolution ReportLab PDF report formatted for technical distribution.
- **Machine-Readable JSON**: Complete diagnostic telemetry schema export.

---

## 🔒 Security & Privacy Features

NetDiagPro is built for strict enterprise compliance:
- **100% Offline**: Zero remote telemetry, zero cloud calls, zero external web dependencies.
- **SSRF Defenses**: Built-in `SSRFGuard` prevents diagnostic probes against internal loopback (`127.0.0.0/8`), RFC1918 private IP subnets, link-local addresses (`169.254.0.0/16`), and non-web protocol schemes (`file://`, `ftp://`).
- **Privacy Redaction Engine**: Automatically redacts sensitive HTTP headers (`Authorization`, `Cookie`, `X-Api-Key`, `Bearer`), private IP subnets, MAC addresses, and local file paths in exported reports.

---

## 🚀 Quick Start Guide

### Option 1: Standalone Portable Executable (Recommended)
Download `NetDiagPro.exe` from the [`release/`](release/) folder or [GitHub Releases](docs/github_release.md).
1. Double-click `NetDiagPro.exe` on any **Windows 10 or Windows 11 (64-bit)** system.
2. No installation, Python runtime, administrative rights, or configuration required.

### Option 2: Running from Source
```cmd
# 1. Clone the repository
git clone https://github.com/your-username/NetDiagPro.git
cd NetDiagPro

# 2. Create and activate a Python virtual environment
py -m venv .venv
.venv\Scripts\activate.bat

# 3. Install requirements
pip install -r requirements.txt

# 4. Launch the application
python app.py
```

### Running Unit Tests
```cmd
.venv\Scripts\python.exe -m unittest discover tests
```
*Result: **340 / 340 PASS** (0 failures, 0 errors, 0 regressions).*

---

## 🏗️ Project Architecture & Documentation

For detailed architectural diagrams and technical deep dives, explore the `docs/` directory:
- 📄 [Architecture Specification](docs/architecture.md) — Layered architecture, execution pipeline, and data flow.
- 📄 [Feature Documentation](docs/features.md) — Comprehensive explanation of diagnostic modules and Curl-style engine.
- 📄 [Security Policy](SECURITY.md) — SSRF protection, privacy redaction rules, and disclaimers.
- 📄 [User Guide](USER_GUIDE.md) — Step-by-step operating instructions and profile recommendations.
- 📄 [Troubleshooting Guide](TROUBLESHOOTING.md) — Common error messages and diagnostic resolutions.
- 📄 [Portfolio Case Study](docs/portfolio_case_study.md) — In-depth technical breakdown for engineering reviews.

---

## ⚖️ License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.

Developed by **Vivek Nigam**.
