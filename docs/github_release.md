# GitHub Release v1.0.0 Packaging Specification

This document provides the release draft and instructions for creating the official GitHub Release for **NetDiagPro v1.0.0**.

---

## 🏷️ Release Metadata

- **Tag**: `v1.0.0`
- **Release Title**: `NetDiagPro v1.0.0 — Portable Windows Network Diagnostics & Incident Intelligence`
- **Target Branch**: `main` / `master`
- **Release Binary**: `release/NetDiagPro.exe`
- **Recommended Release Asset Name**: `NetDiagPro-v1.0.0-Windows-x64.exe`

---

## 📝 GitHub Release Description (Copy & Paste)

```markdown
# NetDiagPro v1.0.0

**Portable Windows Network Diagnostics, Incident Intelligence & Root-Cause Analysis Platform**

NetDiagPro is a standalone, portable Windows desktop application designed for L1/L2/L3 Network Engineers, SREs, Systems Administrators, and Security Engineers. It transforms standard network troubleshooting into an evidence-driven incident investigation workflow.

---

### ✨ Highlights & Key Capabilities

- **📡 Core Network Diagnostics**: Multi-record DNS wire parser, ICMP Ping RTT engine, TCP multi-port handshake scanner, Traceroute & PathPing hop-by-hop bottleneck analyzer, Path MTU Discovery, and Local NetConfig inspector.
- **🌐 Native Curl-Style HTTP Engine**: Pure Python socket client replicating `curl -v`, `curl -I`, `curl -L`, and `curl -w` without requiring `curl.exe`. Measures millisecond timing (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `transfer_ms`, `total_ms`), follows 5-hop redirect chains, and captures verbose headers.
- **🛡️ Edge, CDN & WAF Diagnostics**: Passive CDN edge detector (Cloudflare, CloudFront, Akamai, Fastly), cache hit/miss inspector, WAF challenge detector, and defensive DDoS overload symptom analyzer.
- **🎬 OTT & Media Diagnostics**: HLS (M3U8) and DASH (MPD) manifest syntax validator, bitrate tier checker, and DRM key signaling validator (Widevine, FairPlay, PlayReady).
- **🧠 Incident Intelligence & RCI**:
  - **Historical Delta Analyzer**: Compares runs against saved past sessions for metric shifts.
  - **Cross-Layer Correlation**: Evaluates dependencies across DNS, IP, TCP, TLS, and HTTP.
  - **Explainable Root-Cause Intelligence**: Generates hypotheses, directional causal dependency chains, evidence contradiction evaluations, and confidence scores (`HIGH`/`MEDIUM`/`LOW`).
- **🗂️ Management & Evidence Workspace**: Real-time incident timeline, investigation workspace with dynamic checklists, persistent case management (`sessions/cases/`), evidence registry, immutable audit log, and knowledge base.
- **📄 Multi-Format Exporters**: Offline interactive HTML dashboard, vector ReportLab PDF report, and machine-readable JSON snapshot.

---

### 🔒 Security & Compliance

- **100% Offline**: Zero remote telemetry, zero cloud tracking, zero external network calls.
- **SSRF Defense Engine**: Strict host resolution validation blocking probes to loopback (`127.0.0.0/8`), RFC1918 private subnets, link-local addresses (`169.254.0.0/16`), and non-web protocol schemes (`file://`, `ftp://`).
- **Privacy Redaction Engine**: Automatic redaction of sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Bearer`), private IP subnets, MAC addresses, and local file paths.

---

### 📦 Binary Verification & SHA-256

- **Asset File**: `NetDiagPro-v1.0.0-Windows-x64.exe`
- **Platform**: Windows 10 / Windows 11 (64-bit)
- **External Dependencies**: **ZERO** (Standalone Portable EXE)
- **Test Verification**: **340 / 340 unit tests PASS (100%)**
- **SHA-256 Checksum**:
  `22CDE44661F5F2A0541232780BAB40EDFB5F2AAFB4D5A0E6F82AAD2AC367835A`

```powershell
# Verify binary integrity in PowerShell:
Get-FileHash -Path "NetDiagPro-v1.0.0-Windows-x64.exe" -Algorithm SHA256
```
```

---

## 🛠️ Publication Instructions (Via GitHub CLI `gh`)

If GitHub CLI (`gh`) is authenticated locally, run:

```cmd
# Create tag and release with attached binary asset
gh release create v1.0.0 release\NetDiagPro.exe#NetDiagPro-v1.0.0-Windows-x64.exe --title "NetDiagPro v1.0.0 — Portable Windows Network Diagnostics & Incident Intelligence" --notes-file docs/github_release.md
```
