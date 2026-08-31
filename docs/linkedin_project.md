# LinkedIn Project Showcase

## 🚀 NetDiagPro v1.0.0 — Portable Windows Network Diagnostics & Incident Intelligence Platform

I am excited to share **NetDiagPro v1.0.0**, a open-source, portable Windows desktop application designed to streamline network troubleshooting, web performance analysis, and incident root-cause investigation for Engineers, SREs, and IT System Administrators.

---

### ❓ The Problem
When network degradation strikes, L1/L2/L3 engineers usually have to manually run multiple command-line utilities (`ping`, `nslookup`, `tracert`, `curl`, `pathping`), copy-paste logs, compare current metrics with past logs by hand, guess root causes across DNS/TCP/TLS/CDN/WAF layers, and write incident tickets from scratch.

### 💡 The Solution
**NetDiagPro** unifies multi-layer diagnostics, live event timelines, cross-layer correlation, explainable root-cause intelligence, interactive investigation checklists, case management, and publication-grade reporting into a single **100% portable Windows executable**.

---

### 🛠️ Technical & Architectural Highlights

- **Native Curl-Style HTTP Engine**: Pure Python socket client replicating `curl -v`, `curl -I`, `curl -L`, and `curl -w` without `curl.exe` or external runtime dependencies. Computes millisecond timing breakdowns (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `transfer_ms`, `total_ms`) and tracks 5-hop HTTP redirect chains.
- **Cross-Layer Incident Correlation Engine**: Correlates evidence across DNS, IP routing, TCP handshake, TLS security, and HTTP application layers to eliminate false positives.
- **Explainable Root-Cause Intelligence (RCI)**: Generates primary/secondary root cause hypotheses, directional causal dependency chains, evidence contradiction checks, and transparent confidence scores (`HIGH`/`MEDIUM`/`LOW`).
- **Production Incident Management**: Includes live timeline execution tracking, step-by-step investigation checklists, case management, evidence registries, and immutable audit logs (`sessions/cases/`).
- **Security & Privacy First**: 100% offline with client-side SSRF protection (`SSRFGuard`) and automated redaction of sensitive headers (`Authorization`, `Cookie`, `X-Api-Key`) across HTML, PDF, and JSON reports.
- **Production Quality**: Built in Python 3.13 + PySide6 (Qt6); verified by a **340/340 unit test suite (100% pass rate)** and packaged into a zero-dependency portable `.exe`.

---

### 📊 Project Repositories & Docs
- **GitHub Repository**: [NetDiagPro on GitHub]
- **Documentation**: Includes complete architecture diagrams, security policies, user guides, and portfolio case studies under `docs/`.

#Python #PySide6 #Networking #SRE #DevOps #CyberSecurity #OpenSource #SoftwareEngineering #IncidentManagement #SystemArchitecture
