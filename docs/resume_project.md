# Resume Project Description

## Title
**NetDiagPro — Network Diagnostics & Incident Intelligence Platform**

## Technology Stack
**Python 3.13 | PySide6 (Qt6) | Network Sockets | DNS Wire Format | HTTP/TLS | CDN/WAF Diagnostics | Incident Correlation | PyInstaller**

---

## 📌 Polished Resume Bullets

- **Engineered a 100% Portable Windows Desktop Platform**: Developed an offline network diagnostic and incident-intelligence platform in Python 3.13 and PySide6, packaged via PyInstaller into a single zero-dependency executable backed by a 340-test automated regression suite (100% pass rate).
- **Implemented Native Low-Level Curl Diagnostic Engine**: Built a pure Python socket client implementing `curl -v`, `curl -I`, `curl -L`, and `curl -w` telemetry without external dependencies, capturing millisecond timing breakdowns (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `transfer_ms`, `total_ms`) and tracking 5-hop HTTP redirect chains.
- **Architected Explainable Root-Cause Intelligence (RCI)**: Designed a deterministic correlation engine that evaluates evidence across DNS, IP routing, TCP, TLS, and HTTP application layers, generating directional causal dependency graphs, confidence scores (`HIGH`/`MEDIUM`/`LOW`), and contradiction metrics.
- **Built End-to-End Production Incident Workspaces**: Created interactive investigation checklists, persistent case management (`sessions/cases/`), evidence registries, and immutable audit logs to streamline L1/L2/L3 troubleshooting workflows.
- **Hardened Security & Data Privacy**: Enforced client-side SSRF defenses (`SSRFGuard`) blocking diagnostic probes to loopback and private subnets, alongside an automated redaction engine masking sensitive headers (`Authorization`, `Cookie`, `X-Api-Key`) and local user paths across HTML, PDF, and JSON reports.

---

## 💡 Bullet Variations by Focus Area

### For Software Engineering / Backend Roles:
> *Architected an evidence-driven network diagnostic platform in Python/PySide6 featuring a low-level socket-based HTTP/TLS timing engine, cross-layer correlation algorithms, and multi-format report generators (HTML, PDF, JSON), verified by 340 automated unit tests.*

### For SRE / Systems / DevOps Roles:
> *Built a zero-telemetry Windows incident investigation toolkit unifying DNS wire comparison, traceroute bottleneck analysis, CDN edge detection, WAF throttling inspection, and automated historical delta comparison into a portable EXE.*

### For Security / Security Operations (SecOps) Roles:
> *Designed client-side SSRF guards and automated sensitive-header/PII redaction mechanisms into a local incident investigation platform, enabling secure network troubleshooting in compliance-restricted enterprise environments.*
