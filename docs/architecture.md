# NetDiagPro Architecture & Technical Design Specification

## Overview

NetDiagPro is designed using a decoupled, event-driven, multi-tier architecture in Python 3.13 and PySide6 (Qt6). The platform separates diagnostic probe execution, protocol parsing, statistical health analysis, historical delta comparison, cross-layer incident correlation, explainable root-cause intelligence, case management, and multi-format report generation.

---

## 🏗️ End-to-End System Pipeline

```mermaid
flowchart TD
    UI[PySide6 GUI Main Window] -->|User Trigger / Profile| Worker[DiagnosticWorker QThread]
    Worker -->|Execute Session| Engine[DiagnosticEngine]
    
    subgraph Diagnostic Execution Layer
        Engine --> ModDNS[DNS Wire Diagnostic]
        Engine --> ModPing[ICMP Ping Diagnostic]
        Engine --> ModTCP[TCP Port Diagnostic]
        Engine --> ModHTTP[Curl-Style HTTP Diagnostic]
        Engine --> ModTrace[Traceroute & PathPing Diagnostic]
        Engine --> ModTLS[TLS/SSL Security Diagnostic]
        Engine --> ModCDN[CDN Edge & Cache Diagnostic]
        Engine --> ModWAF[WAF & Rate Limit Diagnostic]
        Engine --> ModDDoS[Defensive DDoS Symptom Diagnostic]
        Engine --> ModMTU[Path MTU Discovery Diagnostic]
        Engine --> ModOTT[HLS/DASH & DRM Diagnostic]
    end
    
    Diagnostic Execution Layer -->|Raw Output & Metrics| Models[TestResult & Data Models]
    
    subgraph Intelligence & Correlation Pipeline
        Models --> AnalEngine[AnalysisEngine & HealthScorer]
        AnalEngine --> HistComp[DeltaAnalyzer & Historical Comparison]
        HistComp --> Correlation[CrossLayerCorrelationEngine]
        Correlation --> RCI[RootCauseIntelligenceEngine]
    end
    
    subgraph Incident Management & Knowledge
        RCI --> Workspace[InvestigationEngine & Checklist]
        Workspace --> CaseRepo[CaseManagement & AuditTrail]
        CaseRepo --> KnowledgeEngine[IncidentKnowledgeEngine]
    end
    
    subgraph Export & Presentation Layer
        KnowledgeEngine --> RepMgr[ReportManager]
        RepMgr --> HTMLRep[Offline HTML Dashboard]
        RepMgr --> PDFRep[Vector ReportLab PDF]
        RepMgr --> JSONRep[Machine-Readable JSON]
        RCI -->|Signal Updates| UI
    end
```

---

## 🧩 Architectural Layers & Responsibilities

### 1. Presentation & UI Layer (`gui/`)
- **`main_window.py`**: PySide6 desktop interface featuring 10 primary workspace tabs:
  1. *Incident Overview*: High-level health scores, primary findings, and correlated root causes.
  2. *Incident Investigation*: Production investigation workspace, evidence chain, and step-by-step checklist.
  3. *Incident Knowledge*: Evidence-based remediation recommendations and reusable troubleshooting patterns.
  4. *HTTP Diagnostic*: Curl-style timing breakdown (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `transfer_ms`, `total_ms`), header telemetry, redirect chain, and verbose connection traces.
  5. *Incident Timeline*: Real-time stream of diagnostic execution events, warnings, and errors.
  6. *DNS Deep Analysis*: Side-by-side DNS resolver comparison benchmarks (System vs. 8.8.8.8 vs. 1.1.1.1).
  7. *Historical Comparison*: Metric shifts and delta analysis against past target sessions.
  8. *Findings & Recommendations*: Categorized PASS/WARNING/FAILED findings.
  9. *Structured Metrics*: Raw metric key-value dictionaries.
  10. *Raw Output*: Verbatim OS command outputs and raw socket trace logs.

### 2. Thread Safety & Worker Thread (`gui/main_window.py`)
- **`DiagnosticWorker`**: Subclass of `QThread` executing diagnostic suites off the Qt UI thread to maintain 60 FPS UI responsiveness.
- **Signal-Slot Communication**: Uses PySide6 signals (`step_started`, `step_completed`, `timeline_event`, `run_finished`, `progress_updated`) for live status updates.
- **Cancellation Guarantee**: Atomic boolean flags (`cancel_requested`) checked before and during every diagnostic module execution to provide instantaneous non-blocking aborts.

### 3. Diagnostic Engine & Probes (`engine/` & `diagnostics/`)
- **`DiagnosticEngine`**: Module orchestrator running active test profiles (*Standard*, *Advanced*, *WEB/CDN*, *OTT*, *SECURITY*, *Custom*).
- **Native Socket Engines**:
  - `diagnostics/http_diagnostic.py`: Low-level Python socket client probing DNS resolution, TCP handshake, TLS negotiation, TTFB, and chunked transfer latency (`curl -v`, `curl -L`, `curl -w`).
  - `diagnostics/dns_diagnostic.py`: Deep DNS wire-format query generator and multi-resolver comparator.
  - `diagnostics/tls_diagnostic.py`: TLS certificate parser, cipher suite inspector, and expiration validator.
  - `diagnostics/cdn_diagnostic.py`: Passive CDN header inspector and edge node resolver.
  - `diagnostics/waf_diagnostic.py`: Rate-limiting and WAF challenge detector.
  - `diagnostics/ddos_diagnostic.py`: Defensive overload symptom analyzer with operational disclaimers.
  - `diagnostics/mtu_diagnostic.py`: DF-bit ICMP fragmentation boundary scanner.
  - `diagnostics/ott_diagnostic.py`: HLS/DASH manifest syntax validator and DRM key signaling checker.

### 4. Parsers & Utility Protection (`parsers/` & `utils/`)
- **`ssrf_guard.py` (`SSRFGuard`)**: Enforces strict URL scheme (`http`, `https`) and IP range filtering to block SSRF probes against loopback, RFC1918 private subnets, and link-local ranges.
- **`redactor.py` (`SensitiveDataRedactor`)**: Redacts private IP subnets, MAC addresses, Windows file paths, and sensitive HTTP headers (`Authorization`, `Cookie`, `X-Api-Key`, `Bearer`).
- **`parsers/`**: Specialized regex and binary string parsers for OS command outputs (`nslookup`, `ping`, `tracert`, `pathping`, `ipconfig`).

### 5. Intelligence & Analysis Pipeline (`engine/` & `analyzers/`)
- **`AnalysisEngine` & `HealthScorer`**: Calculates aggregate network health scores (0–100) and component sub-scores (*Network*, *CDN*, *OTT*).
- **`DeltaAnalyzer`**: Compares current metrics against historical baseline sessions stored under `sessions/`.
- **`CrossLayerCorrelationEngine`**: Evaluates cross-layer dependencies (e.g., DNS resolution failure causing downstream HTTP connection timeout).
- **`RootCauseIntelligenceEngine` (RCI)**: Formulates primary root-cause hypotheses, constructs causal dependency graphs, calculates confidence scores (HIGH/MEDIUM/LOW), and detects evidence contradictions.

### 6. Incident Management & Knowledge Engine (`engine/`)
- **`InvestigationEngine`**: Manages incident investigation lifecycle states (`NEW`, `INVESTIGATING`, `VERIFIED`, `RESOLVED`) and generates dynamic investigation checklists.
- **`CaseRepository`**: Maintains persistent incident cases, evidence registries, and immutable audit logs under `sessions/cases/`.
- **`IncidentKnowledgeEngine`**: Performs local similarity matching against past verified incident cases to provide evidence-based remediation recommendations.

### 7. Multi-Format Reporting (`reports/`)
- **`ReportManager`**: Coordinates export generation.
  - `html_report.py`: Builds interactive dark-themed HTML report dashboards.
  - `pdf_report.py`: Renders vector publication-grade PDFs via ReportLab.
  - `json_report.py`: Serializes full diagnostic telemetry schemas.

---

## 🔒 Security Boundaries & Data Isolation

1. **Client-Side Execution Only**: No server component; runs purely within the client workstation environment.
2. **Local Data Storage**: Sessions, cases, and knowledge items persist strictly in local JSON files under `sessions/`.
3. **SSRF Guard**: Pre-checks host resolution before socket creation.
4. **Memory Redaction**: Sensitive headers purged prior to log writing and report rendering.
