# NetDiagPro Screenshot & Visual Artifact Guide

This directory contains visual documentation and screenshot capture instructions for the NetDiagPro v1.0.0 application user interface.

---

## 📸 Standard Screenshot Catalog

When capturing official screenshots for documentation, release notes, or portfolio showcases, capture the primary NetDiagPro window at **1920×1080 resolution** with dark theme active.

### 1. `incident-overview.png`
- **View**: Main Application Window -> **`Incident Overview`** Tab.
- **Content**: Shows overall health scores (*Network*, *CDN*, *OTT*), status badges (*HEALTHY*, *DEGRADED*, *FAULTY*), primary root-cause assessment banner, correlated findings summary, and causal dependency chain.

### 2. `diagnostic-results.png`
- **View**: Main Application Window -> **`Findings & Recommendations`** / **`Structured Metrics`** Tab.
- **Content**: Displays the diagnostic module execution table on the left (showing test status icons, module names, execution times, summaries) alongside categorized findings on the right.

### 3. `incident-timeline.png`
- **View**: Main Application Window -> **`Incident Timeline`** Tab.
- **Content**: Displays the live streaming incident timeline table, timestamped execution events, severity filter buttons (*All*, *Errors*, *Warnings*), and search query input.

### 4. `historical-comparison.png`
- **View**: Main Application Window -> **`Historical Comparison`** Tab.
- **Content**: Displays side-by-side metric comparison between current diagnostic run and previous saved sessions, highlighting latency deltas, status shifts, and IP changes.

### 5. `root-cause-intelligence.png`
- **View**: Main Application Window -> **`Incident Overview`** Tab (RCI Detail View).
- **Content**: Highlights explainable root-cause hypothesis, causal dependency chain diagram (`[Node A] ──(CAUSES)──> [Node B]`), confidence level, and contradiction evaluation notes.

### 6. `incident-investigation.png`
- **View**: Main Application Window -> **`Incident Investigation`** Tab.
- **Content**: Displays the active investigation workspace, investigation ID, state badge (*INVESTIGATING*), evidence registry table, and recommended step-by-step investigation checklist.

### 7. `incident-knowledge.png`
- **View**: Main Application Window -> **`Incident Knowledge`** Tab.
- **Content**: Displays similarity match scores against past incident cases, evidence-based remediation recommendations, and reusable troubleshooting patterns.

### 8. `http-diagnostic.png`
- **View**: Main Application Window -> **`HTTP Diagnostic`** Tab.
- **Content**: Displays Curl-Style HTTP telemetry breakdown, millisecond timing table (`dns_ms`, `tcp_ms`, `tls_ms`, `ttfb_ms`, `transfer_ms`, `total_ms`), HTTP redirect chain, response headers, and verbose connection trace logs (`curl -v`).

---

## 🛠️ Recommended Capture Procedure

1. Launch `release\NetDiagPro.exe`.
2. Input target URL: `https://example.com`.
3. Select Profile: **`WEB / CDN`** or **`Advanced`**.
4. Click **`Start Diagnostic`**.
5. Once completed, navigate to each designated tab and take high-resolution screenshots (`1920x1080` or `1440x900`).
6. Save images as PNG files matching the exact filenames listed above.
