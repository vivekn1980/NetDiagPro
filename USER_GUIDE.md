# NetDiagPro User Guide

## Overview
NetDiagPro is a standalone, portable Windows 10/11 64-bit network diagnostic and incident-intelligence application. It runs 100% offline without requiring installation, administrative privileges, Python, Node.js, or external runtime libraries.

---

## Quick Start Guide

### 1. Launching NetDiagPro
Simply double-click `NetDiagPro.exe`. No setup or installation installer is required.

### 2. Running Diagnostics
1. Enter a target domain (e.g. `example.com`), IP address (`93.184.216.34`), or URL (`https://example.com/api`).
2. Select a Diagnostic Profile:
   - **Standard**: Fast multi-layer diagnostic suite.
   - **Advanced**: Deep DNS wire comparison, TLS security inspection, and PMTU discovery.
   - **WEB/CDN**: Web endpoint availability, CDN edge, WAF, and cache analysis.
   - **OTT**: Media streaming, HLS/DASH manifest syntax, and DRM key signaling analysis.
   - **SECURITY**: Defensive rate-limiting, WAF challenge, and traffic pressure inspection.
3. Click **Run Diagnostics**.

### 3. Incident Investigation & Case Management
1. View overall health scores and primary root-cause findings on the **Incident Overview** tab.
2. Track live step progress on the **Incident Timeline** tab.
3. Open an incident case on the **Incident Investigation** tab to attach session evidence, document findings, and record investigation actions.
4. Review evidence-based remediation guidance on the **Incident Knowledge** tab.

### 4. Generating Reports
Click **Export Report** to generate:
- **HTML Report**: Interactive dark-themed offline dashboard.
- **Vector PDF Report**: Publication-grade ReportLab PDF.
- **JSON Report**: Machine-readable diagnostic snapshot.
- **Incident Case Package**: Complete investigation archive with audit trail.
