# NetDiagPro Feature & Capability Reference

## Overview

NetDiagPro v1.0.0 provides a complete suite of network diagnostic tools, web performance metrics, incident correlation intelligence, investigation workflows, and multi-format report generation designed for Windows 10/11 environments.

---

## 📡 1. Network Diagnostics

### 1.1 DNS Diagnostics & Wire Comparison
- **Multi-Record Query**: Executes queries for `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `NS`, and `SOA` records.
- **Side-by-Side Resolver Comparison**: Benchmark system DNS against public high-performance resolvers (Google `8.8.8.8`, Cloudflare `1.1.1.1`, Quad9 `9.9.9.9`).
- **Wire Format Inspection**: Inspects raw DNS wire flags, TTL values, and response authoritative bits.

### 1.2 ICMP Ping Execution
- **Statistical Breakdown**: Measures minimum, maximum, average, and median round-trip times (RTT).
- **Packet Loss & Jitter**: Calculates exact packet loss percentages and packet arrival jitter variance.

### 1.3 TCP Connectivity Probe
- **Port Reachability**: Scans standard network service ports (`80`, `443`, `22`, `53`, `8080`, `8443`).
- **Handshake Latency**: Measures TCP SYN-ACK connection setup time in milliseconds.

### 1.4 Hop-by-Hop Traceroute & PathPing
- **Route Discovery**: Maps network path up to 30 hops using OS command integration (`tracert -d`, `pathping -n`).
- **Intermediate Bottleneck Detection**: Pinpoints exact hops experiencing high latency or packet drop rates.

### 1.5 Path MTU Discovery (PMTU)
- **Fragmentation Boundary Scanner**: Determines maximum transmission unit boundaries without IP fragmentation using Don't Fragment (DF) ICMP probes.

### 1.6 Local Network Configuration
- **Adapter & Gateway Audit**: Enumerates active network interface controllers (NICs), local IPv4/IPv6 addresses, subnet masks, default gateways, and system DNS resolvers.

---

## 🌐 2. Web, CDN & Edge Diagnostics

### 2.1 Native Curl-Style HTTP Diagnostic Engine
NetDiagPro implements the core capabilities of CLI tools (`curl -v`, `curl -I`, `curl -L`, `curl -w`) directly in pure Python using low-level sockets—**without requiring `curl.exe` or external binaries**.

```text
┌──────────────────────────────────────────────────────────────────────────────────┐
│                   Curl-Style HTTP Timing Breakdown (curl -w)                     │
├─────────────┬─────────────┬─────────────┬─────────────────┬──────────┬───────────┤
│   DNS Lookup│  TCP Connect│TLS Handshake│ HTTP Request    │ TTFB     │ Transfer  │
│   (dns_ms)  │  (tcp_ms)   │  (tls_ms)   │ (Headers Sent)  │ (ttfb_ms)│(trans_ms) │
└──────┬──────┴──────┬──────┴──────┬──────┴────────┬────────┴────┬─────┴─────┬─────┘
       └─────────────┴─────────────┴────────────────┴─────────────┴───────────┘
                                Total Duration (total_ms)
```

- **Millisecond Timing Telemetry**:
  - `dns_ms`: Domain Name System resolution latency.
  - `tcp_ms`: TCP 3-way handshake completion time.
  - `tls_ms`: TLS/SSL negotiation and cipher exchange duration.
  - `ttfb_ms`: Time-To-First-Byte from HTTP request dispatch to initial response byte.
  - `transfer_ms`: Duration of HTTP response payload downloading.
  - `total_ms`: End-to-end execution time.
- **HTTP Redirect Chain Tracking (`curl -L`)**: Follows up to 5 intermediate redirects (`301`, `302`, `307`, `308`), recording intermediate URLs, status codes, and latency per hop.
- **Verbose Connection Trace (`curl -v`)**: Logs full outgoing request headers, incoming response headers, socket connection state, and TLS cipher suites.
- **Sensitive Data Protection**: Automatically redacts sensitive HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Bearer`).
- **Response Size Safety Cap**: Enforces a 256 KB response body cap to prevent memory exhaustion on large file downloads.

### 2.2 CDN & Cache Diagnostics
- **Edge Provider Detection**: Identifies CDN edge vendors (Cloudflare, AWS CloudFront, Akamai, Fastly, Imperva) via HTTP headers and CNAME records.
- **Cache Hit / Miss Inspection**: Analyzes cache response headers (`X-Cache`, `CF-Cache-Status`, `X-Served-By`, `Age`, `Cache-Control`).

### 2.3 WAF & Security Inspection
- **WAF Challenge Identification**: Detects Web Application Firewall challenges, Javascript validation pages, and HTTP 403 Forbidden rules.
- **Rate-Limiting Throttling**: Identifies HTTP 429 Too Many Requests responses and inspects `Retry-After` header directives.

### 2.4 Defensive DDoS Symptom Analyzer
- **Passive Overload Indicators**: Evaluates HTTP 502/503/504 error ratios, connection refusal rates, and RTT spikes. Includes strict disclaimers clarifying passive diagnostic observation vs. active stress testing.

---

## 🎬 3. Media & OTT Streaming Diagnostics

### 3.1 HLS & DASH Manifest Inspector
- **M3U8 & MPD Syntax Validator**: Parses HTTP Live Streaming (HLS) master/media playlists and Dynamic Adaptive Streaming over HTTP (DASH) manifests.
- **Bitrate Tier Audit**: Evaluates available resolution tiers, audio/video stream variants, and segment target durations.

### 3.2 DRM Key Signaling Verification
- **DRM System Detection**: Identifies Widevine, FairPlay, and PlayReady DRM protection signaling.
- **License Server Reachability**: Verifies network reachability to configured Key Security Server URIs.

---

## 🧠 4. Incident Intelligence & Correlation Engine

### 4.1 Historical Session Delta Analysis
- **Shift Analysis**: Automatically compares current diagnostic test runs against past saved sessions for the same target domain.
- **Metric Delta Highlights**: Highlights latency increases, newly failing tests, or IP address routing changes.

### 4.2 Cross-Layer Incident Correlation
- **Multi-Layer Reasoning**: Evaluates dependencies between physical NIC, DNS resolution, IP routing, TCP transport, TLS handshake, and HTTP application layers.
- **False Positive Reduction**: Prevents misdiagnosing HTTP application failures when underlying DNS resolution is broken.

### 4.3 Explainable Root-Cause Intelligence (RCI)
- **Hypothesis Generator**: Formulates primary and secondary root-cause candidates.
- **Causal Dependency Chain**: Visualizes directional causal graphs (e.g., `[DNS Timeout] ──(CAUSES)──> [HTTP Connection Failure]`).
- **Contradiction Engine**: Identifies conflicting diagnostic evidence items to prevent overclaiming root causes.
- **Confidence Scoring**: Assigns transparent confidence scores (`HIGH`, `MEDIUM`, `LOW`) based on evidence weight.

---

## 🗂️ 5. Incident Management & Evidence Workspace

### 5.1 Live Incident Timeline
- **Real-Time Pipeline**: Streamed log of execution milestones, warnings, and error events during diagnostic runs.
- **Timeline Search & Filter**: Filter timeline entries by severity (`ALL`, `ERRORS`, `WARNINGS`) or text query.

### 5.2 Production Investigation Workspace
- **Investigation Lifecycle**: Track investigation state (`NEW`, `INVESTIGATING`, `VERIFIED`, `RESOLVED`).
- **Dynamic Checklists**: Generates recommended step-by-step diagnostic verification actions.

### 5.3 Case Management & Immutable Audit Trail
- **Incident Cases**: Create, update, and manage formal incident case tickets (`sessions/cases/`).
- **Evidence Registry**: Attach diagnostic results, network trace snippets, and logs to active cases.
- **Immutable Audit Log**: Maintains a timestamped, actor-attributed event log of case actions.

### 5.4 Incident Knowledge Base & Remediation Intelligence
- **Similarity Search**: Performs local, explainable vector-less similarity matching against past verified incident cases.
- **Remediation Patterns**: Suggests evidence-based resolution steps based on historical success rates.

---

## 📄 6. Reporting & Export

### 6.1 Multi-Format Generators
- **Interactive Dark-Themed HTML Dashboard**: Styled, offline HTML dashboard with expandable inspector panels and score badges.
- **Vector PDF Report**: Publication-grade PDF document generated using ReportLab, formatted with timing summary tables and findings.
- **JSON Telemetry Schema**: Complete machine-readable JSON representation of diagnostic sessions.
