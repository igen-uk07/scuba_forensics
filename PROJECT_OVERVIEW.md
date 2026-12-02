# 🔍 SCUBA Forensics — Project Overview

**Forensic Investigation of Phishing Attacks: Automated Reconstruction of the Attack Chain**

> Group Members: Mayank (500121865) · Sandeep Negi (500123847) · Harshit Goel (500125668)

---

## What Is This Project?

Phishing attacks don't happen in a single moment — they unfold across multiple stages:

1. A malicious link is delivered (email, SMS, ad)
2. The victim clicks it — a phishing page loads
3. Credentials or sensitive data are harvested
4. The victim is redirected to the real site (to avoid suspicion)
5. Stolen credentials are used for unauthorized access

Each of these stages leaves **forensic artifacts** scattered across different data sources: browser history, DNS query logs, network traffic captures, downloaded files, and OS system logs. Today, investigators must manually piece these together — a slow, error-prone process where critical evidence is often missed.

**SCUBA Forensics** proposes a system that *automatically* collects, normalizes, correlates, and visualizes these artifacts into a single unified **attack chain timeline**.

---

## The Problem It Solves

| Pain Point | How SCUBA Addresses It |
|---|---|
| Artifacts siloed across browser, DNS, network, OS | Unified collection from all sources |
| Timestamps in different formats/timezones | Normalized to UTC for accurate ordering |
| Manual correlation of URLs, IPs, domains | Automated correlation engine with shared indicators |
| Missing evidence hard to detect | Gap & inconsistency detection |
| Hard to communicate findings | Visual attack-chain graph + structured report |

---

## How It Works — The 4-Stage Pipeline

```
┌─────────────┐    ┌─────────────┐    ┌─────────────┐    ┌─────────────┐
│  1. COLLECT │───▶│  2. EXTRACT │───▶│ 3. CORRELATE│───▶│  4. REPORT  │
└─────────────┘    └─────────────┘    └─────────────┘    └─────────────┘
  Browser history    URLs, domains,     Link events via    Chronological
  Cache, downloads   IPs, file hashes,  shared indicators  timeline, attack
  DNS/network logs   UTC timestamps     + time windows;    chain graph,
  System logs                           confidence scores  gap/inconsistency
                                                           flags
```

### Stage 1 — Collect
Pull raw artifacts from:
- **Browser artifacts**: history SQLite DB, cache, downloads list
- **DNS logs**: resolver cache or packet capture (PCAP)
- **Network logs**: firewall/proxy logs, PCAP files
- **System logs**: Windows Event Log / Linux syslog, file system changes

### Stage 2 — Extract
Parse each artifact type into a normalized intermediate representation:
- Canonical URL form (strip trackers, normalize encoding)
- Domain + IP address extraction
- File hash computation (SHA-256)
- All timestamps converted to **UTC ISO 8601**

### Stage 3 — Correlate
The core innovation — the **Correlation Engine**:
- Finds events sharing the same URL, domain, or IP across different artifact sources
- Uses configurable time windows (e.g., ±60 seconds) to group related events
- Assigns **confidence scores** (High / Medium / Low) based on how many indicators match
- Flags **gaps** (e.g., DNS query for a domain with no corresponding browser visit) and **inconsistencies** (e.g., network connection before DNS resolution)

### Stage 4 — Report
- **Chronological timeline**: every correlated event in order
- **Attack-chain graph**: nodes = events, edges = correlations
- **Investigation report**: structured JSON + human-readable summary
- **Gap/inconsistency flags**: highlighted anomalies needing manual review

---

## Artifact Sources Supported

| Source | What It Reveals |
|---|---|
| Browser History (SQLite) | Every URL visited, time of visit |
| Browser Cache | Resources downloaded per page |
| Browser Downloads | Files saved to disk, source URL |
| DNS Query Log | Which domains were resolved, when |
| Network Traffic (PCAP) | IPs connected to, data transferred |
| Firewall/Proxy Logs | Allowed/denied connections |
| Windows Event Log | Process creation, login events |
| File System Log | New files created, executables run |

---

## Key Innovations

1. **Multi-source correlation** — not just one log file, but all of them together
2. **Confidence scoring** — not all correlations are equal; the system rates them
3. **Gap detection** — absence of evidence is itself evidence
4. **Reproducible methodology** — same inputs → same timeline, every time
5. **No victim data needed** — demonstrated entirely in a controlled lab environment

---

## Validation Approach

The system is validated in a **controlled lab environment**:
- A self-hosted phishing page mimics a real bank login
- A test victim VM browses normally, then clicks a phishing link
- All artifacts are collected from the VM
- The tool's reconstructed timeline is compared against the **known ground truth** attack sequence

This means no real victim data, no proprietary systems, and full reproducibility.

---

## Tech Stack (Planned)

| Component | Technology |
|---|---|
| Artifact Parsers | Python (sqlite3, dpkt/scapy, python-evtx) |
| Correlation Engine | Python (custom graph-based) |
| Timeline Storage | JSON / SQLite |
| Visualization | NetworkX + Matplotlib / D3.js |
| Report Generation | Jinja2 HTML templates |
| Lab Environment | VirtualBox VM + GoPhish / self-hosted phishing page |
