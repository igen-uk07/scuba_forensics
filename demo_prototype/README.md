# SCUBA FORENSICS — Phishing Attack Chain Reconstruction
## Demo Prototype v0.1.0

> **SCUBA FORENSICS** | Forensic Investigation of Phishing Attacks: Automated Reconstruction of the Attack Chain

---

## Overview

This prototype demonstrates the core workflow of the SCUBA FORENSICS phishing
investigation pipeline. It ingests simulated forensic artifacts from four
sources, correlates events across those sources using shared indicators and
time windows, detects gaps and inconsistencies, and outputs a chronological
attack timeline plus a structured JSON report.

### Simulated Attack Scenario

A corporate user (`jdoe` on `WORKSTATION-07`) receives a phishing email and
triggers the following attack chain:

```
Phishing email → Malicious redirect chain → Fake Bank of America login page
    → Credential harvesting → Malware download (security_update.exe)
        → Victim redirected to real bank (cover story)
            → Malware execution → Encoded PowerShell → C2 exfiltration
                → Persistence (HKCU\Run registry key)
```

---

## Requirements

- **Python 3.8+** (standard library only — no third-party packages needed)
- Windows, macOS, or Linux

---

## Directory Structure

```
demo_prototype/
├── scuba_forensics_demo.py       ← Main analysis script
├── README.md                     ← This file
├── report.json                   ← Generated after first run
└── sample_artifacts/
    ├── browser_history.json      ← Simulated Chrome browser history
    ├── dns_logs.json             ← Simulated DNS resolver logs
    ├── network_logs.json         ← Simulated firewall/Wireshark connection log
    └── system_logs.json          ← Simulated Windows Security + Sysmon events
```

---

## How to Run

1. **Open a terminal** (PowerShell, CMD, or bash) and navigate to the
   `demo_prototype` folder:

   ```powershell
   cd d:\Scuba\demo_prototype
   ```

2. **Run the script**:

   ```powershell
   python scuba_forensics_demo.py
   ```

   Or from the `d:\Scuba` root:

   ```powershell
   python demo_prototype/scuba_forensics_demo.py
   ```

3. **View the console output** — the script prints:
   - All loaded artifacts
   - Normalised UTC timestamps
   - Correlated event clusters with confidence scores
   - Gap/inconsistency flags with severity levels
   - A full chronological attack timeline
   - An attack chain narrative summary

4. **Inspect `report.json`** — saved automatically in `demo_prototype/` after
   each run. Contains the full timeline, clusters, and flags in machine-readable
   JSON.

---

## What the Prototype Demonstrates

| Pipeline Step | Description |
|---|---|
| **Artifact Loading** | Reads JSON artifact files from `sample_artifacts/` |
| **Timestamp Normalisation** | Converts all timestamps (including `Z`-suffix ISO-8601) to UTC-aware `datetime` objects |
| **Correlation Engine** | Builds an inverted index of domains/IPs → events; groups events within a configurable time window (default ±60 s); assigns a confidence score based on source diversity, time proximity, and indicator suspiciousness |
| **Gap Detection** | Five automated checks: DNS-without-browser-visit, network-without-DNS, exe-download-without-execution, suspicious process chains, large outbound transfers |
| **Timeline Assembly** | All events merged and sorted chronologically |
| **Report Generation** | Structured `report.json` with statistics, timeline, clusters, and flags |

---

## Configuration

Edit the constants near the top of `scuba_forensics_demo.py`:

| Constant | Default | Description |
|---|---|---|
| `CORRELATION_WINDOW_SECS` | `60` | Time window (±seconds) for event correlation |
| `EXFIL_THRESHOLD_BYTES` | `100000` | Sent-bytes threshold for exfiltration flag |

---

## Extending the Prototype

To add new artifact sources:
1. Create a new JSON file in `sample_artifacts/` following the same structure
   (`source`, `entries[]` with `id`, `timestamp`, and indicator fields).
2. Add a `normalise_<source>()` function modelled on the existing ones.
3. Include the normalised events in the `all_events` list in `main()`.

---

*SCUBA FORENSICS — Digital Forensics & Incident Response*
