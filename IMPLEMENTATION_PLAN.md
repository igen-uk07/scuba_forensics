# 🗺️ SCUBA Forensics — Implementation Plan

**Forensic Investigation of Phishing Attacks: Automated Reconstruction of the Attack Chain**

---

## Overview

| | |
|---|---|
| **Total Phases** | 5 |
| **Language** | Python 3.10+ |
| **Environment** | Windows/Linux + VirtualBox VM |
| **Output** | CLI tool + JSON report + visual attack graph |

---

## Phase 1 — Lab Setup & Simulated Attack Generation

**Goal:** Create a controlled environment that generates realistic forensic artifacts to develop and test against.

### Tasks
- [ ] Set up VirtualBox with a Windows 10 victim VM (snapshots for clean/infected states)
- [ ] Deploy a self-hosted phishing page (Python Flask) mimicking a bank login page
- [ ] Configure DNS to resolve the fake domain on the local network
- [ ] Script a simulated victim session: browse normally → click phishing link → submit creds → redirect
- [ ] Capture artifacts during the session:
  - Export Chrome SQLite history & downloads DB
  - Capture DNS queries (Wireshark / `tshark`)
  - Capture network traffic (PCAP)
  - Export Windows Event Log (`.evtx`)
- [ ] Document the **ground truth** attack sequence as the validation baseline

### Deliverables
- `lab/` — setup scripts, phishing page source, victim session script
- `artifacts/sample/` — a complete set of raw artifact files from a simulated attack
- `ground_truth.json` — the known attack timeline used for validation

---

## Phase 2 — Artifact Collection & Parsing Module

**Goal:** Build parsers that read each artifact type and produce a normalized intermediate format.

### Architecture

```
artifacts/
├── browser/
│   ├── browser_parser.py     # reads Chrome/Firefox SQLite history
│   ├── cache_parser.py       # reads browser cache index
│   └── downloads_parser.py   # reads downloads DB
├── network/
│   ├── pcap_parser.py        # reads .pcap via dpkt/scapy
│   └── proxy_parser.py       # reads proxy/firewall logs
├── dns/
│   └── dns_parser.py         # reads DNS resolver cache / tshark output
└── system/
    ├── evtx_parser.py        # reads Windows Event Log (.evtx)
    └── fs_parser.py          # reads file system change logs
```

### Normalized Event Schema (output of every parser)
```json
{
  "event_id": "uuid",
  "source": "browser_history | dns | network | system",
  "timestamp_utc": "2024-01-15T10:23:45.123Z",
  "event_type": "url_visit | dns_query | tcp_connect | file_created | process_exec",
  "indicators": {
    "url": "http://fake-bank.xyz/login",
    "domain": "fake-bank.xyz",
    "ip": "192.168.1.50",
    "file_hash": "sha256:abc123..."
  },
  "raw": { ...original fields... }
}
```

### Tasks
- [ ] `browser_parser.py` — query Chrome `History` SQLite DB, convert Chrome epoch timestamps to UTC
- [ ] `dns_parser.py` — parse tshark JSON or PCAP DNS packets, extract query name + response IP
- [ ] `pcap_parser.py` — extract TCP/HTTP flows from PCAP using dpkt
- [ ] `evtx_parser.py` — extract Event IDs 4688 (process creation), 4624 (login) from `.evtx`
- [ ] `normalizer.py` — URL canonicalization, timestamp normalization, domain extraction
- [ ] Unit tests for each parser against the sample artifacts

### Deliverables
- All parsers in `scuba/parsers/`
- `NormalizedEvent` dataclass
- Parser unit tests in `tests/`

---

## Phase 3 — Correlation Engine

**Goal:** The core of the project. Link events from different sources into coherent attack-chain segments.

### Algorithm Design

```
Input: List[NormalizedEvent] from all parsers

Step 1 — Build indicator index
  For each event, index by: URL, domain, IP, file_hash

Step 2 — Find candidate pairs
  For each pair of events sharing ≥1 indicator,
  check if |timestamp_a - timestamp_b| ≤ TIME_WINDOW (default: 60s)

Step 3 — Score correlations
  HIGH   = same URL + timestamp within 30s
  MEDIUM = same domain + timestamp within 60s
  LOW    = same IP only + timestamp within 120s

Step 4 — Build correlation graph
  Nodes = NormalizedEvents
  Edges = Correlations (with score + shared indicators)

Step 5 — Detect gaps & inconsistencies
  - DNS query with no matching browser visit → FLAG: "orphan_dns"
  - Network connection before DNS resolution → FLAG: "pre-dns_connect"  
  - File download with no browser source → FLAG: "unexplained_download"
  - Time gap > 10min between consecutive chain events → FLAG: "timeline_gap"

Step 6 — Extract attack chain
  Topological sort of correlation graph → chronological attack chain
```

### Tasks
- [ ] `indicator_index.py` — inverted index: indicator → list of events
- [ ] `correlator.py` — candidate pair finder + confidence scorer
- [ ] `graph_builder.py` — NetworkX graph from correlation pairs
- [ ] `gap_detector.py` — anomaly / gap / inconsistency detection rules
- [ ] `chain_extractor.py` — extract the main attack path from the graph
- [ ] Configurable thresholds via `config.yaml`

### Deliverables
- `scuba/correlation/` module
- Correlation unit tests with synthetic event sets
- Documented confidence scoring methodology

---

## Phase 4 — Reporting & Visualization

**Goal:** Turn the correlated event graph into investigator-friendly outputs.

### Outputs

#### 4a — Console / CLI Output
```
[SCUBA FORENSICS] Attack Timeline
══════════════════════════════════════════════════════════════
[10:21:03 UTC] DNS QUERY     fake-bank.xyz → 93.184.16.50      [HIGH]
[10:21:04 UTC] TCP CONNECT   93.184.16.50:80                   [HIGH]
[10:21:05 UTC] BROWSER VISIT http://fake-bank.xyz/login         [HIGH]
[10:21:47 UTC] BROWSER VISIT http://fake-bank.xyz/verify        [HIGH]
[10:21:49 UTC] FILE DOWNLOAD payload.exe (sha256: abc123)       [MEDIUM]
[10:22:01 UTC] PROC EXEC     payload.exe → cmd.exe              [LOW]
──────────────────────────────────────────────────────────────
⚠ GAPS / ANOMALIES:
  • [10:21:49] Unexplained file download — no referrer URL in browser history
  • [10:22:01] Process execution with no installer context
```

#### 4b — JSON Report
```json
{
  "meta": { "tool": "SCUBA Forensics", "generated_at": "...", "artifact_sources": [...] },
  "timeline": [ ...sorted NormalizedEvents with correlation info... ],
  "attack_chain": [ ...highest-confidence path... ],
  "gaps": [ ...gap/inconsistency objects... ],
  "statistics": { "total_events": 47, "correlated": 31, "gaps_detected": 3 }
}
```

#### 4c — Visual Attack Graph
- Nodes colored by source (browser=blue, dns=green, network=orange, system=red)
- Edges colored by confidence (thick=HIGH, medium=MEDIUM, dashed=LOW)
- Exported as PNG + interactive HTML (Pyvis/D3.js)

### Tasks
- [ ] `reporter.py` — JSON report generator
- [ ] `timeline_printer.py` — colored CLI output
- [ ] `visualizer.py` — NetworkX + Matplotlib static graph
- [ ] `html_report.py` — Jinja2 HTML report with embedded graph
- [ ] `cli.py` — `argparse`-based CLI entry point

### Deliverables
- `scuba/reporting/` module
- Sample output report from the simulated attack
- HTML report template

---

## Phase 5 — Validation & Packaging

**Goal:** Prove the tool works correctly, package it cleanly, write documentation.

### Validation
- Run the tool on the sample artifacts from Phase 1
- Compare the generated timeline against `ground_truth.json`
- Measure: **precision** (correct events / total reported), **recall** (correct events / total ground truth)
- Document any missed correlations and tune thresholds

### Packaging
- `setup.py` / `pyproject.toml` for pip install
- `docker/` — Dockerfile for portable execution
- `scuba run --artifacts ./artifacts/ --output ./report/` one-command flow

### Documentation
- `README.md` with quickstart
- `docs/METHODOLOGY.md` — detailed explanation of the correlation algorithm
- `docs/ARTIFACT_GUIDE.md` — how to collect each artifact type on Windows/Linux

### Tasks
- [ ] End-to-end integration test
- [ ] Validation metrics computation
- [ ] Threshold tuning based on validation results
- [ ] `README.md` and docs
- [ ] Packaging (`pyproject.toml`, optional Dockerfile)

### Deliverables
- Validation report with precision/recall metrics
- Packaged, installable tool
- Complete documentation

---

## Risk Assessment

| Risk | Likelihood | Mitigation |
|---|---|---|
| Browser SQLite schema varies across Chrome versions | Medium | Test on Chrome 120+; add version detection |
| PCAP parsing is complex | Medium | Use `dpkt` library; fall back to tshark JSON output |
| Timestamp timezone bugs cause wrong correlations | High | Normalize to UTC at parse time; write extensive unit tests |
| Correlation false positives (unrelated events sharing IP) | Medium | Require ≥2 matching indicators for HIGH confidence |
| Lab environment not representative enough | Low | Use real phishing kits (GoPhish) for realism |

---

## Directory Structure (Final)

```
d:\Scuba\
├── scuba/
│   ├── parsers/
│   │   ├── browser_parser.py
│   │   ├── dns_parser.py
│   │   ├── pcap_parser.py
│   │   └── evtx_parser.py
│   ├── correlation/
│   │   ├── correlator.py
│   │   ├── gap_detector.py
│   │   └── graph_builder.py
│   └── reporting/
│       ├── reporter.py
│       ├── visualizer.py
│       └── cli.py
├── demo_prototype/           ← built first as proof of concept
├── lab/                      ← phishing lab setup
├── artifacts/sample/         ← sample raw artifacts
├── tests/
├── docs/
├── ground_truth.json
├── config.yaml
└── README.md
```
