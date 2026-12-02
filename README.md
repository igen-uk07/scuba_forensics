# SCUBA Forensics

**Systematic Cyber-forensics Utility for Browser-Based Attacks**

SCUBA is a cross-platform Python DFIR platform for investigating multi-stage phishing and browser-based attacks. It correlates browser history, DNS logs, network traffic, and system logs using a unified batch and streaming engine, and serves an interactive web dashboard with a real-time SSE Live Feed.

---

## Quick Start

### 1. Local Install & Tests
```bash
python3 -m venv .venv
source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -q
```

### 2. Web Dashboard (Replay Demo or Live Host)
```bash
# Linux / macOS
./run_demo.sh

# Windows
run_demo.bat
```
Open `http://127.0.0.1:5000`, click **Live Feed**, and press **▶ Guided Demo (5x)**.

### 3. Docker (Safe Replay Mode)
```bash
docker compose up --build
```

---

## CLI Usage

```bash
# Analyze bundled demo artifacts (HTML + JSON report)
python -m scuba analyze --mode demo --output ./scuba_report/

# Stream real-time host events for 20 seconds
python -m scuba live --seconds 20

# Collect local artifacts (Linux / Windows / macOS)
python -m scuba collect --output ./scuba_artifacts/

# Validate against all scenarios (demo + unseen + benign negative control)
python -m scuba validate --all
```

---

## Documentation
- [Methodology & Limitations](docs/METHODOLOGY.md)
- [Live Feed Architecture & Troubleshooting](docs/LIVE_FEED.md)
- [Artifact Collection Guide](docs/ARTIFACT_GUIDE.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [2-Minute Demo Script](docs/DEMO_SCRIPT.md)
