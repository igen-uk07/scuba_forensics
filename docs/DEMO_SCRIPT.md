# SCUBA Forensics — 2-Minute Stage Demo Script

1. **Launch (`0:00–0:20`):** Run `./run_demo.sh` (Linux/macOS) or `run_demo.bat` (Windows), or `docker compose up`. Open `http://127.0.0.1:5000`.
2. **Guided Live Replay (`0:20–1:15`):** Click **Live Feed** in the sidebar and press **▶ Guided Demo (5x)**. Point out:
   - Real-time SSE event ticker with UTC timestamps.
   - The 5 attack-chain stages lighting up sequentially (`Delivery -> Click & Redirect -> Credential Harvest -> C2 & Exfiltration -> Persistence`).
   - HIGH/CRITICAL toast alerts firing as anomalies are detected.
3. **Forensic Deep Dive (`1:15–1:45`):** Switch to **Overview**, **Correlations**, and **IOC Extractor** to show unified multi-source correlation, MITRE ATT&CK mapping, and exported HTML/JSON reports.
4. **Validation (`1:45–2:00`):** Mention `python -m scuba validate --all` verifying 100% recall on unseen phishing scenarios and 0 false attack chains on benign traffic.
