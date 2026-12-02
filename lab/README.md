# SCUBA Forensics — Local Phishing Lab

> **Safety Notice:** `phishing_site.py` and `simulate_victim.py` are strictly bound to `127.0.0.1` (localhost) and clearly watermarked **TRAINING / LAB SIMULATION ONLY**. Never bind to `0.0.0.0` or use real credentials.

## Usage

1. Start the local lab target on `127.0.0.1:5055`:
   ```bash
   python lab/phishing_site.py
   ```
2. In another terminal, run the victim simulator (or pass `open_browser=True` to generate real browser history):
   ```bash
   python lab/simulate_victim.py
   ```
3. Watch the Live Feed on SCUBA (`http://127.0.0.1:5000`) to observe the live network connections and browser visits.
