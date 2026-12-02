# SCUBA Forensics — Artifact Collection Guide

## Automated Collection
Run the built-in cross-platform collector on **Linux (Arch Linux)** or **Windows**:

```bash
python -m scuba collect --output ./scuba_artifacts/
```

This collects:
- **Browser History:** Chrome, Chromium, Brave, Edge (`History` SQLite + `downloads` table), or Firefox (`places.sqlite`).
- **DNS Records:** `/etc/hosts` mappings on Linux; `ipconfig /displaydns` on Windows.
- **Network Connections:** Active sockets via `ss -tunap` / `ss -tuna` on Linux; `netstat -ano` on Windows.
- **System Processes:** Running processes via `ps` on Linux; `tasklist` on Windows.

## Manual / Offline Artifact Formats

| Source | Supported Formats | Linux Example |
|---|---|---|
| Browser | Chrome/Brave/Edge `History` SQLite, Firefox `places.sqlite`, JSON | `~/.config/chromium/Default/History`, `~/.mozilla/firefox/*/places.sqlite` |
| DNS | JSON, `tshark -T json`, `.pcap`/`.pcapng`, plain text | `tshark -r capture.pcap -Y dns -T json > dns.json` |
| Network | JSON, CSV firewall logs, Zeek `conn.log`, `.pcap`/`.pcapng` | `tcpdump -w capture.pcap` |
| System | JSON, `journalctl -o json` (NDJSON), RFC3164/ISO syslog, Windows `.evtx`, Sysmon CSV | `journalctl -n 500 -o json > journal.json` |

## Analyzing Collected Artifacts
```bash
python -m scuba analyze --mode custom \
  --browser ./scuba_artifacts/chrome_history.sqlite \
  --dns ./scuba_artifacts/dns_logs.json \
  --network ./scuba_artifacts/network_logs.json \
  --system ./scuba_artifacts/system_logs.json \
  --output ./scuba_report/
```
