# SCUBA Forensics — Correlation & Detection Methodology

## 1. Normalization (`NormalizedEvent`)
Every parser (`ChromeParser`, `DnsParser`, `NetworkParser`, `SystemParser`) emits `NormalizedEvent` records with UTC timestamps (`timestamp_utc`), `source`, `event_type`, and pivot indicators (`domain`, `ip`, `url`). IP addresses are kept in `ip` and are not duplicated into `domain`.

## 2. Multi-Source Correlation (`CorrelationEngine`)
1. **Inverted Index:** Events are indexed by `("domain", domain)`, `("ip", ip)`, and `("url_base", url_base)`.
2. **Sliding Window Grouping:** Within each pivot key, chronologically sorted events within `window_secs` (default `60s`) are grouped. Clusters require at least `min_sources=2` distinct artifact sources.
3. **Confidence Scoring (`0.0–1.0`):**
   - **Source diversity (40%):** `len(event_sources) / 4`
   - **Time proximity (35%):** `max(0.0, 1.0 - span / (window_secs * 2))`
   - **Event volume (25%):** `min(1.0, len(events) / 10.0)`
   - **Suspicious-domain bonus (+15%):** Added when `is_suspicious_domain(domain)` matches bad TLDs, typosquatting (Levenshtein `<= 2`), phishing/C2 keywords, or DGA/hex subdomains.
4. **Redirect Chain Detection:** Browser visits where `referrer` matches a prior visit within `30s` are linked into redirect clusters.
5. **Deduplication & Attack Chain Extraction:** Overlapping clusters (`>= 80%` shared event IDs) are deduplicated keeping highest confidence. `build_attack_chain(clusters, flags)` isolates attack-relevant clusters (redirect chains, suspicious domains, large outbound transfers, or non-`TIMELINE_GAP` flagged events) so benign background browsing is excluded.

## 3. Gap & Anomaly Detection (`GapDetector`)
- `DNS_NO_BROWSER_VISIT` (MEDIUM): DNS query with no matching browser visit within `±120s`.
- `NET_NO_DNS_QUERY` (HIGH): External FQDN network connection with no prior DNS query (skips pure IPs and single-label internal hostnames).
- `EXE_DOWNLOAD_NO_EXEC` (HIGH): Executable file creation with no matching `PROCESS_START` within `300s`.
- `SUSPICIOUS_PROCESS_CHAIN` (HIGH): Shell (`cmd.exe`, `powershell.exe`, `pwsh.exe`) spawned by a non-shell parent.
- `LARGE_OUTBOUND_TRANSFER` (HIGH/CRITICAL): Outbound transfer exceeding `exfil_threshold` (default `100 KB`; `CRITICAL` above `10 MB`).
- `LOW_TTL_DOMAIN` (MEDIUM): DNS response with `TTL < 60s`.
- `TYPOSQUATTING` (HIGH): Domain within Levenshtein distance `1–2` of protected domains.
- `TIMELINE_GAP` (MEDIUM): Gap `> 5 minutes` between consecutive events.

## 4. Validation (`scuba validate --all`)
`evaluate_against_ground_truth` compares the reconstructed attack chain against `ground_truth*.json`:
- **Stage Recall:** Fraction of ground-truth attack stages matched by indicator (`domain`/`ip`/`event_type`) within `±tolerance` seconds.
- **Indicator Precision:** Fraction of attack-chain events whose indicator belongs to the ground-truth attack indicators.
- **F1 Score:** Harmonic mean of precision and recall.

## 5. Honest Limitations
- **Synthetic & Lab Artifacts:** Bundled and generated scenarios (`artifacts/demo/`, `artifacts/scenarios/`) are synthetic/lab-generated baselines rather than live enterprise captures.
- **Polling Granularity:** Without kernel/ETW/eBPF hooks, `LiveNetworkCollector` and `LiveBrowserCollector` poll every ~1–2.5s (`first_seen_poll` / `visit_time` precision).
- **DNS Visibility:** Real-time UDP/53 packet capture requires elevated privileges (and Npcap on Windows); unprivileged runs degrade to `cache_first_seen` diffing.

