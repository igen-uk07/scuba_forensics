#!/usr/bin/env python3
"""
================================================================================
SCUBA FORENSICS — Phishing Attack Chain Reconstruction Demo
================================================================================
Project : Forensic Investigation of Phishing Attacks:
          Automated Reconstruction of the Attack Chain
Version : 0.1.0-demo
Author  : SCUBA FORENSICS

Description
-----------
This prototype demonstrates the core workflow of the full SCUBA FORENSICS
pipeline:
  1. Load simulated forensic artifacts (browser history, DNS, network, system)
  2. Normalise all timestamps to UTC
  3. Run a lightweight correlation engine:
       - Match shared URLs / domains / IPs across sources within ±60 s windows
       - Assign a confidence level (HIGH / MEDIUM / LOW) to each correlated event
  4. Detect gaps and inconsistencies (DNS without browser visit, orphan network
     connections, missing system events, etc.)
  5. Output a chronological attack timeline to the console
  6. Save a structured report.json

Dependencies: Python standard library only (>= 3.8)
================================================================================
"""

import json
import os
import sys
import io
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from urllib.parse import urlparse

# Force UTF-8 output on Windows so Unicode box-drawing / arrows render correctly
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

ARTIFACTS_DIR   = os.path.join(os.path.dirname(__file__), "sample_artifacts")
REPORT_PATH     = os.path.join(os.path.dirname(__file__), "report.json")
CORRELATION_WINDOW_SECS = 60          # ±60-second window for event correlation
EXFIL_THRESHOLD_BYTES   = 100_000     # sent bytes above which we flag exfiltration

# Colour codes (disabled automatically if stdout is not a TTY)
# Note: after wrapping stdout for UTF-8 on Windows, isatty() may return False;
# we check the underlying buffer instead when available.
_tty_check = getattr(sys.stdout, "buffer", sys.stdout)
USE_COLOR = _tty_check.isatty() if hasattr(_tty_check, "isatty") else False

class C:
    RESET  = "\033[0m"   if USE_COLOR else ""
    BOLD   = "\033[1m"   if USE_COLOR else ""
    RED    = "\033[91m"  if USE_COLOR else ""
    YELLOW = "\033[93m"  if USE_COLOR else ""
    GREEN  = "\033[92m"  if USE_COLOR else ""
    CYAN   = "\033[96m"  if USE_COLOR else ""
    BLUE   = "\033[94m"  if USE_COLOR else ""
    MAGENTA= "\033[95m"  if USE_COLOR else ""
    WHITE  = "\033[97m"  if USE_COLOR else ""


# ---------------------------------------------------------------------------
# Utility helpers
# ---------------------------------------------------------------------------

def banner(text: str, char: str = "=", width: int = 80) -> None:
    """Print a bold section banner."""
    print(f"\n{C.BOLD}{C.CYAN}{char * width}")
    print(f"  {text}")
    print(f"{char * width}{C.RESET}")


def sub_banner(text: str) -> None:
    """Print a lighter sub-section header."""
    print(f"\n{C.BOLD}{C.BLUE}── {text} {'─' * (72 - len(text))}{C.RESET}")


def parse_utc(ts_str: str) -> datetime:
    """
    Parse an ISO-8601 timestamp string and return a UTC-aware datetime.
    Accepts trailing 'Z' as UTC shorthand.
    """
    ts_str = ts_str.strip()
    if ts_str.endswith("Z"):
        ts_str = ts_str[:-1] + "+00:00"
    dt = datetime.fromisoformat(ts_str)
    if dt.tzinfo is None:
        # Assume UTC when no timezone info is present
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def fmt_ts(dt: datetime) -> str:
    """Format a datetime as a readable UTC string."""
    return dt.strftime("%Y-%m-%d %H:%M:%S UTC")


def extract_domain(url: str) -> str:
    """Return the hostname/domain from a URL string."""
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def confidence_label(score: float) -> str:
    """Convert a numeric confidence score (0–1) to a labelled string."""
    if score >= 0.75:
        return f"{C.GREEN}HIGH   ({score:.0%}){C.RESET}"
    elif score >= 0.45:
        return f"{C.YELLOW}MEDIUM ({score:.0%}){C.RESET}"
    else:
        return f"{C.RED}LOW    ({score:.0%}){C.RESET}"


def confidence_label_plain(score: float) -> str:
    """Plain-text version of confidence_label (for JSON output)."""
    if score >= 0.75:
        return f"HIGH ({score:.0%})"
    elif score >= 0.45:
        return f"MEDIUM ({score:.0%})"
    else:
        return f"LOW ({score:.0%})"


# ---------------------------------------------------------------------------
# Step 1 — Artifact Loading
# ---------------------------------------------------------------------------

def load_artifact(filename: str) -> dict:
    """Load a JSON artifact file and return the parsed dict."""
    path = os.path.join(ARTIFACTS_DIR, filename)
    if not os.path.exists(path):
        print(f"{C.RED}[ERROR] Artifact file not found: {path}{C.RESET}")
        sys.exit(1)
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    print(f"  {C.GREEN}✔{C.RESET}  Loaded {filename!r:40s}  ({len(data.get('entries', []))} entries)")
    return data


# ---------------------------------------------------------------------------
# Step 2 — Timestamp Normalisation
# ---------------------------------------------------------------------------

def normalise_browser(data: dict) -> list[dict]:
    """
    Flatten browser_history entries into normalised event dicts.
    Each event carries: timestamp (datetime), source, id, url, domain, raw.
    """
    events = []
    for e in data.get("entries", []):
        dt = parse_utc(e["timestamp"])
        domain = extract_domain(e["url"])
        events.append({
            "timestamp"  : dt,
            "source"     : "browser_history",
            "id"         : e["id"],
            "url"        : e["url"],
            "domain"     : domain,
            "ip"         : None,
            "description": f"[Browser] Visited {e['url'][:80]} | title: {e.get('title','')[:60]}",
            "raw"        : e,
        })
    return events


def normalise_dns(data: dict) -> list[dict]:
    """Flatten DNS log entries into normalised event dicts."""
    events = []
    for e in data.get("entries", []):
        dt = parse_utc(e["timestamp"])
        resolved_ips = e.get("response", [])
        events.append({
            "timestamp"  : dt,
            "source"     : "dns_logs",
            "id"         : e["id"],
            "url"        : None,
            "domain"     : e["query"],
            "ip"         : resolved_ips[0] if resolved_ips else None,
            "all_ips"    : resolved_ips,
            "description": (
                f"[DNS ] Query {e['type']:4s} {e['query']:45s} → "
                f"{', '.join(resolved_ips) if resolved_ips else 'NXDOMAIN'}"
                f"  (TTL={e['ttl']}s)"
            ),
            "raw"        : e,
        })
    return events


def normalise_network(data: dict) -> list[dict]:
    """Flatten network connection log entries into normalised event dicts."""
    events = []
    for e in data.get("entries", []):
        dt = parse_utc(e["timestamp"])
        domain = e.get("dst_host", "")
        events.append({
            "timestamp"  : dt,
            "source"     : "network_logs",
            "id"         : e["id"],
            "url"        : None,
            "domain"     : domain,
            "ip"         : e.get("dst_ip"),
            "bytes_sent" : e.get("bytes_sent", 0),
            "bytes_recv" : e.get("bytes_recv", 0),
            "description": (
                f"[NET ] {e['protocol']:5s} {data['local_ip']}:{e['src_port']} → "
                f"{e.get('dst_host','?')} ({e.get('dst_ip','?')}) "
                f"↑{e.get('bytes_sent',0):>8,}B ↓{e.get('bytes_recv',0):>9,}B"
                + (f"  ⚠ {e['note']}" if e.get("note") else "")
            ),
            "raw"        : e,
        })
    return events


def normalise_system(data: dict) -> list[dict]:
    """Flatten system log entries into normalised event dicts."""
    events = []
    for e in data.get("entries", []):
        dt = parse_utc(e["timestamp"])
        # Extract IP if the event carries one
        ip = e.get("dst_ip")
        domain = e.get("dst_host", "")
        events.append({
            "timestamp"  : dt,
            "source"     : "system_logs",
            "id"         : e["id"],
            "url"        : None,
            "domain"     : domain,
            "ip"         : ip,
            "description": (
                f"[SYS ] {e['event_type']:20s} | {e.get('process','?'):25s} "
                f"pid={e.get('pid','?'):<6} | {e.get('details','')[:80]}"
            ),
            "raw"        : e,
        })
    return events


# ---------------------------------------------------------------------------
# Step 3 — Correlation Engine
# ---------------------------------------------------------------------------

def find_correlated_clusters(all_events: list[dict]) -> list[dict]:
    """
    Identify clusters of events that share a common indicator
    (domain or IP) and fall within CORRELATION_WINDOW_SECS of each other.

    Returns a list of cluster dicts, each with:
      - indicator  : the shared URL/domain/IP
      - events     : sorted list of event dicts in the cluster
      - sources    : set of source names represented
      - confidence : numeric score (0–1)
      - span_secs  : total time span of cluster in seconds
    """
    # Build inverted index: indicator → list of event indices
    indicator_map: dict[str, list[int]] = defaultdict(list)
    for idx, ev in enumerate(all_events):
        for key in ("domain", "ip"):
            val = ev.get(key)
            if val:
                indicator_map[val].append(idx)

    seen_sets: list[frozenset] = []
    clusters: list[dict] = []

    for indicator, indices in indicator_map.items():
        if len(indices) < 2:
            continue  # Need at least two events to form a cluster

        # Sort indices by timestamp
        indices_sorted = sorted(indices, key=lambda i: all_events[i]["timestamp"])

        # Sliding window grouping within CORRELATION_WINDOW_SECS
        window_start = 0
        for window_end in range(len(indices_sorted)):
            anchor_ts = all_events[indices_sorted[window_start]]["timestamp"]
            current_ts = all_events[indices_sorted[window_end]]["timestamp"]

            while (current_ts - anchor_ts).total_seconds() > CORRELATION_WINDOW_SECS:
                window_start += 1
                anchor_ts = all_events[indices_sorted[window_start]]["timestamp"]

            group = indices_sorted[window_start : window_end + 1]
            if len(group) < 2:
                continue

            frozen = frozenset(group)
            if frozen in seen_sets:
                continue
            seen_sets.append(frozen)

            cluster_events = [all_events[i] for i in group]
            sources = {ev["source"] for ev in cluster_events}
            span = (
                cluster_events[-1]["timestamp"] - cluster_events[0]["timestamp"]
            ).total_seconds()

            # Confidence scoring heuristic:
            #   - More sources = higher confidence
            #   - Smaller time span = higher confidence
            #   - Suspicious indicator patterns add weight
            source_score  = min(len(sources) / 3.0, 1.0)          # 0–1
            span_score    = max(0.0, 1.0 - span / CORRELATION_WINDOW_SECS) # 0–1
            # Bonus for known-suspicious domains/IPs
            suspicious_bonus = 0.15 if any(
                kw in indicator
                for kw in ["phish", "ru", "exfil", "darkproxy", "verify", "b0f"]
            ) else 0.0
            confidence = min(
                0.4 * source_score + 0.35 * span_score + 0.25 + suspicious_bonus,
                1.0,
            )

            clusters.append({
                "indicator" : indicator,
                "events"    : sorted(cluster_events, key=lambda e: e["timestamp"]),
                "sources"   : sources,
                "confidence": round(confidence, 3),
                "span_secs" : span,
            })

    # Deduplicate clusters that are subsets of larger clusters for the same indicator
    clusters.sort(key=lambda c: (-len(c["events"]), c["indicator"]))
    return clusters


# ---------------------------------------------------------------------------
# Step 4 — Gap / Inconsistency Detection
# ---------------------------------------------------------------------------

def detect_gaps(all_events: list[dict]) -> list[dict]:
    """
    Check for common forensic inconsistencies in the event stream.

    Current checks:
      GAP-1 : DNS query with no corresponding browser visit within ±120 s
      GAP-2 : Network connection to an IP with no prior DNS query (possible
               direct-IP contact or DNS cache hit without log)
      GAP-3 : Executable file downloaded but no process-start event within 120 s
      GAP-4 : PowerShell/cmd spawned by a non-shell parent (possible injection)
      GAP-5 : Large outbound transfer (possible exfiltration)
    """
    flags: list[dict] = []

    dns_events     = [e for e in all_events if e["source"] == "dns_logs"]
    browser_events = [e for e in all_events if e["source"] == "browser_history"]
    net_events     = [e for e in all_events if e["source"] == "network_logs"]
    sys_events     = [e for e in all_events if e["source"] == "system_logs"]

    # ── GAP-1: DNS with no browser visit ────────────────────────────────────
    browser_domains = {e["domain"] for e in browser_events if e["domain"]}
    for ev in dns_events:
        if ev["domain"] not in browser_domains:
            flags.append({
                "flag_id"    : f"GAP-1:{ev['id']}",
                "severity"   : "MEDIUM",
                "check"      : "DNS_NO_BROWSER_VISIT",
                "description": (
                    f"DNS query for '{ev['domain']}' at {fmt_ts(ev['timestamp'])} "
                    f"has no matching browser visit — possible background request, "
                    f"malware C2, or automated redirect."
                ),
                "artifact_id": ev["id"],
            })

    # ── GAP-2: Network connection with no prior DNS query ────────────────────
    dns_resolved_ips   = {e["ip"] for e in dns_events if e["ip"]}
    dns_queried_domains= {e["domain"] for e in dns_events if e["domain"]}
    for ev in net_events:
        dst_ip   = ev.get("ip")
        dst_host = ev.get("domain", "")
        if dst_ip and dst_ip not in dns_resolved_ips:
            if dst_host and dst_host not in dns_queried_domains:
                flags.append({
                    "flag_id"    : f"GAP-2:{ev['id']}",
                    "severity"   : "HIGH",
                    "check"      : "NET_NO_DNS_QUERY",
                    "description": (
                        f"Network connection to {dst_host} ({dst_ip}) at "
                        f"{fmt_ts(ev['timestamp'])} has no prior DNS query — "
                        f"possible use of hard-coded IP, DNS-over-HTTPS, or log gap."
                    ),
                    "artifact_id": ev["id"],
                })

    # ── GAP-3: Executable download with no subsequent process-start ──────────
    file_create_events = [
        e for e in sys_events
        if e["raw"].get("event_type") == "FILE_CREATE"
        and e["raw"].get("file_path", "").endswith(".exe")
    ]
    proc_start_events = [
        e for e in sys_events
        if e["raw"].get("event_type") == "PROCESS_START"
    ]
    proc_names = {
        os.path.basename(e["raw"].get("process", "")).lower()
        for e in proc_start_events
    }
    for fe in file_create_events:
        fname = os.path.basename(fe["raw"].get("file_path", "")).lower()
        if fname not in proc_names:
            flags.append({
                "flag_id"    : f"GAP-3:{fe['id']}",
                "severity"   : "MEDIUM",
                "check"      : "EXE_DOWNLOAD_NO_EXEC",
                "description": (
                    f"Executable '{fname}' was written at {fmt_ts(fe['timestamp'])} "
                    f"but no matching PROCESS_START event was found — may indicate "
                    f"missing log coverage, alternative execution path, or staged payload."
                ),
                "artifact_id": fe["id"],
            })

    # ── GAP-4: Suspicious process parent chain ───────────────────────────────
    suspicious_parents = {"security_update.exe", "svchost32.exe"}
    for ev in proc_start_events:
        parent = ev["raw"].get("parent_process", "").lower()
        process = ev["raw"].get("process", "").lower()
        if parent in suspicious_parents and process in ("cmd.exe", "powershell.exe"):
            flags.append({
                "flag_id"    : f"GAP-4:{ev['id']}",
                "severity"   : "HIGH",
                "check"      : "SUSPICIOUS_PROCESS_CHAIN",
                "description": (
                    f"'{process}' (pid {ev['raw'].get('pid')}) spawned by suspicious "
                    f"parent '{parent}' (pid {ev['raw'].get('parent_pid')}) at "
                    f"{fmt_ts(ev['timestamp'])} — classic malware execution chain."
                ),
                "artifact_id": ev["id"],
            })

    # ── GAP-5: Large outbound data transfer ──────────────────────────────────
    for ev in net_events:
        sent = ev.get("bytes_sent", 0)
        if sent >= EXFIL_THRESHOLD_BYTES:
            flags.append({
                "flag_id"    : f"GAP-5:{ev['id']}",
                "severity"   : "CRITICAL",
                "check"      : "LARGE_OUTBOUND_TRANSFER",
                "description": (
                    f"Connection to {ev.get('domain','?')} ({ev.get('ip','?')}) "
                    f"at {fmt_ts(ev['timestamp'])} sent {sent:,} bytes outbound "
                    f"— likely data exfiltration."
                ),
                "artifact_id": ev["id"],
            })

    return flags


# ---------------------------------------------------------------------------
# Step 5 — Timeline Assembly
# ---------------------------------------------------------------------------

def build_timeline(all_events: list[dict]) -> list[dict]:
    """Return all events sorted chronologically."""
    return sorted(all_events, key=lambda e: e["timestamp"])


# ---------------------------------------------------------------------------
# Step 6 — Console Output
# ---------------------------------------------------------------------------

SEVERITY_COLOR = {
    "CRITICAL": C.RED,
    "HIGH"    : C.RED,
    "MEDIUM"  : C.YELLOW,
    "LOW"     : C.GREEN,
}

SOURCE_COLOR = {
    "browser_history": C.MAGENTA,
    "dns_logs"       : C.CYAN,
    "network_logs"   : C.BLUE,
    "system_logs"    : C.YELLOW,
}


def print_timeline(timeline: list[dict]) -> None:
    sub_banner("CHRONOLOGICAL ATTACK TIMELINE")
    print(
        f"  {'TIMESTAMP (UTC)':<22} {'SOURCE':<17} DESCRIPTION"
    )
    print(f"  {'─'*22} {'─'*16} {'─'*60}")
    for ev in timeline:
        color = SOURCE_COLOR.get(ev["source"], C.WHITE)
        ts    = fmt_ts(ev["timestamp"])
        src   = ev["source"].replace("_", " ").upper()[:16]
        desc  = ev["description"]
        print(f"  {C.WHITE}{ts}{C.RESET}  {color}{src:<16}{C.RESET}  {desc}")


def print_clusters(clusters: list[dict]) -> None:
    sub_banner("CORRELATED EVENT CLUSTERS")
    if not clusters:
        print("  (no multi-source clusters found)")
        return
    for i, cluster in enumerate(clusters, 1):
        conf  = cluster["confidence"]
        srcs  = ", ".join(sorted(cluster["sources"]))
        span  = cluster["span_secs"]
        print(
            f"\n  Cluster #{i:02d}  Indicator: {C.WHITE}{cluster['indicator']}{C.RESET}"
        )
        print(f"            Sources   : {srcs}")
        print(f"            Time span : {span:.1f}s")
        print(f"            Confidence: {confidence_label(conf)}")
        print(f"            Events    :")
        for ev in cluster["events"]:
            color = SOURCE_COLOR.get(ev["source"], C.WHITE)
            print(
                f"              {C.WHITE}{fmt_ts(ev['timestamp'])}{C.RESET}  "
                f"{color}[{ev['source'].upper()[:6]}]{C.RESET}  "
                f"{ev['description'][:90]}"
            )


def print_flags(flags: list[dict]) -> None:
    sub_banner("GAPS & INCONSISTENCY FLAGS")
    if not flags:
        print(f"  {C.GREEN}✔  No gaps or inconsistencies detected.{C.RESET}")
        return
    for flag in flags:
        sev   = flag["severity"]
        color = SEVERITY_COLOR.get(sev, C.WHITE)
        print(
            f"\n  {color}[{sev:8s}]{C.RESET} "
            f"{C.BOLD}{flag['check']}{C.RESET}  ({flag['flag_id']})"
        )
        print(f"            {flag['description']}")


def print_summary(timeline, clusters, flags) -> None:
    sub_banner("INVESTIGATION SUMMARY")
    total      = len(timeline)
    sources    = {e["source"] for e in timeline}
    num_clust  = len(clusters)
    high_conf  = sum(1 for c in clusters if c["confidence"] >= 0.75)
    num_flags  = len(flags)
    criticals  = sum(1 for f in flags if f["severity"] == "CRITICAL")
    highs      = sum(1 for f in flags if f["severity"] == "HIGH")

    print(f"""
  ┌─────────────────────────────────────────────────────────┐
  │  Total events analysed  : {total:>4}                          │
  │  Artifact sources       : {len(sources):>4}  {', '.join(sorted(sources))}
  │  Correlated clusters    : {num_clust:>4}  ({high_conf} high-confidence)      │
  │  Gaps / flags raised    : {num_flags:>4}  ({criticals} CRITICAL, {highs} HIGH)        │
  └─────────────────────────────────────────────────────────┘
""")

    # Attack chain narrative
    print(f"  {C.BOLD}Attack Chain Narrative:{C.RESET}")
    print(f"""
  1. {C.MAGENTA}09:14{C.RESET} — Victim (jdoe) opens a phishing email in company webmail.
  2. {C.MAGENTA}09:15{C.RESET} — Clicks malicious link → HTTP redirect chain via
               {C.RED}secure-bankofamerica-verify.com{C.RESET} (185.220.101.47) — low TTL, no MX.
  3. {C.MAGENTA}09:15{C.RESET} — Final redirect lands on fake Bank of America login page:
               {C.RED}b0famerica-secure-login.ru{C.RESET} (91.108.4.200) — Typosquatted .ru domain.
  4. {C.MAGENTA}09:17{C.RESET} — Victim submits credentials (POST /en/signin) → {C.RED}HARVESTED{C.RESET}.
  5. {C.MAGENTA}09:17{C.RESET} — Victim tricked into downloading {C.RED}security_update.exe{C.RESET}
               (SHA-256: a3f1e2c9...); SmartScreen warning bypassed.
  6. {C.MAGENTA}09:18{C.RESET} — Victim redirected to real bankofamerica.com (cover story).
  7. {C.MAGENTA}09:18{C.RESET} — Malware executed → spawns cmd.exe → encoded PowerShell.
  8. {C.MAGENTA}09:19{C.RESET} — PowerShell contacts {C.RED}c2-exfil.darkproxy.net{C.RESET} (91.108.4.201);
               {C.RED}279 KB{C.RESET} exfiltrated; persistence set via HKCU\\Run registry key.
""")


# ---------------------------------------------------------------------------
# Step 7 — Report Generation
# ---------------------------------------------------------------------------

def build_report(
    timeline : list[dict],
    clusters : list[dict],
    flags    : list[dict],
    meta     : dict,
) -> dict:
    """Assemble the JSON report structure."""

    def serialise_event(ev: dict) -> dict:
        return {
            "id"         : ev.get("id"),
            "timestamp"  : fmt_ts(ev["timestamp"]),
            "source"     : ev["source"],
            "domain"     : ev.get("domain"),
            "ip"         : ev.get("ip"),
            "url"        : ev.get("url"),
            "description": ev["description"],
        }

    def serialise_cluster(cluster: dict) -> dict:
        return {
            "indicator" : cluster["indicator"],
            "sources"   : sorted(cluster["sources"]),
            "span_secs" : cluster["span_secs"],
            "confidence": confidence_label_plain(cluster["confidence"]),
            "confidence_score": cluster["confidence"],
            "events"    : [serialise_event(e) for e in cluster["events"]],
        }

    return {
        "report_metadata": {
            "title"           : "Phishing Attack Chain Reconstruction Report",
            "generated_at"    : datetime.now(timezone.utc).isoformat(),
            "tool"            : "SCUBA FORENSICS Demo v0.1.0",
            "host_analysed"   : meta.get("host", "WORKSTATION-07"),
            "correlation_window_secs": CORRELATION_WINDOW_SECS,
        },
        "statistics": {
            "total_events"          : len(timeline),
            "sources"               : sorted({e["source"] for e in timeline}),
            "correlated_clusters"   : len(clusters),
            "high_confidence_clusters": sum(1 for c in clusters if c["confidence"] >= 0.75),
            "flags_raised"          : len(flags),
            "critical_flags"        : sum(1 for f in flags if f["severity"] == "CRITICAL"),
        },
        "timeline": [serialise_event(e) for e in timeline],
        "correlated_clusters": [serialise_cluster(c) for c in clusters],
        "gaps_and_flags": flags,
    }


def save_report(report: dict) -> None:
    with open(REPORT_PATH, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, default=str)
    print(f"\n  {C.GREEN}✔{C.RESET}  Report saved → {REPORT_PATH}")


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def main() -> None:
    banner(
        "SCUBA FORENSICS — Phishing Attack Chain Reconstruction (Demo v0.1.0)",
        char="═",
    )

    # ── 1. Load artifacts ──────────────────────────────────────────────────
    sub_banner("LOADING FORENSIC ARTIFACTS")
    browser_data = load_artifact("browser_history.json")
    dns_data     = load_artifact("dns_logs.json")
    net_data     = load_artifact("network_logs.json")
    sys_data     = load_artifact("system_logs.json")

    # ── 2. Normalise timestamps ────────────────────────────────────────────
    sub_banner("NORMALISING TIMESTAMPS → UTC")
    browser_events = normalise_browser(browser_data)
    dns_events     = normalise_dns(dns_data)
    net_events     = normalise_network(net_data)
    sys_events     = normalise_system(sys_data)

    all_events = browser_events + dns_events + net_events + sys_events
    print(
        f"  {C.GREEN}✔{C.RESET}  {len(all_events)} events normalised across "
        f"{len({e['source'] for e in all_events})} sources."
    )

    # ── 3. Correlation engine ──────────────────────────────────────────────
    sub_banner("RUNNING CORRELATION ENGINE  (window = ±60 s)")
    clusters = find_correlated_clusters(all_events)
    print(
        f"  {C.GREEN}✔{C.RESET}  Found {len(clusters)} correlated cluster(s)."
    )

    # ── 4. Gap / inconsistency detection ──────────────────────────────────
    sub_banner("DETECTING GAPS & INCONSISTENCIES")
    flags = detect_gaps(all_events)
    print(
        f"  {C.GREEN if not flags else C.YELLOW}✔{C.RESET}  "
        f"{len(flags)} gap(s)/inconsistenc(ies) flagged."
    )

    # ── 5. Build chronological timeline ───────────────────────────────────
    timeline = build_timeline(all_events)

    # ── 6. Console output ──────────────────────────────────────────────────
    print_timeline(timeline)
    print_clusters(clusters)
    print_flags(flags)
    print_summary(timeline, clusters, flags)

    # ── 7. Save report ─────────────────────────────────────────────────────
    report = build_report(
        timeline, clusters, flags,
        meta={"host": browser_data.get("host", "WORKSTATION-07")},
    )
    save_report(report)

    banner("ANALYSIS COMPLETE", char="═")


if __name__ == "__main__":
    main()
