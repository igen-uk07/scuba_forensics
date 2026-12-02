"""
SCUBA Forensics - Command Line Interface
Entry point: python -m scuba or python -m scuba.reporting.cli
"""

import argparse
import getpass
import json
import os
import platform
import socket
import sys
import shutil
import subprocess
from datetime import datetime, timezone

# Try colorama for colored output
try:
    from colorama import Fore, Style, init as colorama_init
    colorama_init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False

VERSION = "1.0.0"

# ─────────────────────────── Color helpers ───────────────────────────────────

def _c(text, color):
    if HAS_COLOR:
        return color + text + Style.RESET_ALL
    return text


def _red(t):   return _c(t, Fore.RED)   if HAS_COLOR else t
def _green(t): return _c(t, Fore.GREEN) if HAS_COLOR else t
def _yellow(t): return _c(t, Fore.YELLOW) if HAS_COLOR else t
def _cyan(t):  return _c(t, Fore.CYAN)  if HAS_COLOR else t
def _white(t): return _c(t, Fore.WHITE) if HAS_COLOR else t
def _bold(t):
    if HAS_COLOR:
        return Style.BRIGHT + t + Style.RESET_ALL
    return t


# ─────────────────────────── Terminal printing ───────────────────────────────

def print_banner(quiet=False):
    if quiet:
        return
    banner = "╔══════════════════════════════════════════════════════════╗"
    mid    = "║  SCUBA FORENSICS v{ver} — Phishing Investigation Tool   ║".format(ver=VERSION)
    bot    = "╚══════════════════════════════════════════════════════════╝"
    print(_red(_bold(banner)))
    print(_red(_bold(mid)))
    print(_red(_bold(bot)))
    print()


def print_ok(msg, quiet=False):
    if not quiet:
        print(_green("[✓] ") + msg)


def print_info(msg, quiet=False):
    if not quiet:
        print(_cyan("[*] ") + msg)


def print_warn(msg, quiet=False):
    if not quiet:
        print(_yellow("[!] ") + msg)


def print_err(msg):
    print(_red("[✗] ") + msg, file=sys.stderr)


def print_section(title, quiet=False):
    if quiet:
        return
    bar = "─" * 50
    print()
    print(_cyan(f"── {title} {bar[:max(0, 48-len(title))]}"))


# ─────────────────────────── Demo data ───────────────────────────────────────

DEMO_ARTIFACTS = {
    "browser_history": os.path.join(os.path.dirname(__file__), "..", "..", "artifacts", "demo", "browser_history.json"),
    "dns_logs":        os.path.join(os.path.dirname(__file__), "..", "..", "artifacts", "demo", "dns_logs.json"),
    "network_logs":    os.path.join(os.path.dirname(__file__), "..", "..", "artifacts", "demo", "network_logs.json"),
    "system_logs":     os.path.join(os.path.dirname(__file__), "..", "..", "artifacts", "demo", "system_logs.json"),
}


def _resolve_artifact(name):
    """Return absolute path to demo artifact, or None."""
    p = DEMO_ARTIFACTS.get(name)
    if p:
        p = os.path.abspath(p)
        if os.path.exists(p):
            return p
    fallback = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "demo_prototype", "sample_artifacts", f"{name}.json"))
    if os.path.exists(fallback):
        return fallback
    return None


# ─────────────────────────── Load events ─────────────────────────────────────

def _load_events(parser_class, path, source_name, quiet):
    """Load events using a parser, returning (events, error_or_none)."""
    try:
        parser = parser_class()
        if path:
            events = parser.parse(path)
        else:
            events = parser.parse()
        return events, None
    except Exception as e:
        return [], str(e)


def load_all_sources(args, quiet=False):
    """
    Load events from all configured sources.
    Returns dict: {source_name: [NormalizedEvent]}
    """
    # Lazy imports so reporting module can be tested standalone
    try:
        from scuba.parsers.browser import ChromeParser
        from scuba.parsers.dns import DnsParser
        from scuba.parsers.network import NetworkParser
        from scuba.parsers.system import SystemParser
    except ImportError as e:
        print_err(f"Cannot import parsers: {e}")
        print_err("Make sure the scuba package is fully installed (core-pkg must be present).")
        sys.exit(1)

    mode = getattr(args, "mode", "demo")
    all_events = {}

    if mode == "demo":
        paths = {
            "browser_history": _resolve_artifact("browser_history"),
            "dns_logs":        _resolve_artifact("dns_logs"),
            "network_logs":    _resolve_artifact("network_logs"),
            "system_logs":     _resolve_artifact("system_logs"),
        }
    elif mode == "live":
        paths = {
            "browser_history": None,  # auto-detect
            "dns_logs":        None,
            "network_logs":    None,
            "system_logs":     None,
        }
    else:  # custom
        paths = {
            "browser_history": getattr(args, "browser", None),
            "dns_logs":        getattr(args, "dns", None),
            "network_logs":    getattr(args, "network", None),
            "system_logs":     getattr(args, "system", None),
        }

    parsers = {
        "browser_history": (ChromeParser, paths.get("browser_history")),
        "dns_logs":        (DnsParser, paths.get("dns_logs")),
        "network_logs":    (NetworkParser, paths.get("network_logs")),
        "system_logs":     (SystemParser, paths.get("system_logs")),
    }

    for source_name, (parser_class, path) in parsers.items():
        if path is None and mode == "custom":
            continue  # skip unconfigured sources in custom mode
        if mode == "custom" and path is not None and not os.path.exists(path):
            print_warn(f"Specified {source_name} path not found: {path}", quiet)
            all_events[source_name] = []
            continue
        if mode == "live" and path is None and source_name != "browser_history":
            try:
                from scuba.collectors import (
                    collect_live_dns,
                    collect_live_network,
                    collect_live_processes,
                )
                live_map = {
                    "dns_logs": collect_live_dns,
                    "network_logs": collect_live_network,
                    "system_logs": collect_live_processes,
                }
                events = live_map[source_name]()
                print_ok(f"Collected live {source_name}: {len(events)} events", quiet)
                all_events[source_name] = events
            except Exception as e:
                print_warn(f"Could not collect live {source_name}: {e}", quiet)
                all_events[source_name] = []
            continue

        events, err = _load_events(parser_class, path, source_name, quiet)
        if err:
            print_warn(f"Could not load {source_name}: {err}", quiet)
            all_events[source_name] = []
        else:
            print_ok(f"Loaded {source_name}: {len(events)} events", quiet)
            all_events[source_name] = events

    return all_events


# ─────────────────────────── Terminal report ──────────────────────────────────

def print_terminal_report(attack_chain, flags, output_dir, html_path, json_path, quiet=False):
    """Print colored terminal summary."""
    if quiet:
        return

    # Attack chain
    print_section("ATTACK CHAIN", quiet)
    if attack_chain:
        for step in attack_chain:
            ts = step.get("ts", "??:??")
            desc = step.get("desc", "")
            print(f"  {_cyan(ts)} → {desc}")
    else:
        print("  No attack chain reconstructed.")

    # Critical flags
    print_section("CRITICAL FLAGS", quiet)
    shown = 0
    for flag in flags:
        if isinstance(flag, dict):
            sev = str(flag.get("severity", "MEDIUM")).upper()
            flag_type = str(flag.get("rule") or flag.get("flag_type") or "FLAG")
            desc = str(flag.get("description", ""))
        else:
            sev = str(getattr(flag, "severity", "MEDIUM")).upper()
            flag_type = str(getattr(flag, "rule", None) or getattr(flag, "flag_type", None) or "FLAG")
            desc = str(getattr(flag, "description", ""))
        if sev in ("CRITICAL", "HIGH"):
            color_fn = _red if sev == "CRITICAL" else _yellow
            print(f"  {color_fn('[' + sev + ']')} {_bold(flag_type)}")
            if desc:
                print(f"             {desc[:80]}")
            shown += 1
    if shown == 0:
        print("  No critical flags.")

    # Report saved
    print_section("REPORT SAVED", quiet)
    if html_path:
        print(f"  HTML : {html_path}")
    print(f"  JSON : {json_path}")
    print()


# ─────────────────────────── JSON report ─────────────────────────────────────

def build_json_report(all_events, clusters, flags, stats, meta):
    """Build a JSON-serializable report dict."""
    def ev_to_dict(ev):
        if isinstance(ev, dict):
            return ev
        d = {}
        for attr in ("event_id", "source", "event_type", "description", "domain", "ip",
                     "url", "bytes_sent", "bytes_recv", "confidence"):
            val = getattr(ev, attr, None)
            if val is not None:
                d[attr] = val
        ts = getattr(ev, "timestamp_utc", None)
        if ts is not None:
            d["timestamp_utc"] = ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
        return d

    def flag_to_dict(f):
        if isinstance(f, dict):
            return f
        d = {}
        for attr in ("flag_id", "rule", "flag_type", "severity", "description", "rule_id", "details"):
            val = getattr(f, attr, None)
            if val is not None:
                d[attr] = val
        if "rule" in d and "flag_type" not in d:
            d["flag_type"] = d["rule"]
        ts = getattr(f, "timestamp_utc", None)
        if ts is not None:
            d["timestamp_utc"] = ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
        return d

    def cluster_to_dict(c):
        if isinstance(c, dict):
            return c
        d = {}
        for attr in ("cluster_id", "pivot_key", "domain", "confidence", "source_types", "description", "is_redirect_chain"):
            val = getattr(c, attr, None)
            if val is not None:
                d[attr] = val
        for attr in ("start_time", "end_time"):
            ts = getattr(c, attr, None)
            if ts is not None:
                d[attr] = ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
        events = getattr(c, "events", [])
        d["events"] = [ev_to_dict(e) for e in events[:10]]
        d["event_count"] = len(events)
        return d

    all_ev_flat = []
    for evs in all_events.values():
        all_ev_flat.extend(evs)
    all_ev_flat.sort(
        key=lambda e: (getattr(e, "timestamp_utc", None) is None, getattr(e, "timestamp_utc", None) or datetime.max.replace(tzinfo=timezone.utc)),
        reverse=False,
    )

    return {
        "meta": meta,
        "stats": stats,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "version": VERSION,
        "timeline": [ev_to_dict(e) for e in all_ev_flat],
        "clusters": [cluster_to_dict(c) for c in clusters[:20]],
        "flags": [flag_to_dict(f) for f in flags],
    }


# ─────────────────────────── Commands ────────────────────────────────────────

def cmd_analyze(args):
    quiet = getattr(args, "quiet", False)
    output_dir = getattr(args, "output", "./scuba_report/")
    os.makedirs(output_dir, exist_ok=True)

    print_banner(quiet)

    # Load sources
    all_events = load_all_sources(args, quiet)

    # Flatten timeline
    timeline = []
    for evs in all_events.values():
        timeline.extend(evs)
    try:
        timeline.sort(
            key=lambda e: (getattr(e, "timestamp_utc", None) is None, getattr(e, "timestamp_utc", None) or datetime.max.replace(tzinfo=timezone.utc))
        )
    except Exception:
        pass

    total = len(timeline)
    sources_count = sum(1 for evs in all_events.values() if evs)

    # Correlation engine
    window = getattr(args, "window", 60)
    print_info(f"Running correlation engine (window={window}s)...", quiet)

    clusters = []
    try:
        from scuba.correlation.engine import CorrelationEngine
        engine = CorrelationEngine(window_secs=window)
        clusters = engine.correlate(timeline)
        high_conf = [c for c in clusters if getattr(c, "confidence", 0) >= 0.6]
        print_ok(f"Found {len(clusters)} correlated clusters ({len(high_conf)} high-confidence)", quiet)
    except ImportError as e:
        print_warn(f"Correlation engine not available: {e}", quiet)
    except Exception as e:
        print_warn(f"Correlation failed: {e}", quiet)

    # Gap detection
    print_info("Running gap detection...", quiet)
    flags = []
    try:
        from scuba.correlation.gaps import GapDetector
        exfil_threshold = getattr(args, "exfil_threshold", 100000)
        detector = GapDetector(exfil_threshold=exfil_threshold)
        flags = detector.detect(timeline)
        crit = sum(1 for f in flags if str(getattr(f, "severity", "")).upper() == "CRITICAL")
        high = sum(1 for f in flags if str(getattr(f, "severity", "")).upper() == "HIGH")
        med  = sum(1 for f in flags if str(getattr(f, "severity", "")).upper() == "MEDIUM")
        print_ok(f"{len(flags)} anomalies flagged ({crit} CRITICAL, {high} HIGH, {med} MEDIUM)", quiet)
    except ImportError as e:
        print_warn(f"Gap detector not available: {e}", quiet)
    except Exception as e:
        print_warn(f"Gap detection failed: {e}", quiet)

    # Build attack chain for terminal display
    attack_chain = []
    try:
        from scuba.correlation.engine import CorrelationEngine
        engine2 = CorrelationEngine(window_secs=window)
        chain_events = engine2.build_attack_chain(clusters, flags=flags)
        for ev in chain_events:
            ts = getattr(ev, "timestamp_utc", None)
            ts_str = ts.strftime("%H:%M") if ts and hasattr(ts, "strftime") else "??:??"
            attack_chain.append({
                "ts": ts_str,
                "desc": str(getattr(ev, "description", "")),
                "source": str(getattr(ev, "source", "")),
            })
    except Exception:
        # Fallback: build chain from timeline
        for ev in timeline[:8]:
            ts = getattr(ev, "timestamp_utc", None)
            ts_str = ts.strftime("%H:%M") if ts and hasattr(ts, "strftime") else "??:??"
            attack_chain.append({
                "ts": ts_str,
                "desc": str(getattr(ev, "description", "")),
                "source": str(getattr(ev, "source", "")),
            })

    # Stats and meta
    stats = {
        "total_events": total,
        "sources": sources_count,
        "num_clusters": len(clusters),
        "num_flags": len(flags),
    }
    try:
        current_user = getpass.getuser()
    except Exception:
        current_user = os.environ.get("USER") or os.environ.get("USERNAME") or "Unknown"

    meta = {
        "host": os.environ.get("COMPUTERNAME") or socket.gethostname() or "Unknown",
        "analyst": os.environ.get("USERNAME") or current_user,
        "date": datetime.now().strftime("%Y-%m-%d"),
        "case_number": f"SCB-{datetime.now().strftime('%Y%m%d')}",
    }

    # Output format
    fmt = getattr(args, "format", "text")
    if fmt == "json":
        report = build_json_report(all_events, clusters, flags, stats, meta)
        print(json.dumps(report, indent=2, default=str))
        return

    # HTML report
    html_path = None
    if not getattr(args, "no_html", False):
        try:
            from scuba.reporting.html_report import HtmlReportGenerator
            gen = HtmlReportGenerator()
            html_path = os.path.join(output_dir, "report.html")
            gen.generate(timeline, clusters, flags, stats, meta, html_path)
            print_ok(f"HTML report saved: {html_path}", quiet)
        except Exception as e:
            print_warn(f"HTML generation failed: {e}", quiet)

    # JSON report
    json_path = os.path.join(output_dir, "report.json")
    try:
        report = build_json_report(all_events, clusters, flags, stats, meta)
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)
    except Exception as e:
        print_warn(f"JSON report failed: {e}", quiet)

    # Print terminal report
    print_terminal_report(attack_chain, flags, output_dir, html_path, json_path, quiet)


def cmd_collect(args):
    """Collect artifacts from current machine (Linux / Windows / macOS)."""
    from scuba.collectors import (
        collect_live_dns,
        collect_live_network,
        collect_live_processes,
        find_browser_history,
    )

    output_dir = getattr(args, "output", "./scuba_artifacts/")
    os.makedirs(output_dir, exist_ok=True)
    sys_name = platform.system()

    print_banner()
    print_info(f"Collecting artifacts from current {sys_name} machine...")
    print()

    # 1. Browser History (Chrome, Chromium, Brave, Edge, Firefox)
    browser_src = find_browser_history()
    browser_dest_name = "places.sqlite" if (browser_src and browser_src.endswith("places.sqlite")) else "chrome_history.sqlite"
    browser_dest = os.path.join(output_dir, browser_dest_name)
    if browser_src and os.path.exists(browser_src):
        try:
            shutil.copy2(browser_src, browser_dest)
            print_ok(f"Browser History ({os.path.basename(browser_src)}) copied → {browser_dest}")
        except Exception as e:
            print_warn(f"Could not copy Browser History: {e}")
    else:
        print_warn("Browser History not found (no Chrome/Chromium/Brave/Edge/Firefox profile detected)")

    def _write_events_json(filename, events):
        out_path = os.path.join(output_dir, filename)
        entries = []
        for ev in events:
            entry = dict(ev.raw) if ev.raw else {}
            entry.setdefault("timestamp", ev.timestamp_utc.isoformat() if ev.timestamp_utc else "")
            entry.setdefault("domain", ev.domain)
            entry.setdefault("ip", ev.ip)
            entry.setdefault("details", ev.description)
            entry.setdefault("event_type", ev.event_type)
            entries.append(entry)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"host": socket.gethostname(), "entries": entries}, f, indent=2, default=str)
        return out_path

    # 2. DNS artifacts
    print_info("Collecting DNS records...")
    dns_events = collect_live_dns()
    dns_out = _write_events_json("dns_logs.json", dns_events)
    print_ok(f"DNS records ({len(dns_events)}) saved → {dns_out}")

    # 3. Network connections
    print_info("Collecting active network connections...")
    net_events = collect_live_network()
    net_out = _write_events_json("network_logs.json", net_events)
    print_ok(f"Network connections ({len(net_events)}) saved → {net_out}")

    # 4. System processes
    print_info("Collecting running processes...")
    sys_events = collect_live_processes()
    sys_out = _write_events_json("system_logs.json", sys_events)
    print_ok(f"System processes ({len(sys_events)}) saved → {sys_out}")

    print()
    print_ok(f"Artifacts saved to: {output_dir}")
    print()
    print_info("Next step: Run analysis with:")
    browser_flag = f"--browser {browser_dest} " if os.path.exists(browser_dest) else ""
    print(
        f"  python -m scuba analyze --mode custom {browser_flag}"
        f"--dns {dns_out} --network {net_out} --system {sys_out} --output ./scuba_report/"
    )


def cmd_validate(args):
    """Validate reconstructed attack chain against a ground_truth.json baseline."""
    from scuba.correlation.engine import CorrelationEngine
    from scuba.correlation.gaps import GapDetector
    from scuba.validation import evaluate_against_ground_truth, load_ground_truth, run_all_validations

    quiet = getattr(args, "quiet", False)
    if getattr(args, "all", False):
        tol = getattr(args, "tolerance", 60)
        summary = run_all_validations(time_tolerance_secs=tol)
        if getattr(args, "format", "text") == "json":
            print(json.dumps(summary, indent=2))
        else:
            print_banner(quiet)
            print_section("MULTI-SCENARIO VALIDATION", quiet)
            for sc in summary["scenarios"]:
                status = _green("PASS") if sc["passed"] else _red("FAIL")
                if sc["type"] == "negative_control":
                    print(f"  {sc['scenario']:<20} [NEGATIVE] chain={sc['attack_chain_events']} crit={sc['critical_flags']}  {status}")
                else:
                    print(
                        f"  {sc['scenario']:<20} {sc['true_positive_stages']}/{sc['total_ground_truth_stages']} "
                        f"R={sc['recall']:.1%} P={sc['precision']:.1%} F1={sc['f1']:.1%}  {status}"
                    )
        if not summary["all_passed"]:
            sys.exit(1)
        return

    gt_path = getattr(args, "ground_truth", None) or os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "..", "ground_truth.json")
    )
    if not os.path.exists(gt_path):
        print_err(f"Ground truth file not found: {gt_path}")
        sys.exit(1)

    quiet = getattr(args, "quiet", False)
    print_banner(quiet)
    print_info(f"Validating against {gt_path}...", quiet)

    # Load demo or custom sources
    if not hasattr(args, "mode") or not args.mode:
        args.mode = "demo"
    all_events = load_all_sources(args, quiet)
    timeline = [ev for evs in all_events.values() for ev in evs]

    window = getattr(args, "window", 60)
    engine = CorrelationEngine(window_secs=window)
    clusters = engine.correlate(timeline)
    flags = GapDetector().detect(timeline)
    chain = engine.build_attack_chain(clusters, flags=flags)

    stages = load_ground_truth(gt_path)
    tol = getattr(args, "tolerance", 60)
    metrics = evaluate_against_ground_truth(chain, stages, time_tolerance_secs=tol)

    if getattr(args, "format", "text") == "json":
        print(json.dumps(metrics, indent=2))
        return

    print_section("VALIDATION METRICS", quiet)
    print(f"  Matched Stages : {metrics['true_positive_stages']} / {metrics['total_ground_truth_stages']}")
    print(f"  Recall         : {metrics['recall']:.2%}")
    print(f"  Precision      : {metrics['precision']:.2%}")
    print(f"  F1 Score       : {metrics['f1']:.2%}")
    if metrics["missed_stages"]:
        print_warn(f"Missed stages: {', '.join(metrics['missed_stages'])}", quiet)
    else:
        print_ok("All ground-truth attack stages matched!", quiet)


def cmd_live(args):
    """Stream real-time events from local host collectors."""
    import time
    from scuba.live.manager import LiveManager

    seconds = max(1, int(getattr(args, "seconds", 20)))
    quiet = getattr(args, "quiet", False)
    print_banner(quiet)
    print_info(f"Starting live host monitoring for {seconds}s (Ctrl+C to stop)...", quiet)

    mgr = LiveManager()
    mgr.start()
    try:
        for name, st in mgr.status().items():
            badge = _green(st.state.upper()) if st.state == "running" else _yellow(st.state.upper())
            msg = f"  [{badge}] {name} (precision={st.precision})"
            if st.reason:
                msg += f" — {st.reason}"
            if not quiet:
                print(msg)

        deadline = time.monotonic() + seconds
        last_seq = 0
        while time.monotonic() < deadline:
            msgs, last_seq = mgr.bus.wait_for_next(last_seq, timeout=0.5)
            for m in msgs:
                ev = m.event
                ts = ev.timestamp_utc.strftime("%H:%M:%S") if ev.timestamp_utc else "??:??:??"
                if not quiet:
                    print(f"  {_cyan(ts)} [{ev.source}] {ev.event_type}: {ev.description}")
    except KeyboardInterrupt:
        pass
    finally:
        mgr.stop()
    print_ok("Live monitoring stopped.", quiet)


def cmd_version(args):
    print(f"SCUBA Forensics v{VERSION}")
    print(f"Python {sys.version}")


# ─────────────────────────── Main ────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        prog="scuba",
        description="SCUBA Forensics — Phishing Investigation Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m scuba analyze --mode demo
  python -m scuba analyze --mode live --output ./report/
  python -m scuba analyze --mode custom --browser chrome_history.sqlite --output ./report/
  python -m scuba collect --output ./artifacts/
  python -m scuba version
        """
    )

    subparsers = parser.add_subparsers(dest="command")

    # ── analyze ──────────────────────────────────────────────────────────────
    p_analyze = subparsers.add_parser("analyze", help="Analyze artifacts and generate report")
    p_analyze.add_argument(
        "--mode", choices=["demo", "live", "custom"], default="demo",
        help="Analysis mode: demo (bundled samples), live (auto-detect), custom (explicit paths)"
    )
    p_analyze.add_argument("--browser", metavar="PATH",
                           help="Path to Chrome History SQLite or browser_history.json")
    p_analyze.add_argument("--dns", metavar="PATH",
                           help="Path to DNS log file")
    p_analyze.add_argument("--network", metavar="PATH",
                           help="Path to network log CSV/JSON")
    p_analyze.add_argument("--system", metavar="PATH",
                           help="Path to system log EVTX/JSON")
    p_analyze.add_argument("--output", metavar="DIR", default="./scuba_report/",
                           help="Output directory (default: ./scuba_report/)")
    p_analyze.add_argument("--window", type=int, default=60, metavar="SECS",
                           help="Correlation time window in seconds (default: 60)")
    p_analyze.add_argument("--exfil-threshold", type=int, default=100000,
                           dest="exfil_threshold", metavar="BYTES",
                           help="Bytes threshold for exfil flag (default: 100000)")
    p_analyze.add_argument("--no-html", action="store_true",
                           help="Skip HTML report generation")
    p_analyze.add_argument("--format", choices=["text", "json"], default="text",
                           help="Console output format (default: text)")
    p_analyze.add_argument("--quiet", action="store_true",
                           help="Suppress output except errors")

    # ── collect ──────────────────────────────────────────────────────────────
    p_collect = subparsers.add_parser("collect", help="Collect artifacts from current machine")
    p_collect.add_argument("--output", metavar="DIR", default="./scuba_artifacts/",
                           help="Where to save collected artifacts")

    # ── validate ─────────────────────────────────────────────────────────────
    p_val = subparsers.add_parser("validate", help="Validate attack chain against ground_truth.json")
    p_val.add_argument("--ground-truth", dest="ground_truth", metavar="PATH",
                       help="Path to ground_truth.json (default: repo root ground_truth.json)")
    p_val.add_argument("--mode", choices=["demo", "custom"], default="demo")
    p_val.add_argument("--browser", metavar="PATH")
    p_val.add_argument("--dns", metavar="PATH")
    p_val.add_argument("--network", metavar="PATH")
    p_val.add_argument("--system", metavar="PATH")
    p_val.add_argument("--window", type=int, default=60, metavar="SECS")
    p_val.add_argument("--tolerance", type=int, default=60, metavar="SECS")
    p_val.add_argument("--all", action="store_true", help="Run all scenarios (demo + unseen + negative control)")
    p_val.add_argument("--format", choices=["text", "json"], default="text")
    p_val.add_argument("--quiet", action="store_true")

    # ── live ─────────────────────────────────────────────────────────────────
    p_live = subparsers.add_parser("live", help="Stream real-time host forensic events")
    p_live.add_argument("--seconds", type=int, default=20, help="Duration to monitor in seconds (default: 20)")
    p_live.add_argument("--quiet", action="store_true")

    # ── version ──────────────────────────────────────────────────────────────
    subparsers.add_parser("version", help="Print version info")

    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        cmd_analyze(args)
    elif args.command == "collect":
        cmd_collect(args)
    elif args.command == "live":
        cmd_live(args)
    elif args.command == "validate":
        cmd_validate(args)
    elif args.command == "version":
        cmd_version(args)
    else:
        # Default: show banner + help
        print_banner()
        parser.print_help()
        sys.exit(0)


if __name__ == "__main__":
    main()
