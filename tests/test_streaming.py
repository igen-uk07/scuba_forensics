"""Tests for Phase 3 streaming correlation & gap detection."""

from datetime import datetime, timedelta, timezone

from scuba.correlation.engine import CorrelationEngine
from scuba.correlation.streaming import StreamingCorrelator, StreamingEngine
from scuba.correlation.streaming_gaps import StreamingGapDetector
from scuba.models import NormalizedEvent
from scuba.parsers import ChromeParser, DnsParser, NetworkParser, SystemParser
from scuba.reporting.cli import _resolve_artifact


def test_streaming_matches_batch_on_demo_scenario():
    events = (
        ChromeParser().parse(_resolve_artifact("browser_history"))
        + DnsParser().parse(_resolve_artifact("dns_logs"))
        + NetworkParser().parse(_resolve_artifact("network_logs"))
        + SystemParser().parse(_resolve_artifact("system_logs"))
    )
    events.sort(key=lambda e: (e.timestamp_utc is None, e.timestamp_utc))

    batch_clusters = CorrelationEngine(window_secs=60, min_sources=2).correlate(events)
    sc = StreamingCorrelator(window_secs=60, min_sources=2)
    for ev in events:
        sc.on_event(ev)
    stream_clusters = sc.clusters()

    assert len(stream_clusters) == len(batch_clusters)
    assert {c.pivot_key for c in stream_clusters} == {c.pivot_key for c in batch_clusters}


def test_streaming_deferred_gap_rules_and_benign_property():
    base = datetime(2025, 8, 1, 10, 0, 0, tzinfo=timezone.utc)
    sg = StreamingGapDetector()

    # 1,000 benign events (DNS + matching browser visit within 1s)
    for i in range(500):
        dom = f"site{i}.example.org"
        ts = base + timedelta(seconds=i * 2)
        f1 = sg.on_event(NormalizedEvent(source="dns_logs", event_type="DNS_QUERY", timestamp_utc=ts, domain=dom, raw={"ttl": 3600}))
        f2 = sg.on_event(NormalizedEvent(source="browser_history", event_type="URL_VISIT", timestamp_utc=ts + timedelta(seconds=1), domain=dom, url=f"https://{dom}/"))
        assert f1 == []
        assert f2 == []

    # Tick after 150s -> no DNS_NO_BROWSER_VISIT should fire for benign matched pairs
    assert sg.tick(base + timedelta(seconds=2000)) == []

    # Now inject an orphan DNS query (no browser visit)
    orphan_ts = base + timedelta(seconds=2100)
    sg.on_event(NormalizedEvent(source="dns_logs", event_type="DNS_QUERY", timestamp_utc=orphan_ts, domain="orphan.xyz", raw={"ttl": 300}))
    # Before 120s grace period: must not fire
    assert sg.tick(orphan_ts + timedelta(seconds=60)) == []
    # After 120s grace period: must fire
    fired = sg.tick(orphan_ts + timedelta(seconds=125))
    assert len(fired) == 1
    assert fired[0].rule == "DNS_NO_BROWSER_VISIT"


def test_streaming_engine_attack_stages_and_snapshot():
    base = datetime(2025, 8, 1, 12, 0, 0, tzinfo=timezone.utc)
    eng = StreamingEngine(mode="replay")
    eng.ingest(NormalizedEvent(source="dns_logs", event_type="DNS_QUERY", timestamp_utc=base, domain="paypa1.com", ip="198.51.100.2", raw={"ttl": 30}))
    eng.ingest(NormalizedEvent(source="browser_history", event_type="URL_VISIT", timestamp_utc=base + timedelta(seconds=2), domain="paypa1.com", url="https://paypa1.com/signin"))
    eng.ingest(NormalizedEvent(source="network_logs", event_type="HTTP_REQUEST", timestamp_utc=base + timedelta(seconds=5), domain="paypa1.com", ip="198.51.100.2", bytes_sent=250_000))

    snap = eng.snapshot()
    assert snap["stats"]["total_events"] == 3
    stage_names = {s["stage"] for s in snap["attack_stages"]}
    assert {"delivery", "click_redirect", "credential_harvest", "exfiltration_c2"}.issubset(stage_names)
