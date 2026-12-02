"""Tests for Phase 5 multi-scenario non-circular validation and performance."""

import time
from datetime import datetime, timedelta, timezone

from scuba.correlation.gaps import GapDetector
from scuba.correlation.streaming import StreamingEngine
from scuba.models import NormalizedEvent
from scuba.reporting.cli import main as cli_main
from scuba.validation import run_all_validations


def test_validate_all_scenarios():
    summary = run_all_validations()
    assert summary["all_passed"] is True
    by_name = {s["scenario"]: s for s in summary["scenarios"]}
    assert "demo_phishing" in by_name
    assert "cred_phish" in by_name
    assert "benign_day" in by_name
    assert by_name["cred_phish"]["recall"] >= 0.85
    assert by_name["benign_day"]["attack_chain_events"] == 0
    assert by_name["benign_day"]["critical_flags"] == 0


def test_cli_validate_all(capsys):
    cli_main(["validate", "--all", "--format", "json", "--quiet"])
    import json

    out = json.loads(capsys.readouterr().out)
    assert out["all_passed"] is True
    assert len(out["scenarios"]) >= 3


def test_performance_batch_and_streaming():
    base = datetime(2025, 10, 1, 10, 0, 0, tzinfo=timezone.utc)
    # Generate 100k GapDetector events (< 10s batch)
    batch_events = [
        NormalizedEvent(
            source="network_logs",
            event_type="HTTP_REQUEST",
            timestamp_utc=base + timedelta(milliseconds=i),
            domain=f"host{i % 50}.example.org",
            ip=f"10.0.{i % 250}.{(i // 250) % 250}",
            bytes_sent=500,
        )
        for i in range(100_000)
    ]
    t0 = time.perf_counter()
    GapDetector().detect(batch_events)
    elapsed_batch = time.perf_counter() - t0
    assert elapsed_batch < 10.0

    # Streaming throughput >= 2,000 events/s
    eng = StreamingEngine(mode="live")
    stream_events = batch_events[:4000]
    t1 = time.perf_counter()
    for ev in stream_events:
        eng.ingest(ev)
    elapsed_stream = time.perf_counter() - t1
    eps = len(stream_events) / max(elapsed_stream, 1e-6)
    assert eps >= 2000.0
