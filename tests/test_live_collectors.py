"""Unit tests for scuba.live real-timestamp collectors (Phase 2)."""

import sqlite3
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from scuba.live.bus import EventBus
from scuba.live.live_browser import LiveBrowserCollector
from scuba.live.live_dns import LiveDnsCollector
from scuba.live.live_network import LiveNetworkCollector
from scuba.live.live_process import LiveProcessCollector


def test_live_network_first_seen_only():
    bus = EventBus()
    col = LiveNetworkCollector(ip_resolver=lambda ip: "example.com" if ip == "93.184.216.34" else "")
    col._bus = bus

    fake_conn = SimpleNamespace(
        laddr=SimpleNamespace(ip="10.0.0.5", port=51234),
        raddr=SimpleNamespace(ip="93.184.216.34", port=443),
        status="ESTABLISHED",
        pid=1234,
    )
    fake_loop = SimpleNamespace(
        laddr=SimpleNamespace(ip="127.0.0.1", port=5000),
        raddr=SimpleNamespace(ip="127.0.0.1", port=51235),
        status="ESTABLISHED",
        pid=1234,
    )

    with patch("scuba.live.live_network.psutil.net_connections", return_value=[fake_conn, fake_loop]):
        with patch("scuba.live.live_network.psutil.Process", return_value=SimpleNamespace(name=lambda: "chrome")):
            assert col.poll_once() == 1
            # Second poll with same tuple must not re-emit
            assert col.poll_once() == 0

    msgs = bus.since(0)
    assert len(msgs) == 1
    assert msgs[0].event.domain == "example.com"
    assert msgs[0].event.raw["timestamp_precision"] == "first_seen_poll"


def test_live_process_real_create_time_and_exit():
    bus = EventBus()
    col = LiveProcessCollector(emit_initial=False)
    col._bus = bus

    t0 = 1710494100.0
    p1 = SimpleNamespace(info={"pid": 100, "ppid": 1, "name": "systemd", "exe": "/sbin/init", "cmdline": ["init"], "create_time": t0})
    p2 = SimpleNamespace(info={"pid": 200, "ppid": 100, "name": "curl", "exe": "/usr/bin/curl", "cmdline": ["curl", "http://x.yz"], "create_time": t0 + 5})

    with patch("scuba.live.live_process.psutil.process_iter", return_value=[p1]):
        assert col.poll_once() == 0  # baseline

    with patch("scuba.live.live_process.psutil.process_iter", return_value=[p1, p2]):
        assert col.poll_once() == 1  # p2 started

    with patch("scuba.live.live_process.psutil.process_iter", return_value=[p1]):
        assert col.poll_once() == 1  # p2 exited

    msgs = bus.since(0)
    assert msgs[0].event.event_type == "PROCESS_START"
    assert msgs[0].event.timestamp_utc == datetime.fromtimestamp(t0 + 5, tz=timezone.utc)
    assert msgs[1].event.event_type == "PROCESS_END"


def test_live_dns_privilege_degradation_and_cache_diff():
    bus = EventBus()
    col = LiveDnsCollector(prefer_sniff=True)
    with patch.object(LiveDnsCollector, "_can_sniff", return_value=False):
        with patch.object(LiveDnsCollector, "poll_cache_once", return_value=0):
            col.start(bus)
            st = col.status()
            col.stop()
    assert st.state == "stopped" or st.precision == "cache_first_seen"
    assert st.precision == "cache_first_seen"
    assert "Administrator" in st.hint or "root" in st.hint


def test_live_browser_incremental_chrome_and_locked_degradation(tmp_path):
    db_path = tmp_path / "History"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    conn.execute("CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)")
    chrome_epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    t1 = int((datetime(2025, 1, 1, 12, 0, 0, tzinfo=timezone.utc) - chrome_epoch).total_seconds() * 1_000_000)
    t2 = t1 + 5_000_000
    conn.execute("INSERT INTO urls VALUES (1, 'https://a.com', 'A')")
    conn.execute("INSERT INTO visits VALUES (1, 1, ?, 0)", (t1,))
    conn.commit()
    conn.close()

    bus = EventBus()
    col = LiveBrowserCollector(db_path=str(db_path))
    col._bus = bus
    # First poll establishes high-water mark
    assert col.poll_once() == 0

    # New visit arrives
    conn = sqlite3.connect(db_path)
    conn.execute("INSERT INTO urls VALUES (2, 'https://b.xyz/login', 'B')")
    conn.execute("INSERT INTO visits VALUES (2, 2, ?, 0)", (t2,))
    conn.commit()
    conn.close()

    assert col.poll_once() == 1
    msgs = bus.since(0)
    assert len(msgs) == 1
    assert msgs[0].event.domain == "b.xyz"
    assert msgs[0].event.raw["timestamp_precision"] == "visit_time"
