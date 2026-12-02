"""Unit tests for scuba.correlation."""

from datetime import datetime, timedelta, timezone

from scuba.correlation import CorrelationEngine, GapDetector
from scuba.models import NormalizedEvent


def _ts(offset_secs: int) -> datetime:
    return datetime(2024, 3, 15, 9, 15, 0, tzinfo=timezone.utc) + timedelta(seconds=offset_secs)


def test_correlation_engine_clusters_and_chain():
    events = [
        NormalizedEvent(
            source="dns_logs",
            event_type="DNS_QUERY",
            timestamp_utc=_ts(0),
            domain="phish.xyz",
            ip="185.220.101.47",
            description="DNS query phish.xyz",
        ),
        NormalizedEvent(
            source="network_logs",
            event_type="HTTP_REQUEST",
            timestamp_utc=_ts(2),
            domain="phish.xyz",
            ip="185.220.101.47",
            url="http://phish.xyz/login",
            description="HTTP GET phish.xyz/login",
        ),
        NormalizedEvent(
            source="browser_history",
            event_type="URL_VISIT",
            timestamp_utc=_ts(3),
            domain="phish.xyz",
            url="http://phish.xyz/login",
            description="Visited phish.xyz/login",
        ),
        NormalizedEvent(
            source="browser_history",
            event_type="URL_VISIT",
            timestamp_utc=None,
            domain="no-ts.example",
            description="Event without timestamp",
        ),
    ]

    engine = CorrelationEngine(window_secs=60)
    clusters = engine.correlate(events)
    assert len(clusters) >= 1
    assert clusters[0].confidence > 0.5
    assert len(clusters[0].source_types) >= 2

    chain = engine.build_attack_chain(clusters)
    assert len(chain) == 3
    assert chain[0].timestamp_utc <= chain[1].timestamp_utc <= chain[2].timestamp_utc


def test_gap_detector_rules():
    events = [
        # 1. DNS query with no browser visit + low TTL
        NormalizedEvent(
            source="dns_logs",
            event_type="DNS_QUERY",
            timestamp_utc=_ts(0),
            domain="c2.darkproxy.net",
            ip="91.108.4.201",
            raw={"ttl": 30},
        ),
        # 2. Network connection with no DNS query + large outbound transfer
        NormalizedEvent(
            source="network_logs",
            event_type="HTTP_REQUEST",
            timestamp_utc=_ts(10),
            domain="exfil-no-dns.xyz",
            ip="91.108.4.202",
            bytes_sent=250_000,
        ),
        # 3. Exe download with no execution
        NormalizedEvent(
            source="system_logs",
            event_type="FILE_CREATE",
            timestamp_utc=_ts(20),
            raw={"file_path": "C:\\Users\\victim\\Downloads\\payload.exe"},
        ),
        # 4. Suspicious process chain
        NormalizedEvent(
            source="system_logs",
            event_type="PROCESS_START",
            timestamp_utc=_ts(25),
            raw={"process": "cmd.exe", "parent_process": "winword.exe"},
        ),
        # 5. Typosquatting domain
        NormalizedEvent(
            source="browser_history",
            event_type="URL_VISIT",
            timestamp_utc=_ts(40),
            domain="paypa1.com",
            url="https://paypa1.com/login",
        ),
        # 6. Timeline gap (> 5 minutes)
        NormalizedEvent(
            source="network_logs",
            event_type="TCP_CONNECT",
            timestamp_utc=_ts(500),
            domain="c2.darkproxy.net",
            ip="91.108.4.201",
        ),
    ]

    flags = GapDetector(exfil_threshold=100_000).detect(events)
    rules = {f.rule for f in flags}
    assert "DNS_NO_BROWSER_VISIT" in rules
    assert "LOW_TTL_DOMAIN" in rules
    assert "NET_NO_DNS_QUERY" in rules
    assert "LARGE_OUTBOUND_TRANSFER" in rules
    assert "EXE_DOWNLOAD_NO_EXEC" in rules
    assert "SUSPICIOUS_PROCESS_CHAIN" in rules
    assert "TYPOSQUATTING" in rules
    assert "TIMELINE_GAP" in rules


def test_negative_benign_session_produces_empty_attack_chain():
    """Purely benign browsing must not be flagged as an attack chain."""
    events = [
        NormalizedEvent(
            source="dns_logs",
            event_type="DNS_QUERY",
            timestamp_utc=_ts(0),
            domain="archlinux.org",
            ip="95.217.163.246",
            raw={"ttl": 3600},
        ),
        NormalizedEvent(
            source="network_logs",
            event_type="HTTP_REQUEST",
            timestamp_utc=_ts(1),
            domain="archlinux.org",
            ip="95.217.163.246",
            url="https://archlinux.org/",
            bytes_sent=1200,
        ),
        NormalizedEvent(
            source="browser_history",
            event_type="URL_VISIT",
            timestamp_utc=_ts(2),
            domain="archlinux.org",
            url="https://archlinux.org/",
        ),
        # Internal NetBIOS/SMB connection should not trigger NET_NO_DNS_QUERY
        NormalizedEvent(
            source="network_logs",
            event_type="TCP_CONNECT",
            timestamp_utc=_ts(10),
            domain="WORKSTATION-06",
            ip="192.168.1.106",
            bytes_sent=512,
        ),
    ]

    engine = CorrelationEngine(window_secs=60)
    clusters = engine.correlate(events)
    flags = GapDetector().detect(events)
    assert len(flags) == 0
    assert engine.build_attack_chain(clusters, flags=flags) == []


def test_positive_attack_chain_excludes_benign_cover_traffic():
    """Attack chain should isolate malicious clusters and exclude benign cover traffic."""
    events = [
        # Benign cover traffic
        NormalizedEvent(
            source="dns_logs", event_type="DNS_QUERY", timestamp_utc=_ts(0),
            domain="www.cnn.com", ip="151.101.1.91", raw={"ttl": 3600},
        ),
        NormalizedEvent(
            source="network_logs", event_type="HTTP_REQUEST", timestamp_utc=_ts(1),
            domain="www.cnn.com", ip="151.101.1.91", url="https://www.cnn.com",
        ),
        NormalizedEvent(
            source="browser_history", event_type="URL_VISIT", timestamp_utc=_ts(2),
            domain="www.cnn.com", url="https://www.cnn.com",
        ),
        # Malicious phishing + C2
        NormalizedEvent(
            source="dns_logs", event_type="DNS_QUERY", timestamp_utc=_ts(20),
            domain="c2-exfil.darkproxy.net", ip="91.108.4.201", raw={"ttl": 30},
        ),
        NormalizedEvent(
            source="network_logs", event_type="HTTP_REQUEST", timestamp_utc=_ts(22),
            domain="c2-exfil.darkproxy.net", ip="91.108.4.201",
            url="https://c2-exfil.darkproxy.net/upload", bytes_sent=200_000,
        ),
    ]

    engine = CorrelationEngine(window_secs=60)
    clusters = engine.correlate(events)
    flags = GapDetector().detect(events)
    chain = engine.build_attack_chain(clusters, flags=flags)
    chain_domains = {e.domain for e in chain}
    assert "c2-exfil.darkproxy.net" in chain_domains
    assert "www.cnn.com" not in chain_domains

