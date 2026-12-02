"""End-to-end validation against an independent, unseen multi-format dataset."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from scapy.all import DNS, DNSQR, DNSRR, IP, Raw, TCP, UDP, wrpcap

from scuba.correlation import CorrelationEngine, GapDetector
from scuba.parsers import ChromeParser, DnsParser, NetworkParser, SystemParser
from scuba.reporting.html_report import HtmlReportGenerator, extract_iocs
from scuba.validation import evaluate_against_ground_truth


def test_unseen_multiformat_phishing_scenario(tmp_path):
    """Validate full pipeline on unseen artifacts: Firefox SQLite, PCAP, CSV, journald."""
    base = datetime(2025, 6, 10, 14, 0, 0, tzinfo=timezone.utc)

    def ts(sec: int) -> datetime:
        return base + timedelta(seconds=sec)

    # 1. Firefox places.sqlite (benign cover + unseen typosquatting phish)
    ff_db = tmp_path / "places.sqlite"
    conn = sqlite3.connect(ff_db)
    conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)")
    conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER)")
    visits = [
        (1, "https://archlinux.org/packages/", "Arch Linux", int(ts(0).timestamp() * 1_000_000)),
        (2, "https://paypa1.com/signin", "PayPal Sign In", int(ts(32).timestamp() * 1_000_000)),
        (3, "https://cdn-update.tk/dropper.bin", "Update", int(ts(46).timestamp() * 1_000_000)),
    ]
    for vid, url, title, vdate in visits:
        conn.execute("INSERT INTO moz_places VALUES (?, ?, ?, 1)", (vid, url, title))
        conn.execute("INSERT INTO moz_historyvisits VALUES (?, ?, ?, 1)", (vid, vid, vdate))
    conn.commit()
    conn.close()

    # 2. PCAP (DNS responses + HTTP requests)
    pcap_path = tmp_path / "traffic.pcap"
    pkts = [
        IP(src="10.0.2.15", dst="8.8.8.8") / UDP(sport=40001, dport=53)
        / DNS(id=10, qr=1, qd=DNSQR(qname="archlinux.org"), ancount=1,
              an=DNSRR(rrname="archlinux.org", type="A", ttl=3600, rdata="95.217.163.246")),
        IP(src="10.0.2.15", dst="8.8.8.8") / UDP(sport=40002, dport=53)
        / DNS(id=11, qr=1, qd=DNSQR(qname="paypa1.com"), ancount=1,
              an=DNSRR(rrname="paypa1.com", type="A", ttl=25, rdata="198.51.100.77")),
        IP(src="10.0.2.15", dst="8.8.8.8") / UDP(sport=40003, dport=53)
        / DNS(id=12, qr=1, qd=DNSQR(qname="cdn-update.tk"), ancount=1,
              an=DNSRR(rrname="cdn-update.tk", type="A", ttl=20, rdata="203.0.113.88")),
        IP(src="10.0.2.15", dst="95.217.163.246") / TCP(sport=50001, dport=443)
        / Raw(load=b"GET /packages/ HTTP/1.1\r\nHost: archlinux.org\r\n\r\n"),
        IP(src="10.0.2.15", dst="198.51.100.77") / TCP(sport=50002, dport=80)
        / Raw(load=b"POST /signin HTTP/1.1\r\nHost: paypa1.com\r\n\r\n"),
        IP(src="10.0.2.15", dst="203.0.113.88") / TCP(sport=50003, dport=80)
        / Raw(load=b"GET /dropper.bin HTTP/1.1\r\nHost: cdn-update.tk\r\n\r\n"),
    ]
    for p, offset in zip(pkts, [0, 30, 44, 1, 33, 47]):
        p.time = ts(offset).timestamp()
    wrpcap(str(pcap_path), pkts)

    # 3. Network CSV (large exfiltration to unseen C2 IP)
    net_csv = tmp_path / "fw.csv"
    net_csv.write_text(
        "timestamp,src_ip,dst_ip,dst_port,proto,bytes_sent,bytes_recv,action\n"
        f"{ts(60).isoformat()},10.0.2.15,203.0.113.99,443,HTTPS,350000,1024,ALLOW\n",
        encoding="utf-8",
    )

    # 4. Linux journalctl NDJSON (suspicious sudo + sshd)
    journal_path = tmp_path / "journal.json"
    journal_lines = [
        json.dumps({"__REALTIME_TIMESTAMP": str(int(ts(55).timestamp() * 1_000_000)),
                    "_COMM": "sshd", "MESSAGE": "Accepted publickey for victim from 203.0.113.99 port 22"}),
    ]
    journal_path.write_text("\n".join(journal_lines), encoding="utf-8")

    # Parse all 4 independent sources
    events = (
        ChromeParser().parse(str(ff_db))
        + DnsParser().parse(str(pcap_path))
        + NetworkParser().parse(str(pcap_path))
        + NetworkParser().parse(str(net_csv))
        + SystemParser().parse(str(journal_path))
    )

    engine = CorrelationEngine(window_secs=60)
    clusters = engine.correlate(events)
    flags = GapDetector(exfil_threshold=100_000).detect(events)
    chain = engine.build_attack_chain(clusters, flags=flags)

    # Verify benign archlinux.org is excluded from attack chain
    chain_domains = {e.domain for e in chain}
    assert "archlinux.org" not in chain_domains
    assert "paypa1.com" in chain_domains
    assert "cdn-update.tk" in chain_domains

    # Verify expected forensic rules fired
    flag_rules = {f.rule for f in flags}
    assert "TYPOSQUATTING" in flag_rules
    assert "LOW_TTL_DOMAIN" in flag_rules
    assert "LARGE_OUTBOUND_TRANSFER" in flag_rules

    # Evaluate against independent ground truth
    gt_stages = [
        {"stage": "typosquat_phish", "timestamp_utc": ts(32).isoformat(), "domain": "paypa1.com", "ip": "198.51.100.77"},
        {"stage": "malicious_dropper", "timestamp_utc": ts(46).isoformat(), "domain": "cdn-update.tk", "ip": "203.0.113.88"},
        {"stage": "c2_exfiltration", "timestamp_utc": ts(60).isoformat(), "ip": "203.0.113.99"},
    ]
    metrics = evaluate_against_ground_truth(chain, gt_stages, time_tolerance_secs=60)
    assert metrics["recall"] == 1.0
    assert metrics["precision"] == 1.0
    assert metrics["f1"] == 1.0

    # Verify IOC extraction & HTML report generation
    iocs = extract_iocs(events, flags)
    ioc_vals = {i["value"] for i in iocs}
    assert "paypa1.com" in ioc_vals
    assert "cdn-update.tk" in ioc_vals
    assert "203.0.113.99" in ioc_vals

    html_out = tmp_path / "unseen_report.html"
    HtmlReportGenerator().generate(
        events, clusters, flags,
        {"total_events": len(events), "sources": 4, "num_clusters": len(clusters), "num_flags": len(flags)},
        {"host": "arch-test", "analyst": "tester", "date": "2025-06-10", "case_number": "UNSEEN-01"},
        str(html_out),
    )
    assert html_out.exists()
    html_text = html_out.read_text(encoding="utf-8")
    assert "paypa1.com" in html_text
    assert "TYPOSQUATTING" in html_text
