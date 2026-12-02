"""Integration tests for scuba.reporting (CLI & HTML/JSON reports)."""

import json

from scuba.reporting.cli import main as cli_main


def test_cli_demo_end_to_end(tmp_path):
    out_dir = tmp_path / "report_out"
    cli_main(["analyze", "--mode", "demo", "--output", str(out_dir), "--quiet"])

    html_file = out_dir / "report.html"
    json_file = out_dir / "report.json"

    assert html_file.exists()
    assert json_file.exists()

    report = json.loads(json_file.read_text(encoding="utf-8"))
    assert report["stats"]["total_events"] == 181
    assert report["stats"]["sources"] == 4
    assert len(report["clusters"]) > 0
    assert "pivot_key" in report["clusters"][0]
    assert len(report["flags"]) > 0
    assert "rule" in report["flags"][0]

    html_text = html_file.read_text(encoding="utf-8")
    assert "SCUBA" in html_text
    # Ensure flags render with rule names, not raw UUIDs
    assert "NET_NO_DNS_QUERY" in html_text or "LARGE_OUTBOUND_TRANSFER" in html_text
    # Ensure clusters render pivot keys instead of 'unknown'
    assert "domain:" in html_text or "ip:" in html_text


def test_cli_collect_and_live(tmp_path):
    collect_dir = tmp_path / "collected"
    cli_main(["collect", "--output", str(collect_dir)])
    assert (collect_dir / "dns_logs.json").exists()
    assert (collect_dir / "network_logs.json").exists()
    assert (collect_dir / "system_logs.json").exists()

    live_dir = tmp_path / "live_report"
    cli_main(["analyze", "--mode", "live", "--output", str(live_dir), "--quiet"])
    assert (live_dir / "report.json").exists()
    assert (live_dir / "report.html").exists()


def test_cli_validate_ground_truth(capsys):
    cli_main(["validate", "--mode", "demo", "--format", "json", "--quiet"])
    captured = capsys.readouterr()
    metrics = json.loads(captured.out)
    assert metrics["total_ground_truth_stages"] == 7
    assert metrics["true_positive_stages"] == 7
    assert metrics["recall"] == 1.0
    assert metrics["precision"] >= 0.9
    assert metrics["f1"] >= 0.9


def test_web_upload_multiformat(tmp_path):
    import io
    import os
    import sqlite3
    import sys
    from datetime import datetime, timedelta, timezone
    from scapy.all import DNS, DNSQR, DNSRR, IP, Raw, TCP, UDP, wrpcap

    web_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "web_demo"))
    if web_dir not in sys.path:
        sys.path.insert(0, web_dir)
    import app as web_app

    client = web_app.app.test_client()

    # Verify frontend no longer restricts to JSON-only
    html_resp = client.get("/")
    assert html_resp.status_code == 200
    html_text = html_resp.get_data(as_text=True)
    assert "JSON format only" not in html_text
    assert 'accept=".json' not in html_text
    assert "PCAP" in html_text

    base = datetime(2025, 7, 1, 10, 0, 0, tzinfo=timezone.utc)
    # 1. Firefox places.sqlite
    ff_path = tmp_path / "places.sqlite"
    conn = sqlite3.connect(ff_path)
    conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)")
    conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER)")
    conn.execute("INSERT INTO moz_places VALUES (1, 'https://paypa1.com/login', 'PayPal', 1)")
    conn.execute("INSERT INTO moz_historyvisits VALUES (1, 1, ?, 1)", (int((base + timedelta(seconds=2)).timestamp() * 1_000_000),))
    conn.commit()
    conn.close()

    # 2. PCAP (DNS + HTTP)
    pcap_path = tmp_path / "cap.pcap"
    p1 = (IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=44444, dport=53)
          / DNS(id=1, qr=1, qd=DNSQR(qname="paypa1.com"), ancount=1,
                an=DNSRR(rrname="paypa1.com", type="A", ttl=20, rdata="198.51.100.55")))
    p1.time = base.timestamp()
    p2 = (IP(src="10.0.0.5", dst="198.51.100.55") / TCP(sport=55555, dport=80)
          / Raw(load=b"POST /login HTTP/1.1\r\nHost: paypa1.com\r\n\r\n"))
    p2.time = (base + timedelta(seconds=3)).timestamp()
    wrpcap(str(pcap_path), [p1, p2])

    # 3. Firewall CSV (large exfil)
    csv_bytes = (
        b"timestamp,src_ip,dst_ip,dst_port,proto,bytes_sent,bytes_recv,action\n"
        b"2025-07-01T10:00:10Z,10.0.0.5,203.0.113.99,443,HTTPS,250000,1024,ALLOW\n"
    )

    resp = client.post(
        "/api/upload",
        data={
            "files": [
                (io.BytesIO(ff_path.read_bytes()), "places.sqlite"),
                (io.BytesIO(pcap_path.read_bytes()), "cap.pcap"),
                (io.BytesIO(csv_bytes), "firewall.csv"),
            ]
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["analysis_mode"] == "upload"
    assert data["stats"]["total_events"] == 5
    assert data["stats"]["total_clusters"] >= 1
    assert data["stats"]["total_flags"] >= 1
    assert data["stats"]["total_iocs"] >= 1
    assert any(i["value"] == "paypa1.com" for i in data["iocs"])




