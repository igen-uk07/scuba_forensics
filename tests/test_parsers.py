"""Unit tests for scuba.parsers."""

import json
import sqlite3
from datetime import datetime, timezone

from scuba.parsers import ChromeParser, DnsParser, NetworkParser, SystemParser


def test_chrome_parser_sqlite(tmp_path):
    db_path = tmp_path / "History"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER)"
    )
    conn.execute(
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)"
    )
    chrome_epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    ts = int((datetime(2024, 3, 15, 9, 15, 0, tzinfo=timezone.utc) - chrome_epoch).total_seconds() * 1_000_000)
    conn.execute("INSERT INTO urls VALUES (1, 'https://phish.xyz/login', 'Phish Login', 1, 0)")
    conn.execute("INSERT INTO visits VALUES (1, 1, ?, 0)", (ts,))
    conn.commit()
    conn.close()

    events = ChromeParser().parse(str(db_path))
    assert len(events) == 1
    assert events[0].domain == "phish.xyz"
    assert events[0].url == "https://phish.xyz/login"
    assert events[0].event_type == "URL_VISIT"
    assert events[0].timestamp_utc == datetime(2024, 3, 15, 9, 15, 0, tzinfo=timezone.utc)


def test_dns_parser_tshark_and_text(tmp_path):
    tshark_file = tmp_path / "dns_tshark.json"
    tshark_data = [
        {
            "_source": {
                "layers": {
                    "frame": {"frame.time_epoch": "1710494108"},
                    "dns": {
                        "dns.qry.name": "c2.darkproxy.net",
                        "dns.a": "91.108.4.201",
                        "dns.resp.ttl": "30",
                    },
                }
            }
        }
    ]
    tshark_file.write_text(json.dumps(tshark_data), encoding="utf-8")
    events = DnsParser().parse(str(tshark_file))
    assert len(events) == 1
    assert events[0].domain == "c2.darkproxy.net"
    assert events[0].ip == "91.108.4.201"
    assert events[0].raw.get("suspicious_low_ttl") is True

    txt_file = tmp_path / "dns.txt"
    txt_file.write_text("2024-03-15T09:15:08Z evil.xyz A 1.2.3.4 45\n", encoding="utf-8")
    txt_events = DnsParser().parse(str(txt_file))
    assert len(txt_events) == 1
    assert txt_events[0].domain == "evil.xyz"
    assert txt_events[0].ip == "1.2.3.4"


def test_network_parser_csv_and_zeek(tmp_path):
    csv_file = tmp_path / "net.csv"
    csv_file.write_text(
        "timestamp,src_ip,dst_ip,dst_port,proto,bytes_sent,bytes_recv,action\n"
        "2024-03-15T09:19:02Z,192.168.1.105,91.108.4.201,443,HTTPS,188416,4120,ALLOW\n",
        encoding="utf-8",
    )
    csv_events = NetworkParser().parse(str(csv_file))
    assert len(csv_events) == 1
    assert csv_events[0].bytes_sent == 188416
    assert csv_events[0].event_type == "HTTP_REQUEST"

    zeek_file = tmp_path / "conn.log"
    zeek_file.write_text(
        "#separator \\x09\n"
        "#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tproto\tservice\torig_bytes\tresp_bytes\n"
        "1710494342\t192.168.1.105\t91.108.4.201\t443\ttcp\tssl\t2000\t500\n",
        encoding="utf-8",
    )
    zeek_events = NetworkParser().parse(str(zeek_file))
    assert len(zeek_events) == 1
    assert zeek_events[0].ip == "91.108.4.201"
    assert zeek_events[0].bytes_sent == 2000


def test_system_parser_csv(tmp_path):
    sys_csv = tmp_path / "sysmon.csv"
    sys_csv.write_text(
        "UtcTime,EventID,Image,DestinationIp,DestinationHostname\n"
        "2024-03-15T09:18:00Z,1,C:\\Windows\\System32\\cmd.exe,,\n",
        encoding="utf-8",
    )
    events = SystemParser().parse(str(sys_csv))
    assert len(events) == 1
    assert events[0].event_type == "PROCESS_START"


def test_firefox_parser_sqlite(tmp_path):
    db_path = tmp_path / "places.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER)")
    conn.execute("CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER)")
    ts_us = int(datetime(2024, 3, 15, 9, 15, 0, tzinfo=timezone.utc).timestamp() * 1_000_000)
    conn.execute("INSERT INTO moz_places VALUES (1, 'https://b0famerica.ru/login', 'BofA', 1)")
    conn.execute("INSERT INTO moz_historyvisits VALUES (1, 1, ?, 1)", (ts_us,))
    conn.commit()
    conn.close()

    events = ChromeParser().parse(str(db_path))
    assert len(events) == 1
    assert events[0].domain == "b0famerica.ru"
    assert events[0].raw.get("browser") == "firefox"
    assert events[0].timestamp_utc == datetime(2024, 3, 15, 9, 15, 0, tzinfo=timezone.utc)


def test_pcap_parsers(tmp_path):
    from scapy.all import IP, UDP, TCP, DNS, DNSQR, DNSRR, Raw, wrpcap

    pcap_path = tmp_path / "capture.pcap"
    dns_pkt = (
        IP(src="192.168.1.105", dst="8.8.8.8")
        / UDP(sport=53535, dport=53)
        / DNS(
            id=1,
            qr=1,
            qd=DNSQR(qname="evil-phish.xyz"),
            ancount=1,
            an=DNSRR(rrname="evil-phish.xyz", type="A", ttl=30, rdata="185.220.101.47"),
        )
    )
    http_pkt = (
        IP(src="192.168.1.105", dst="185.220.101.47")
        / TCP(sport=49152, dport=80)
        / Raw(load=b"GET /login HTTP/1.1\r\nHost: evil-phish.xyz\r\n\r\n")
    )
    wrpcap(str(pcap_path), [dns_pkt, http_pkt])

    dns_events = DnsParser().parse(str(pcap_path))
    assert len(dns_events) == 1
    assert dns_events[0].domain == "evil-phish.xyz"
    assert dns_events[0].ip == "185.220.101.47"
    assert dns_events[0].raw.get("suspicious_low_ttl") is True

    net_events = NetworkParser().parse(str(pcap_path))
    assert len(net_events) == 2
    http_evs = [e for e in net_events if e.event_type == "HTTP_REQUEST"]
    assert len(http_evs) == 1
    assert http_evs[0].domain == "evil-phish.xyz"
    assert http_evs[0].url == "http://evil-phish.xyz/login"


def test_chrome_downloads_sqlite(tmp_path):
    db_path = tmp_path / "History"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER)"
    )
    conn.execute(
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)"
    )
    conn.execute(
        "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, received_bytes INTEGER, total_bytes INTEGER, tab_url TEXT, mime_type TEXT)"
    )
    conn.execute(
        "CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT)"
    )
    chrome_epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    ts = int((datetime(2024, 3, 15, 9, 17, 38, tzinfo=timezone.utc) - chrome_epoch).total_seconds() * 1_000_000)
    conn.execute(
        "INSERT INTO downloads VALUES (1, '/home/user/Downloads/security_update.exe', ?, 2413200, 2413200, 'http://b0famerica.ru/login', 'application/octet-stream')",
        (ts,),
    )
    conn.execute("INSERT INTO downloads_url_chains VALUES (1, 0, 'http://b0famerica.ru/security_update.exe')")
    conn.commit()
    conn.close()

    events = ChromeParser().parse(str(db_path))
    dl_events = [e for e in events if e.event_type == "FILE_CREATE"]
    assert len(dl_events) == 1
    assert dl_events[0].domain == "b0famerica.ru"
    assert dl_events[0].bytes_recv == 2413200
    assert dl_events[0].raw.get("file_path") == "/home/user/Downloads/security_update.exe"


def test_system_parser_journal_ndjson_and_syslog(tmp_path):
    journal_file = tmp_path / "journal.json"
    ts_us = int(datetime(2024, 3, 15, 9, 20, 0, tzinfo=timezone.utc).timestamp() * 1_000_000)
    lines = [
        json.dumps({"__REALTIME_TIMESTAMP": str(ts_us), "_COMM": "sshd", "MESSAGE": "Failed password for root from 91.108.4.201 port 22 ssh2"}),
        json.dumps({"__REALTIME_TIMESTAMP": str(ts_us + 1000000), "_COMM": "sudo", "MESSAGE": "pam_unix(sudo:session): session opened for user root"}),
    ]
    journal_file.write_text("\n".join(lines), encoding="utf-8")
    j_events = SystemParser().parse(str(journal_file))
    assert len(j_events) == 2
    assert j_events[0].event_type == "LOGIN_FAIL"
    assert j_events[0].ip == "91.108.4.201"
    assert j_events[1].event_type == "LOGIN_SUCCESS"

    syslog_file = tmp_path / "auth.log"
    syslog_file.write_text(
        "2024-03-15T09:21:00Z archbox sshd[1234]: Accepted publickey for igen from 10.0.0.5 port 55221\n"
        "Mar 15 09:22:00 archbox sudo[1235]: igen : COMMAND=/usr/bin/bash\n",
        encoding="utf-8",
    )
    s_events = SystemParser().parse(str(syslog_file))
    assert len(s_events) == 2
    assert s_events[0].event_type == "LOGIN_SUCCESS"
    assert s_events[0].ip == "10.0.0.5"
    assert s_events[1].event_type == "PROCESS_START"


def test_safari_parser_sqlite(tmp_path):
    db_path = tmp_path / "History.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER)")
    conn.execute("CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, title TEXT, visit_time REAL)")
    mac_epoch = datetime(2001, 1, 1, tzinfo=timezone.utc)
    ts_sec = (datetime(2025, 6, 10, 14, 5, 0, tzinfo=timezone.utc) - mac_epoch).total_seconds()
    conn.execute("INSERT INTO history_items VALUES (1, 'https://safari-phish.xyz/login', 1)")
    conn.execute("INSERT INTO history_visits VALUES (1, 1, 'Safari Phish', ?)", (ts_sec,))
    conn.commit()
    conn.close()

    events = ChromeParser().parse(str(db_path))
    assert len(events) == 1
    assert events[0].domain == "safari-phish.xyz"
    assert events[0].raw.get("browser") == "safari"
    assert events[0].timestamp_utc == datetime(2025, 6, 10, 14, 5, 0, tzinfo=timezone.utc)



