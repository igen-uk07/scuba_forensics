#!/usr/bin/env python3
"""
scripts/generate_scenarios.py — Reproducible generator for unseen validation scenarios.
"""

from __future__ import annotations

import json
import os
import random
from datetime import datetime, timedelta, timezone

from scapy.all import DNS, DNSQR, DNSRR, IP, Raw, TCP, UDP, wrpcap

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCENARIOS_DIR = os.path.join(ROOT, "artifacts", "scenarios")


def _ts(base: datetime, offset_secs: int) -> str:
    return (base + timedelta(seconds=offset_secs)).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_cred_phish(seed: int = 42) -> None:
    """Scenario A: Credential-only phishing (no malware download), with real .pcap."""
    random.seed(seed)
    out_dir = os.path.join(SCENARIOS_DIR, "cred_phish")
    os.makedirs(out_dir, exist_ok=True)
    base = datetime(2025, 9, 12, 11, 0, 0, tzinfo=timezone.utc)

    browser_entries = [
        {"id": "cp_b1", "timestamp": _ts(base, 5), "url": "https://docs.python.org/3/", "title": "Python Docs", "transition": "typed"},
        {"id": "cp_b2", "timestamp": _ts(base, 62), "url": "http://sso-login-portal.top/auth", "title": "SSO Portal", "transition": "link", "referrer": "https://mail.corp.example/"},
        {"id": "cp_b3", "timestamp": _ts(base, 66), "url": "https://m1crosoft.com/oauth2/authorize", "title": "Sign in to your account", "transition": "client_redirect", "referrer": "http://sso-login-portal.top/auth"},
        {"id": "cp_b4", "timestamp": _ts(base, 95), "url": "https://m1crosoft.com/oauth2/submit", "title": "Verify Account", "transition": "form_submit", "referrer": "https://m1crosoft.com/oauth2/authorize"},
    ]
    dns_entries = [
        {"id": "cp_d1", "timestamp": _ts(base, 1), "query": "docs.python.org", "type": "A", "response": ["151.101.1.223"], "ttl": 3600, "status": "NOERROR"},
        {"id": "cp_d2", "timestamp": _ts(base, 60), "query": "sso-login-portal.top", "type": "A", "response": ["198.51.100.41"], "ttl": 30, "status": "NOERROR"},
        {"id": "cp_d3", "timestamp": _ts(base, 65), "query": "m1crosoft.com", "type": "A", "response": ["203.0.113.71"], "ttl": 45, "status": "NOERROR"},
    ]
    net_entries = [
        {"id": "cp_n1", "timestamp": _ts(base, 2), "protocol": "HTTPS", "src_ip": "10.0.5.20", "dst_host": "docs.python.org", "dst_ip": "151.101.1.223", "dst_port": 443, "bytes_sent": 1400, "bytes_recv": 24000, "action": "ALLOW"},
        {"id": "cp_n2", "timestamp": _ts(base, 63), "protocol": "HTTP", "src_ip": "10.0.5.20", "dst_host": "sso-login-portal.top", "dst_ip": "198.51.100.41", "dst_port": 80, "bytes_sent": 1100, "bytes_recv": 5400, "action": "ALLOW"},
        {"id": "cp_n3", "timestamp": _ts(base, 67), "protocol": "HTTPS", "src_ip": "10.0.5.20", "dst_host": "m1crosoft.com", "dst_ip": "203.0.113.71", "dst_port": 443, "bytes_sent": 3200, "bytes_recv": 18200, "action": "ALLOW"},
        {"id": "cp_n4", "timestamp": _ts(base, 96), "protocol": "HTTPS", "src_ip": "10.0.5.20", "dst_host": "m1crosoft.com", "dst_ip": "203.0.113.71", "dst_port": 443, "bytes_sent": 6400, "bytes_recv": 2100, "action": "ALLOW"},
    ]
    sys_entries = [
        {"id": "cp_s1", "timestamp": _ts(base, 61), "event_type": "PROCESS_START", "process": "firefox", "details": "Browser opened phishing link"},
    ]

    for fname, entries in (
        ("browser_history.json", browser_entries),
        ("dns_logs.json", dns_entries),
        ("network_logs.json", net_entries),
        ("system_logs.json", sys_entries),
    ):
        with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as fh:
            json.dump({"scenario": "cred_phish", "entries": entries}, fh, indent=2)

    # Also write a real .pcap for scapy validation
    p1 = IP(src="10.0.5.20", dst="8.8.8.8") / UDP(sport=51001, dport=53) / DNS(
        id=1, qr=1, qd=DNSQR(qname="m1crosoft.com"), ancount=1,
        an=DNSRR(rrname="m1crosoft.com", type="A", ttl=45, rdata="203.0.113.71"),
    )
    p1.time = (base + timedelta(seconds=65)).timestamp()
    p2 = IP(src="10.0.5.20", dst="203.0.113.71") / TCP(sport=51002, dport=80) / Raw(
        load=b"POST /oauth2/submit HTTP/1.1\r\nHost: m1crosoft.com\r\n\r\n"
    )
    p2.time = (base + timedelta(seconds=96)).timestamp()
    wrpcap(os.path.join(out_dir, "traffic.pcap"), [p1, p2])

    gt = {
        "scenario": "cred_phish",
        "stages": [
            {"stage": "phish_redirect_dns", "timestamp_utc": _ts(base, 60), "domain": "sso-login-portal.top", "ip": "198.51.100.41"},
            {"stage": "phish_redirect_visit", "timestamp_utc": _ts(base, 62), "domain": "sso-login-portal.top", "ip": "198.51.100.41"},
            {"stage": "typosquat_login_page", "timestamp_utc": _ts(base, 66), "domain": "m1crosoft.com", "ip": "203.0.113.71"},
            {"stage": "credential_submit", "timestamp_utc": _ts(base, 95), "domain": "m1crosoft.com", "ip": "203.0.113.71"},
        ],
    }
    with open(os.path.join(out_dir, "ground_truth_cred_phish.json"), "w", encoding="utf-8") as fh:
        json.dump(gt, fh, indent=2)


def generate_benign_day(seed: int = 42) -> None:
    """Scenario B: Purely benign workday (negative control)."""
    random.seed(seed)
    out_dir = os.path.join(SCENARIOS_DIR, "benign_day")
    os.makedirs(out_dir, exist_ok=True)
    base = datetime(2025, 9, 13, 9, 0, 0, tzinfo=timezone.utc)
    sites = [
        ("archlinux.org", "95.217.163.246"),
        ("docs.python.org", "151.101.1.223"),
        ("github.com", "140.82.113.4"),
        ("wikipedia.org", "198.35.26.96"),
    ]
    browser_entries, dns_entries, net_entries, sys_entries = [], [], [], []
    for idx, (dom, ip) in enumerate(sites):
        t0 = idx * 45
        dns_entries.append({"id": f"bd_d{idx}", "timestamp": _ts(base, t0), "query": dom, "type": "A", "response": [ip], "ttl": 3600, "status": "NOERROR"})
        net_entries.append({"id": f"bd_n{idx}", "timestamp": _ts(base, t0 + 1), "protocol": "HTTPS", "src_ip": "10.0.5.20", "dst_host": dom, "dst_ip": ip, "dst_port": 443, "bytes_sent": 1800, "bytes_recv": 42000, "action": "ALLOW"})
        browser_entries.append({"id": f"bd_b{idx}", "timestamp": _ts(base, t0 + 2), "url": f"https://{dom}/", "title": dom, "transition": "typed"})

    sys_entries.append({"id": "bd_s1", "timestamp": _ts(base, 0), "event_type": "PROCESS_START", "process": "firefox", "details": "Normal browser start"})

    for fname, entries in (
        ("browser_history.json", browser_entries),
        ("dns_logs.json", dns_entries),
        ("network_logs.json", net_entries),
        ("system_logs.json", sys_entries),
    ):
        with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as fh:
            json.dump({"scenario": "benign_day", "entries": entries}, fh, indent=2)

    with open(os.path.join(out_dir, "ground_truth_benign.json"), "w", encoding="utf-8") as fh:
        json.dump({"scenario": "benign_day", "stages": []}, fh, indent=2)


if __name__ == "__main__":
    generate_cred_phish()
    generate_benign_day()
    print("Generated unseen scenarios under", SCENARIOS_DIR)
