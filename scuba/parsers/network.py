"""
scuba.parsers.network — Network log parser
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
from datetime import datetime, timezone
from typing import List, Optional

from scuba.models import NormalizedEvent
from scuba.utils import extract_domain, parse_utc


class NetworkParser:
    """Parse network/firewall logs from JSON artifacts, CSV, Zeek conn.log, or PCAP."""

    def parse(self, source_path: Optional[str] = None) -> List[NormalizedEvent]:
        if not source_path or not os.path.exists(source_path):
            return []

        _, ext = os.path.splitext(source_path)
        ext = ext.lower()

        if ext in (".pcap", ".pcapng"):
            return self._parse_pcap(source_path)

        try:
            with open(source_path, "r", encoding="utf-8", errors="replace") as fh:
                raw_text = fh.read()
        except Exception:
            return []

        stripped = raw_text.lstrip()

        # JSON
        if ext == ".json" or stripped.startswith("[") or stripped.startswith("{"):
            try:
                data = json.loads(raw_text)
                return self._parse_json(data)
            except json.JSONDecodeError:
                pass

        # Zeek conn.log — tab-separated with # header lines
        if ext == ".log" or raw_text.startswith("#separator"):
            result = self._parse_zeek(raw_text)
            if result:
                return result

        # CSV
        if ext == ".csv":
            return self._parse_csv(raw_text)

        # Last-resort CSV attempt
        return self._parse_csv(raw_text)

    # ------------------------------------------------------------------
    # JSON (demo artifact)
    # ------------------------------------------------------------------

    def _parse_json(self, data) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []

        if isinstance(data, dict) and "entries" in data:
            entries = data["entries"]
        elif isinstance(data, list):
            entries = data
        else:
            return events

        for entry in entries:
            ts = parse_utc(entry.get("timestamp"))
            proto = str(entry.get("protocol", "TCP")).upper()
            dst_ip = entry.get("dst_ip", "")
            dst_host = entry.get("dst_host", "")
            dst_port = entry.get("dst_port", 0)
            src_ip = entry.get("src_ip", "")
            bytes_sent = int(entry.get("bytes_sent", 0))
            bytes_recv = int(entry.get("bytes_recv", 0))
            action = entry.get("action", "")

            domain = dst_host or ""
            url = entry.get("url", "")
            if not url and dst_host:
                scheme = "https" if dst_port == 443 else "http"
                url = f"{scheme}://{dst_host}"

            if proto in ("HTTP", "HTTPS") or dst_port in (80, 443, 8080, 8443):
                event_type = "HTTP_REQUEST"
            else:
                event_type = "TCP_CONNECT"

            raw = dict(entry)
            ev = NormalizedEvent(
                source="network_logs",
                event_type=event_type,
                timestamp_utc=ts,
                domain=domain,
                ip=dst_ip,
                url=url,
                description=(
                    f"{proto} {src_ip} → {dst_ip}:{dst_port}"
                    f" ({action}) B↑{bytes_sent} B↓{bytes_recv}"
                ),
                bytes_sent=bytes_sent,
                bytes_recv=bytes_recv,
                raw=raw,
            )
            events.append(ev)
        return events

    # ------------------------------------------------------------------
    # CSV firewall logs
    # ------------------------------------------------------------------

    def _parse_csv(self, text: str) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        try:
            reader = csv.DictReader(io.StringIO(text))
            for row in reader:
                # Normalise column names (lowercase, strip)
                row = {k.strip().lower(): v.strip() for k, v in row.items() if k}
                ts = parse_utc(row.get("timestamp") or row.get("time"))
                src_ip = row.get("src_ip", row.get("srcip", ""))
                dst_ip = row.get("dst_ip", row.get("dstip", ""))
                dst_port_str = row.get("dst_port", row.get("dstport", "0"))
                try:
                    dst_port = int(dst_port_str)
                except ValueError:
                    dst_port = 0
                proto = row.get("proto", row.get("protocol", "TCP")).upper()
                bytes_sent = int(row.get("bytes_sent", 0) or 0)
                bytes_recv = int(row.get("bytes_recv", 0) or 0)
                action = row.get("action", "")

                if proto in ("HTTP", "HTTPS") or dst_port in (80, 443, 8080):
                    event_type = "HTTP_REQUEST"
                else:
                    event_type = "TCP_CONNECT"

                ev = NormalizedEvent(
                    source="network_logs",
                    event_type=event_type,
                    timestamp_utc=ts,
                    ip=dst_ip,
                    domain="",
                    description=f"{proto} {src_ip}→{dst_ip}:{dst_port} ({action})",
                    bytes_sent=bytes_sent,
                    bytes_recv=bytes_recv,
                    raw=dict(row),
                )
                events.append(ev)
        except Exception:
            pass
        return events

    # ------------------------------------------------------------------
    # Zeek conn.log
    # ------------------------------------------------------------------

    def _parse_zeek(self, text: str) -> List[NormalizedEvent]:
        """Parse Zeek TSV conn.log files."""
        events: List[NormalizedEvent] = []
        fields: List[str] = []
        separator = "\t"

        for line in text.splitlines():
            line = line.rstrip()
            if not line:
                continue
            if line.startswith("#separator"):
                # e.g. "#separator \x09"
                sep_part = line.split(None, 1)[1] if " " in line else "\t"
                try:
                    separator = bytes(sep_part, "utf-8").decode("unicode_escape")
                except Exception:
                    separator = "\t"
                continue
            if line.startswith("#fields"):
                fields = line.split(separator)[1:]
                continue
            if line.startswith("#"):
                continue

            parts = line.split(separator)
            if not fields or len(parts) < len(fields):
                continue

            row = dict(zip(fields, parts))
            ts_str = row.get("ts", "")
            ts = parse_utc(ts_str)
            src_ip = row.get("id.orig_h", "")
            dst_ip = row.get("id.resp_h", "")
            dst_port_str = row.get("id.resp_p", "0")
            try:
                dst_port = int(dst_port_str)
            except ValueError:
                dst_port = 0
            proto = row.get("proto", "tcp").upper()
            bytes_sent = int(row.get("orig_bytes", 0) or 0)
            bytes_recv = int(row.get("resp_bytes", 0) or 0)
            service = row.get("service", "")

            if service in ("http", "ssl") or dst_port in (80, 443, 8080, 8443):
                event_type = "HTTP_REQUEST"
            else:
                event_type = "TCP_CONNECT"

            ev = NormalizedEvent(
                source="network_logs",
                event_type=event_type,
                timestamp_utc=ts,
                ip=dst_ip,
                domain="",
                description=f"Zeek {proto} {src_ip}→{dst_ip}:{dst_port}",
                bytes_sent=bytes_sent,
                bytes_recv=bytes_recv,
                raw=row,
            )
            events.append(ev)
        return events

    # ------------------------------------------------------------------
    # PCAP / PCAPNG via scapy
    # ------------------------------------------------------------------

    def _parse_pcap(self, path: str) -> List[NormalizedEvent]:
        """Parse IP/TCP/UDP traffic from a .pcap / .pcapng file using scapy."""
        events: List[NormalizedEvent] = []
        try:
            from scapy.all import rdpcap, IP, TCP, UDP, Raw  # type: ignore
        except ImportError:
            return events

        try:
            packets = rdpcap(path)
        except Exception:
            return events

        for pkt in packets:
            if not pkt.haslayer(IP):
                continue
            ip_layer = pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
            pkt_len = len(pkt)

            proto = "IP"
            dst_port = 0
            src_port = 0
            if pkt.haslayer(TCP):
                proto = "TCP"
                src_port = int(pkt[TCP].sport)
                dst_port = int(pkt[TCP].dport)
            elif pkt.haslayer(UDP):
                proto = "UDP"
                src_port = int(pkt[UDP].sport)
                dst_port = int(pkt[UDP].dport)

            domain = ""
            url = ""
            if pkt.haslayer(Raw):
                payload = bytes(pkt[Raw].load)
                host_m = re.search(rb"(?im)^Host:\s*([^\r\n:]+)", payload)
                if host_m:
                    domain = host_m.group(1).decode("utf-8", errors="replace").strip().lower()
                    req_m = re.match(rb"^(GET|POST|PUT|HEAD|DELETE)\s+(\S+)", payload)
                    path_part = req_m.group(2).decode("utf-8", errors="replace") if req_m else ""
                    url = f"http://{domain}{path_part}"

            if not domain:
                domain = extract_domain(dst_ip)

            event_type = (
                "HTTP_REQUEST"
                if (url or dst_port in (80, 443, 8080, 8443))
                else "TCP_CONNECT"
            )

            events.append(
                NormalizedEvent(
                    source="network_logs",
                    event_type=event_type,
                    timestamp_utc=ts,
                    domain=domain,
                    ip=dst_ip,
                    url=url,
                    description=f"{proto} {src_ip}:{src_port} → {dst_ip}:{dst_port} ({pkt_len}B)",
                    bytes_sent=pkt_len,
                    raw={
                        "protocol": proto,
                        "src_ip": src_ip,
                        "src_port": src_port,
                        "dst_ip": dst_ip,
                        "dst_port": dst_port,
                        "source": "pcap",
                    },
                )
            )
        return events
