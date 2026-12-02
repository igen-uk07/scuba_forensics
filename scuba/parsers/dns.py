"""
scuba.parsers.dns — DNS log parser
"""

from __future__ import annotations

import csv
import io
import json
import os
from datetime import datetime, timezone
from typing import List, Optional

from scuba.models import NormalizedEvent
from scuba.utils import parse_utc


class DnsParser:
    """Parse DNS query logs from JSON artifacts, tshark JSON, PCAP, or plain text."""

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

        # Try JSON first
        if ext == ".json" or raw_text.lstrip().startswith("[") or raw_text.lstrip().startswith("{"):
            try:
                data = json.loads(raw_text)
                return self._parse_json(data)
            except json.JSONDecodeError:
                pass

        # Plain text fallback
        return self._parse_text(raw_text)

    # ------------------------------------------------------------------
    # JSON (demo artifact OR tshark -T json)
    # ------------------------------------------------------------------

    def _parse_json(self, data) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []

        # Demo artifact format: {"source": "...", "entries": [...]}
        if isinstance(data, dict) and "entries" in data:
            for entry in data["entries"]:
                ev = self._entry_to_event(entry)
                if ev:
                    events.append(ev)
            return events

        # tshark -T json format: list of packet dicts
        if isinstance(data, list):
            for pkt in data:
                # tshark wraps in {"_source": {"layers": {...}}}
                layers = pkt.get("_source", {}).get("layers", pkt)
                dns = layers.get("dns", {})
                if not dns:
                    continue
                frame = layers.get("frame", {})
                ts_str = frame.get("frame.time_epoch") or frame.get("frame.time", "")
                ts = parse_utc(ts_str)
                query = ""
                qry_name = dns.get("dns.qry.name", "")
                if isinstance(qry_name, list):
                    query = qry_name[0] if qry_name else ""
                else:
                    query = qry_name

                resp_ips = []
                a_field = dns.get("dns.a", dns.get("Answers", {}).get("dns.a", ""))
                if a_field:
                    resp_ips = a_field if isinstance(a_field, list) else [a_field]

                ttl_raw = dns.get("dns.resp.ttl", dns.get("Answers", {}).get("dns.resp.ttl", None))
                ttl = None
                if ttl_raw is not None:
                    try:
                        ttl = int(str(ttl_raw).split(",")[0])
                    except ValueError:
                        pass

                raw = {"query": query, "response": resp_ips, "ttl": ttl, "source": "tshark"}
                if ttl is not None and ttl < 60:
                    raw["suspicious_low_ttl"] = True

                ev = NormalizedEvent(
                    source="dns_logs",
                    event_type="DNS_QUERY",
                    timestamp_utc=ts,
                    domain=query,
                    ip=resp_ips[0] if resp_ips else "",
                    description=f"DNS query: {query}",
                    raw=raw,
                )
                events.append(ev)
            return events

        return events

    def _entry_to_event(self, entry: dict) -> "NormalizedEvent | None":
        """Convert a demo-format DNS entry dict to a NormalizedEvent."""
        query = entry.get("query", entry.get("domain", ""))
        ts = parse_utc(entry.get("timestamp"))
        response = entry.get("response", [])
        ip = response[0] if isinstance(response, list) and response else str(response)
        ttl = entry.get("ttl")
        status = entry.get("status", "")

        raw = dict(entry)
        if ttl is not None and isinstance(ttl, (int, float)) and ttl < 60:
            raw["suspicious_low_ttl"] = True

        return NormalizedEvent(
            source="dns_logs",
            event_type="DNS_QUERY",
            timestamp_utc=ts,
            domain=query,
            ip=ip,
            description=f"DNS {entry.get('type','A')} query: {query} → {ip} (TTL={ttl}, {status})",
            raw=raw,
        )

    # ------------------------------------------------------------------
    # Plain text: timestamp domain type IP TTL
    # ------------------------------------------------------------------

    def _parse_text(self, text: str) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            ts = parse_utc(parts[0])
            if ts is None:
                continue
            query = parts[1] if len(parts) > 1 else ""
            qtype = parts[2] if len(parts) > 2 else "A"
            ip = parts[3] if len(parts) > 3 else ""
            ttl_str = parts[4] if len(parts) > 4 else None
            ttl = None
            if ttl_str:
                try:
                    ttl = int(ttl_str)
                except ValueError:
                    pass

            raw: dict = {"query": query, "type": qtype, "ip": ip, "ttl": ttl}
            if ttl is not None and ttl < 60:
                raw["suspicious_low_ttl"] = True

            ev = NormalizedEvent(
                source="dns_logs",
                event_type="DNS_QUERY",
                timestamp_utc=ts,
                domain=query,
                ip=ip,
                description=f"DNS {qtype} query: {query}",
                raw=raw,
            )
            events.append(ev)
        return events

    # ------------------------------------------------------------------
    # PCAP / PCAPNG via scapy
    # ------------------------------------------------------------------

    def _parse_pcap(self, path: str) -> List[NormalizedEvent]:
        """Parse DNS packets from a .pcap / .pcapng file using scapy."""
        events: List[NormalizedEvent] = []
        try:
            from scapy.all import rdpcap, DNS, DNSQR, DNSRR  # type: ignore
        except ImportError:
            return events

        try:
            packets = rdpcap(path)
        except Exception:
            return events

        for pkt in packets:
            if not pkt.haslayer(DNS):
                continue
            dns_layer = pkt[DNS]
            if not pkt.haslayer(DNSQR):
                continue

            qname_raw = dns_layer[DNSQR].qname
            query = (
                qname_raw.decode("utf-8", errors="replace").rstrip(".")
                if isinstance(qname_raw, bytes)
                else str(qname_raw).rstrip(".")
            )
            if not query:
                continue

            ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
            resp_ips: List[str] = []
            ttl: Optional[int] = None

            if dns_layer.qr == 1 and dns_layer.an is not None:
                answers = dns_layer.an if isinstance(dns_layer.an, list) else [dns_layer.an]
                for rr in answers:
                    if isinstance(rr, DNSRR) and getattr(rr, "type", None) in (1, 28):  # A or AAAA
                        rdata = rr.rdata
                        if isinstance(rdata, bytes):
                            rdata = rdata.decode("utf-8", errors="replace")
                        resp_ips.append(str(rdata))
                        if ttl is None:
                            ttl = int(rr.ttl)

            raw: dict = {
                "query": query,
                "response": resp_ips,
                "ttl": ttl,
                "qr": int(dns_layer.qr),
                "source": "pcap",
            }
            if ttl is not None and ttl < 60:
                raw["suspicious_low_ttl"] = True

            events.append(
                NormalizedEvent(
                    source="dns_logs",
                    event_type="DNS_QUERY",
                    timestamp_utc=ts,
                    domain=query,
                    ip=resp_ips[0] if resp_ips else "",
                    description=f"DNS {'response' if dns_layer.qr else 'query'}: {query}"
                    + (f" → {resp_ips[0]}" if resp_ips else ""),
                    raw=raw,
                )
            )
        return events
