"""
scuba.live.live_dns — Live DNS collector (scapy packet sniff with OS cache-diff fallback).
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from typing import Dict, Optional, Set, Tuple

from scuba.collectors import collect_live_dns as _snapshot_dns_cache
from scuba.live.base import CollectorStatus
from scuba.live.bus import EventBus
from scuba.models import NormalizedEvent

logger = logging.getLogger(__name__)


class LiveDnsCollector:
    """Collects live DNS events via scapy sniff (privileged) or OS cache diff fallback."""

    name = "dns_logs"

    def __init__(self, poll_interval: float = 2.0, prefer_sniff: bool = True) -> None:
        self._poll_interval = poll_interval
        self._prefer_sniff = prefer_sniff
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._bus: Optional[EventBus] = None
        self._ip_to_domain: Dict[str, str] = {}
        self._seen_cache: Set[Tuple[str, str]] = set()
        self._status = CollectorStatus(
            name=self.name,
            state="stopped",
            precision="real_time",
        )

    def resolve_ip(self, ip: str) -> str:
        """Reverse-lookup an IP from recently observed DNS answers."""
        return self._ip_to_domain.get(ip, "")

    def start(self, bus: EventBus) -> None:
        self._bus = bus
        self._stop_event.clear()

        if self._prefer_sniff and self._can_sniff():
            self._status = CollectorStatus(
                name=self.name,
                state="running",
                precision="real_time",
                reason="Capturing live UDP/53 DNS packets via scapy",
            )
            self._thread = threading.Thread(target=self._run_sniff, name="scuba-live-dns-sniff", daemon=True)
        else:
            self._status = CollectorStatus(
                name=self.name,
                state="degraded",
                precision="cache_first_seen",
                reason="Packet capture unavailable (missing root/Administrator or Npcap); using DNS cache diff",
                hint="Run as Administrator (with Npcap on Windows) or root on Linux/macOS for real-time DNS capture",
            )
            self._thread = threading.Thread(target=self._run_cache_diff, name="scuba-live-dns-cache", daemon=True)

        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        if self._status.state in ("running", "degraded"):
            self._status.state = "stopped"

    def status(self) -> CollectorStatus:
        return self._status

    @staticmethod
    def _can_sniff() -> bool:
        try:
            from scapy.all import conf  # type: ignore

            sock = conf.L2listen(filter="udp port 53")
            sock.close()
            return True
        except Exception:
            return False

    def _handle_packet(self, pkt) -> None:
        if self._bus is None:
            return
        try:
            from scapy.all import DNS, DNSQR, DNSRR  # type: ignore

            if not pkt.haslayer(DNS) or not pkt.haslayer(DNSQR):
                return
            dns_layer = pkt[DNS]
            qname = dns_layer[DNSQR].qname
            query = (
                qname.decode("utf-8", errors="replace").rstrip(".")
                if isinstance(qname, bytes)
                else str(qname).rstrip(".")
            )
            if not query:
                return
            ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
            ips = []
            ttl = None
            if dns_layer.qr == 1 and dns_layer.an is not None:
                answers = dns_layer.an if isinstance(dns_layer.an, list) else [dns_layer.an]
                for rr in answers:
                    if isinstance(rr, DNSRR) and getattr(rr, "type", None) in (1, 28):
                        ip_val = str(rr.rdata)
                        ips.append(ip_val)
                        self._ip_to_domain[ip_val] = query
                        if ttl is None:
                            ttl = int(rr.ttl)

            ev = NormalizedEvent(
                source="dns_logs",
                event_type="DNS_QUERY",
                timestamp_utc=ts,
                domain=query,
                ip=ips[0] if ips else "",
                description=f"DNS {'response' if dns_layer.qr else 'query'}: {query}" + (f" → {ips[0]}" if ips else ""),
                raw={"query": query, "response": ips, "ttl": ttl, "timestamp_precision": "real_time"},
            )
            self._bus.publish(ev)
            self._status.events_emitted += 1
        except Exception as exc:
            logger.debug("live_dns packet error: %s", exc)

    def _run_sniff(self) -> None:
        try:
            from scapy.all import sniff  # type: ignore

            sniff(
                filter="udp port 53",
                store=False,
                prn=self._handle_packet,
                stop_filter=lambda _p: self._stop_event.is_set(),
                timeout=2,
            )
            while not self._stop_event.is_set():
                sniff(
                    filter="udp port 53",
                    store=False,
                    prn=self._handle_packet,
                    stop_filter=lambda _p: self._stop_event.is_set(),
                    timeout=2,
                )
        except Exception as exc:
            logger.debug("live_dns sniff failed, falling back to cache diff: %s", exc)
            self._status.state = "degraded"
            self._status.precision = "cache_first_seen"
            self._status.reason = f"Packet capture failed ({exc}); using DNS cache diff"
            self._run_cache_diff()

    def poll_cache_once(self) -> int:
        """Diff OS DNS cache / hosts entries and emit only newly seen mappings."""
        if self._bus is None:
            return 0
        emitted = 0
        for ev in _snapshot_dns_cache():
            key = (ev.domain, ev.ip)
            if ev.ip and ev.domain:
                self._ip_to_domain[ev.ip] = ev.domain
            if key in self._seen_cache:
                continue
            self._seen_cache.add(key)
            ev.raw["timestamp_precision"] = "cache_first_seen"
            self._bus.publish(ev)
            self._status.events_emitted += 1
            emitted += 1
        return emitted

    def _run_cache_diff(self) -> None:
        while not self._stop_event.is_set():
            self.poll_cache_once()
            self._stop_event.wait(self._poll_interval)
