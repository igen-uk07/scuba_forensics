"""
scuba.live.manager — LiveManager orchestrating all real-time host collectors.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from scuba.live.base import Collector, CollectorStatus
from scuba.live.bus import EventBus
from scuba.live.live_browser import LiveBrowserCollector
from scuba.live.live_dns import LiveDnsCollector
from scuba.live.live_network import LiveNetworkCollector
from scuba.live.live_process import LiveProcessCollector


class LiveManager:
    """Manages lifecycle and health status of all live host collectors."""

    def __init__(self, bus: Optional[EventBus] = None) -> None:
        self.bus = bus or EventBus()
        self._dns = LiveDnsCollector()
        self._collectors: Dict[str, Collector] = {
            "browser_history": LiveBrowserCollector(),
            "dns_logs": self._dns,
            "network_logs": LiveNetworkCollector(ip_resolver=self._dns.resolve_ip),
            "system_logs": LiveProcessCollector(),
        }

    def start(self, sources: Optional[List[str]] = None) -> None:
        selected = set(sources) if sources else set(self._collectors.keys())
        for name, col in self._collectors.items():
            if name in selected:
                col.start(self.bus)

    def stop(self) -> None:
        for col in self._collectors.values():
            col.stop()

    def status(self) -> Dict[str, CollectorStatus]:
        return {name: col.status() for name, col in self._collectors.items()}
