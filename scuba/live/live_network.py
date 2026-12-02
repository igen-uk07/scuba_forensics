"""
scuba.live.live_network — First-seen live network connection collector via psutil.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from typing import Callable, Optional, Set, Tuple

import psutil

from scuba.live.base import CollectorStatus
from scuba.live.bus import EventBus
from scuba.models import NormalizedEvent

logger = logging.getLogger(__name__)


class LiveNetworkCollector:
    """Polls psutil.net_connections and emits events only when a connection is first seen."""

    name = "network_logs"

    def __init__(
        self,
        poll_interval: float = 1.0,
        ip_resolver: Optional[Callable[[str], str]] = None,
    ) -> None:
        self._poll_interval = poll_interval
        self._ip_resolver = ip_resolver
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._bus: Optional[EventBus] = None
        self._seen: Set[Tuple[str, int, str, int, Optional[int]]] = set()
        self._status = CollectorStatus(
            name=self.name,
            state="stopped",
            precision="first_seen_poll",
        )

    def start(self, bus: EventBus) -> None:
        self._bus = bus
        self._stop_event.clear()
        self._status = CollectorStatus(
            name=self.name,
            state="running",
            precision="first_seen_poll",
        )
        self._thread = threading.Thread(target=self._run, name="scuba-live-net", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        if self._status.state == "running":
            self._status.state = "stopped"

    def status(self) -> CollectorStatus:
        return self._status

    def poll_once(self) -> int:
        """Perform a single poll cycle; returns count of newly emitted events."""
        if self._bus is None:
            return 0
        emitted = 0
        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            self._status.state = "degraded"
            self._status.reason = "Insufficient privileges to inspect all socket PIDs"
            self._status.hint = "Run as Administrator/root for full socket-to-process attribution"
            return 0
        except Exception as exc:
            logger.debug("live_network poll error: %s", exc)
            self._status.state = "degraded"
            self._status.reason = str(exc)
            return 0

        now_utc = datetime.now(timezone.utc)
        for conn in conns:
            if not conn.raddr:
                continue
            r_ip = getattr(conn.raddr, "ip", None) or conn.raddr[0]
            r_port = int(getattr(conn.raddr, "port", None) or conn.raddr[1])
            l_ip = getattr(conn.laddr, "ip", "") if conn.laddr else ""
            l_port = int(getattr(conn.laddr, "port", 0)) if conn.laddr else 0
            status_str = str(conn.status or "")
            if r_ip in ("127.0.0.1", "::1", "0.0.0.0", "::") or r_ip.startswith("169.254."):
                continue
            if status_str in ("LISTEN", "NONE"):
                continue

            key = (l_ip, l_port, r_ip, r_port, conn.pid)
            if key in self._seen:
                continue
            self._seen.add(key)

            proc_name = ""
            if conn.pid:
                try:
                    proc_name = psutil.Process(conn.pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    proc_name = ""

            domain = self._ip_resolver(r_ip) if self._ip_resolver else ""
            etype = "HTTP_REQUEST" if r_port in (80, 443, 8080, 8443) else "TCP_CONNECT"
            ev = NormalizedEvent(
                source="network_logs",
                event_type=etype,
                timestamp_utc=now_utc,
                domain=domain,
                ip=r_ip,
                description=f"{etype} {r_ip}:{r_port} [{status_str}] {proc_name} (PID {conn.pid or '?'})",
                raw={
                    "local": f"{l_ip}:{l_port}",
                    "remote": f"{r_ip}:{r_port}",
                    "dst_port": r_port,
                    "state": status_str,
                    "pid": conn.pid,
                    "process": proc_name,
                    "timestamp_precision": "first_seen_poll",
                },
            )
            self._bus.publish(ev)
            self._status.events_emitted += 1
            emitted += 1
        return emitted

    def _run(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self._poll_interval)
