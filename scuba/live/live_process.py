"""
scuba.live.live_process — Real create_time process lifecycle collector via psutil.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timezone
from typing import Dict, Optional

import psutil

from scuba.live.base import CollectorStatus
from scuba.live.bus import EventBus
from scuba.models import NormalizedEvent

logger = logging.getLogger(__name__)


class LiveProcessCollector:
    """Diffs running processes and emits PROCESS_START (with real create_time) & PROCESS_END."""

    name = "system_logs"

    def __init__(self, poll_interval: float = 1.0, emit_initial: bool = False) -> None:
        self._poll_interval = poll_interval
        self._emit_initial = emit_initial
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._bus: Optional[EventBus] = None
        self._tracked: Dict[int, Dict[str, object]] = {}
        self._initialized = False
        self._status = CollectorStatus(
            name=self.name,
            state="stopped",
            precision="real_time",
        )

    def start(self, bus: EventBus) -> None:
        self._bus = bus
        self._stop_event.clear()
        self._status = CollectorStatus(
            name=self.name,
            state="running",
            precision="real_time",
        )
        self._thread = threading.Thread(target=self._run, name="scuba-live-proc", daemon=True)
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
        """Diff current process table against tracked PIDs."""
        if self._bus is None:
            return 0
        emitted = 0
        current: Dict[int, Dict[str, object]] = {}
        try:
            for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "create_time"]):
                info = proc.info
                pid = int(info["pid"])
                current[pid] = {
                    "pid": pid,
                    "ppid": info.get("ppid"),
                    "name": info.get("name") or "",
                    "exe": info.get("exe") or "",
                    "cmdline": " ".join(info.get("cmdline") or []),
                    "create_time": info.get("create_time"),
                }
        except Exception as exc:
            logger.debug("live_process poll error: %s", exc)
            self._status.state = "degraded"
            self._status.reason = str(exc)
            return 0

        if not self._initialized and not self._emit_initial:
            self._tracked = current
            self._initialized = True
            return 0
        self._initialized = True

        # New processes
        for pid, info in current.items():
            if pid not in self._tracked:
                ctime = info.get("create_time")
                ts_utc = (
                    datetime.fromtimestamp(float(ctime), tz=timezone.utc)
                    if ctime
                    else datetime.now(timezone.utc)
                )
                ppid = info.get("ppid")
                parent_name = str(current.get(ppid, {}).get("name", "")) if ppid else ""
                name = str(info.get("name", ""))
                ev = NormalizedEvent(
                    source="system_logs",
                    event_type="PROCESS_START",
                    timestamp_utc=ts_utc,
                    description=f"Process started: {name} (PID {pid}, parent={parent_name or ppid})",
                    raw={
                        "process": name,
                        "pid": pid,
                        "ppid": ppid,
                        "parent_process": parent_name,
                        "exe": info.get("exe", ""),
                        "cmdline": info.get("cmdline", ""),
                        "timestamp_precision": "real_time",
                    },
                )
                self._bus.publish(ev)
                self._status.events_emitted += 1
                emitted += 1

        # Exited processes
        now_utc = datetime.now(timezone.utc)
        for pid, old_info in list(self._tracked.items()):
            if pid not in current:
                name = str(old_info.get("name", ""))
                ev = NormalizedEvent(
                    source="system_logs",
                    event_type="PROCESS_END",
                    timestamp_utc=now_utc,
                    description=f"Process exited: {name} (PID {pid})",
                    raw={"process": name, "pid": pid, "timestamp_precision": "first_seen_poll"},
                )
                self._bus.publish(ev)
                self._status.events_emitted += 1
                emitted += 1

        self._tracked = current
        return emitted

    def _run(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self._poll_interval)
