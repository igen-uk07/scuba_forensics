"""
scuba.live.replay — Deterministic scenario replay collector with rebased timestamps.
"""

from __future__ import annotations

import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from scuba.live.base import CollectorStatus
from scuba.live.bus import EventBus
from scuba.models import NormalizedEvent


class ReplayCollector:
    """Replays a list of NormalizedEvents onto an EventBus with timestamps rebased to now."""

    name = "replay"

    def __init__(
        self,
        events: List[NormalizedEvent],
        speed: float = 5.0,
        base_interval_secs: float = 0.25,
    ) -> None:
        self._source_events = sorted(
            events,
            key=lambda e: (e.timestamp_utc is None, e.timestamp_utc or datetime.max.replace(tzinfo=timezone.utc)),
        )
        self._speed = max(0.5, float(speed))
        self._base_interval = base_interval_secs
        self._stop_event = threading.Event()
        self._pause_event = threading.Event()
        self._pause_event.set()  # set = not paused
        self._thread: Optional[threading.Thread] = None
        self._bus: Optional[EventBus] = None
        self._status = CollectorStatus(
            name=self.name,
            state="stopped",
            precision="real_time",
            reason="Deterministic replay mode",
        )

    def set_speed(self, speed: float) -> None:
        self._speed = max(0.5, min(50.0, float(speed)))

    def pause(self) -> None:
        self._pause_event.clear()
        if self._status.state == "running":
            self._status.state = "degraded"
            self._status.reason = "Replay paused"

    def resume(self) -> None:
        self._pause_event.set()
        if self._status.state == "degraded":
            self._status.state = "running"
            self._status.reason = f"Replaying at {self._speed:g}x"

    def start(self, bus: EventBus) -> None:
        self._bus = bus
        self._stop_event.clear()
        self._pause_event.set()
        self._status = CollectorStatus(
            name=self.name,
            state="running",
            precision="real_time",
            reason=f"Replaying {len(self._source_events)} events at {self._speed:g}x",
        )
        self._thread = threading.Thread(target=self._run, name="scuba-replay", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        self._pause_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._status.state = "stopped"

    def status(self) -> CollectorStatus:
        return self._status

    def _run(self) -> None:
        if self._bus is None or not self._source_events:
            self._status.state = "stopped"
            return

        # Rebase first event timestamp to now_utc, preserving relative offsets
        first_ts = next((e.timestamp_utc for e in self._source_events if e.timestamp_utc is not None), None)
        replay_start = datetime.now(timezone.utc)

        for ev in self._source_events:
            if self._stop_event.is_set():
                break
            self._pause_event.wait()
            if self._stop_event.is_set():
                break

            if first_ts is not None and ev.timestamp_utc is not None:
                offset = ev.timestamp_utc - first_ts
                rebased_ts = replay_start + offset
            else:
                rebased_ts = datetime.now(timezone.utc)

            cloned = NormalizedEvent(
                source=ev.source,
                event_type=ev.event_type,
                timestamp_utc=rebased_ts,
                domain=ev.domain,
                ip=ev.ip,
                url=ev.url,
                description=ev.description,
                bytes_sent=ev.bytes_sent,
                bytes_recv=ev.bytes_recv,
                confidence=ev.confidence,
                raw=dict(ev.raw or {}, timestamp_precision="replay"),
                event_id=str(uuid.uuid4()),
            )
            self._bus.publish(cloned)
            self._status.events_emitted += 1

            delay = self._base_interval / max(0.5, self._speed)
            self._stop_event.wait(delay)

        if not self._stop_event.is_set():
            self._status.state = "stopped"
            self._status.reason = f"Replay complete ({self._status.events_emitted} events)"
