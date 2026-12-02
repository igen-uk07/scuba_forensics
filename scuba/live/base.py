"""
scuba.live.base — Collector protocol and status model.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Dict, Protocol

from scuba.live.bus import EventBus


@dataclass
class CollectorStatus:
    """Health and diagnostic status of a live collector."""

    name: str
    state: str = "stopped"  # running | degraded | unavailable | stopped
    reason: str = ""
    events_emitted: int = 0
    precision: str = "unknown"  # real_time | visit_time | first_seen_poll | cache_first_seen
    hint: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class Collector(Protocol):
    """Protocol implemented by all live and replay collectors."""

    name: str

    def start(self, bus: EventBus) -> None: ...

    def stop(self) -> None: ...

    def status(self) -> CollectorStatus: ...
