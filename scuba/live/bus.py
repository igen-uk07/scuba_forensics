"""
scuba.live.bus — Thread-safe EventBus with bounded ring buffer.
"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass
from typing import Callable, Deque, List, Optional, Tuple

from scuba.models import NormalizedEvent


@dataclass
class BusMessage:
    """A sequenced event published onto the EventBus."""

    seq: int
    event: NormalizedEvent


class EventBus:
    """Thread-safe pub/sub event bus backed by a 5,000-event ring buffer."""

    def __init__(self, maxlen: int = 5000) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._buffer: Deque[BusMessage] = deque(maxlen=maxlen)
        self._seq: int = 0
        self._listeners: List[Callable[[BusMessage], None]] = []

    def publish(self, event: NormalizedEvent) -> int:
        """Publish an event and return its monotonic sequence number."""
        with self._cond:
            self._seq += 1
            msg = BusMessage(seq=self._seq, event=event)
            self._buffer.append(msg)
            listeners = list(self._listeners)
            self._cond.notify_all()

        for cb in listeners:
            try:
                cb(msg)
            except Exception:
                pass
        return msg.seq

    def subscribe(self, callback: Callable[[BusMessage], None]) -> None:
        """Register a synchronous listener called on each published event."""
        with self._lock:
            self._listeners.append(callback)

    def unsubscribe(self, callback: Callable[[BusMessage], None]) -> None:
        with self._lock:
            self._listeners = [cb for cb in self._listeners if cb != callback]

    def since(self, last_seq: int = 0) -> List[BusMessage]:
        """Return all buffered messages with seq > last_seq."""
        with self._lock:
            return [m for m in self._buffer if m.seq > last_seq]

    def wait_for_next(self, last_seq: int, timeout: float = 1.0) -> Tuple[List[BusMessage], int]:
        """Block up to *timeout* seconds for new messages after *last_seq*."""
        with self._cond:
            msgs = [m for m in self._buffer if m.seq > last_seq]
            if not msgs:
                self._cond.wait(timeout=timeout)
                msgs = [m for m in self._buffer if m.seq > last_seq]
            return msgs, self._seq

    @property
    def current_seq(self) -> int:
        with self._lock:
            return self._seq
