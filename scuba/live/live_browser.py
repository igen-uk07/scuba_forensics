"""
scuba.live.live_browser — Incremental read-only SQLite browser visit & download collector.
"""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import tempfile
import threading
import time
from typing import Dict, Optional

from scuba.live.base import CollectorStatus
from scuba.live.bus import EventBus
from scuba.models import NormalizedEvent
from scuba.parsers.browser import (
    _chrome_time_to_utc,
    _find_all_browser_histories,
    _firefox_time_to_utc,
    _safari_time_to_utc,
)
from scuba.utils import extract_domain

logger = logging.getLogger(__name__)


class LiveBrowserCollector:
    """Polls browser History SQLite DBs incrementally for visits with visit_time > last_seen."""

    name = "browser_history"

    def __init__(self, poll_interval: float = 2.5, db_path: Optional[str] = None) -> None:
        self._poll_interval = poll_interval
        self._explicit_path = db_path
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._bus: Optional[EventBus] = None
        self._last_seen: Dict[str, float] = {}
        self._status = CollectorStatus(
            name=self.name,
            state="stopped",
            precision="visit_time",
        )

    def start(self, bus: EventBus) -> None:
        self._bus = bus
        self._stop_event.clear()
        paths = [self._explicit_path] if self._explicit_path else _find_all_browser_histories()
        if not paths:
            self._status = CollectorStatus(
                name=self.name,
                state="unavailable",
                precision="visit_time",
                reason="No Chrome, Chromium, Brave, Edge, Firefox, or Safari history DB found",
                hint="Open a supported browser or upload a History / places.sqlite file manually",
            )
            return

        self._status = CollectorStatus(
            name=self.name,
            state="running",
            precision="visit_time",
            reason=f"Watching {os.path.basename(paths[0])}",
        )
        self._thread = threading.Thread(target=self._run, name="scuba-live-browser", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        if self._status.state in ("running", "degraded"):
            self._status.state = "stopped"

    def status(self) -> CollectorStatus:
        return self._status

    def poll_once(self) -> int:
        """Poll discovered browser DBs for new visits since last_seen."""
        if self._bus is None:
            return 0
        paths = [self._explicit_path] if self._explicit_path else _find_all_browser_histories()
        if not paths:
            self._status.state = "unavailable"
            return 0

        emitted = 0
        for db_path in paths[:3]:
            if not db_path or not os.path.isfile(db_path):
                continue
            emitted += self._poll_db(db_path)
        return emitted

    def _poll_db(self, db_path: str) -> int:
        emitted = 0
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_db = os.path.join(tmpdir, os.path.basename(db_path))
            for attempt in range(3):
                try:
                    shutil.copy2(db_path, tmp_db)
                    for suffix in ("-wal", "-shm", "-journal"):
                        sib = db_path + suffix
                        if os.path.isfile(sib):
                            shutil.copy2(sib, tmp_db + suffix)
                    break
                except OSError as exc:
                    if attempt == 2:
                        self._status.state = "degraded"
                        self._status.reason = f"Could not copy {db_path}: {exc}"
                        return 0
                    time.sleep(0.2 * (attempt + 1))

            conn = None
            try:
                conn = sqlite3.connect(f"file:{tmp_db}?mode=ro", uri=True, timeout=2.0)
                conn.row_factory = sqlite3.Row
                cur = conn.cursor()
                cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = {r[0] for r in cur.fetchall()}

                last_t = self._last_seen.get(db_path)
                if "moz_places" in tables and "moz_historyvisits" in tables:
                    kind = "firefox"
                    if last_t is None:
                        cur.execute("SELECT COALESCE(MAX(visit_date), 0) FROM moz_historyvisits")
                        self._last_seen[db_path] = float(cur.fetchone()[0] or 0)
                        return 0
                    cur.execute(
                        "SELECT p.url, p.title, h.visit_date AS vt, h.visit_type AS tr "
                        "FROM moz_places p JOIN moz_historyvisits h ON p.id = h.place_id "
                        "WHERE h.visit_date > ? ORDER BY h.visit_date ASC",
                        (last_t,),
                    )
                elif "history_items" in tables and "history_visits" in tables:
                    kind = "safari"
                    if last_t is None:
                        cur.execute("SELECT COALESCE(MAX(visit_time), 0) FROM history_visits")
                        self._last_seen[db_path] = float(cur.fetchone()[0] or 0)
                        return 0
                    cur.execute(
                        "SELECT i.url, v.title, v.visit_time AS vt, 0 AS tr "
                        "FROM history_items i JOIN history_visits v ON i.id = v.history_item "
                        "WHERE v.visit_time > ? ORDER BY v.visit_time ASC",
                        (last_t,),
                    )
                elif "urls" in tables and "visits" in tables:
                    kind = "chromium"
                    if last_t is None:
                        cur.execute("SELECT COALESCE(MAX(visit_time), 0) FROM visits")
                        self._last_seen[db_path] = float(cur.fetchone()[0] or 0)
                        return 0
                    cur.execute(
                        "SELECT u.url, u.title, v.visit_time AS vt, v.transition AS tr "
                        "FROM urls u JOIN visits v ON u.id = v.url "
                        "WHERE v.visit_time > ? ORDER BY v.visit_time ASC",
                        (last_t,),
                    )
                else:
                    return 0

                rows = cur.fetchall()
                max_vt = last_t
                for row in rows:
                    vt = float(row["vt"])
                    if vt > max_vt:
                        max_vt = vt
                    if kind == "firefox":
                        ts = _firefox_time_to_utc(int(vt))
                    elif kind == "safari":
                        ts = _safari_time_to_utc(vt)
                    else:
                        ts = _chrome_time_to_utc(int(vt))
                    url = row["url"] or ""
                    ev = NormalizedEvent(
                        source="browser_history",
                        event_type="URL_VISIT",
                        timestamp_utc=ts,
                        url=url,
                        domain=extract_domain(url),
                        description=row["title"] or url,
                        raw={
                            "url": url,
                            "title": row["title"] or "",
                            "transition": row["tr"],
                            "browser": kind,
                            "timestamp_precision": "visit_time",
                        },
                    )
                    self._bus.publish(ev)
                    self._status.events_emitted += 1
                    emitted += 1
                self._last_seen[db_path] = max_vt
                self._status.state = "running"
            except sqlite3.OperationalError as exc:
                self._status.state = "degraded"
                self._status.reason = f"SQLite locked/unreadable ({exc})"
                self._status.hint = "Close the browser or wait for WAL checkpoint if visits are delayed"
            except Exception as exc:
                logger.debug("live_browser poll error: %s", exc)
            finally:
                if conn is not None:
                    conn.close()
        return emitted

    def _run(self) -> None:
        while not self._stop_event.is_set():
            self.poll_once()
            self._stop_event.wait(self._poll_interval)
