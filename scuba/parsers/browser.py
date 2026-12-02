"""
scuba.parsers.browser — Chrome browser history parser
"""

from __future__ import annotations

import glob
import json
import os
import platform
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from scuba.models import NormalizedEvent
from scuba.utils import extract_domain, parse_utc


_CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
_MAC_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)


def _chrome_time_to_utc(chrome_time: int) -> Optional[datetime]:
    """Convert a Chrome/WebKit microsecond timestamp to UTC datetime."""
    try:
        return _CHROME_EPOCH + timedelta(microseconds=int(chrome_time))
    except (TypeError, OverflowError, OSError):
        return None


def _safari_time_to_utc(safari_time: float) -> Optional[datetime]:
    """Convert a Safari CoreData/Cocoa timestamp (seconds since 2001-01-01) to UTC."""
    try:
        return _MAC_EPOCH + timedelta(seconds=float(safari_time))
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _firefox_time_to_utc(firefox_time: int) -> Optional[datetime]:
    """Convert a Firefox PRTime (microseconds since Unix epoch) to UTC datetime."""
    try:
        return datetime.fromtimestamp(int(firefox_time) / 1_000_000, tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _find_all_browser_histories() -> List[str]:
    """Return all existing browser history SQLite paths across Windows, Linux, and macOS."""
    sys_name = platform.system()
    candidates: List[str] = []

    if sys_name == "Windows":
        local_app = os.environ.get("LOCALAPPDATA", "")
        appdata = os.environ.get("APPDATA", "")
        if local_app:
            for rel in (
                os.path.join("Google", "Chrome", "User Data"),
                os.path.join("BraveSoftware", "Brave-Browser", "User Data"),
                os.path.join("Microsoft", "Edge", "User Data"),
                os.path.join("Vivaldi", "User Data"),
            ):
                base = os.path.join(local_app, rel)
                candidates.append(os.path.join(base, "Default", "History"))
                candidates.extend(sorted(glob.glob(os.path.join(base, "Profile *", "History"))))
        if appdata:
            candidates.extend(sorted(glob.glob(os.path.join(appdata, "Mozilla", "Firefox", "Profiles", "*", "places.sqlite"))))
            candidates.append(os.path.join(appdata, "Opera Software", "Opera Stable", "History"))
    elif sys_name == "Linux":
        chromium_roots = [
            "~/.config/google-chrome",
            "~/.config/chromium",
            "~/.config/BraveSoftware/Brave-Browser",
            "~/.config/microsoft-edge",
            "~/.config/vivaldi",
            "~/.var/app/com.google.Chrome/config/google-chrome",
            "~/.var/app/org.chromium.Chromium/config/chromium",
            "~/.var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser",
            "~/.var/app/com.microsoft.Edge/config/microsoft-edge",
            "~/snap/chromium/common/chromium",
            "~/snap/brave/current/.config/BraveSoftware/Brave-Browser",
        ]
        for root in chromium_roots:
            exp = os.path.expanduser(root)
            candidates.append(os.path.join(exp, "Default", "History"))
            candidates.extend(sorted(glob.glob(os.path.join(exp, "Profile *", "History"))))
        candidates.append(os.path.expanduser("~/.config/opera/History"))
        for ff_glob in (
            "~/.mozilla/firefox/*/places.sqlite",
            "~/.var/app/org.mozilla.firefox/.mozilla/firefox/*/places.sqlite",
            "~/snap/firefox/common/.mozilla/firefox/*/places.sqlite",
        ):
            candidates.extend(sorted(glob.glob(os.path.expanduser(ff_glob))))
    elif sys_name == "Darwin":
        mac_roots = [
            "~/Library/Application Support/Google/Chrome",
            "~/Library/Application Support/Chromium",
            "~/Library/Application Support/BraveSoftware/Brave-Browser",
            "~/Library/Application Support/Microsoft Edge",
            "~/Library/Application Support/Vivaldi",
        ]
        for root in mac_roots:
            exp = os.path.expanduser(root)
            candidates.append(os.path.join(exp, "Default", "History"))
            candidates.extend(sorted(glob.glob(os.path.join(exp, "Profile *", "History"))))
        candidates.append(os.path.expanduser("~/Library/Application Support/com.operasoftware.Opera/History"))
        candidates.append(os.path.expanduser("~/Library/Safari/History.db"))
        candidates.extend(sorted(glob.glob(os.path.expanduser("~/Library/Application Support/Firefox/Profiles/*/places.sqlite"))))

    seen = set()
    existing: List[str] = []
    for p in candidates:
        if p not in seen and os.path.isfile(p):
            seen.add(p)
            existing.append(p)
    return existing


def _find_available_browser_history() -> Optional[str]:
    """Search for real installed browser history databases (Chrome, Brave, Edge, Firefox, Safari)."""
    found = _find_all_browser_histories()
    return found[0] if found else None


def _default_chrome_path() -> Optional[str]:
    """Return the default browser History SQLite path for the current OS."""
    found = _find_available_browser_history()
    if found:
        return found
    sys_name = platform.system()
    if sys_name == "Windows":
        local_app = os.environ.get("LOCALAPPDATA", "")
        return os.path.join(local_app, "Google", "Chrome", "User Data", "Default", "History")
    elif sys_name == "Linux":
        return os.path.expanduser("~/.config/google-chrome/Default/History")
    elif sys_name == "Darwin":
        return os.path.expanduser(
            "~/Library/Application Support/Google/Chrome/Default/History"
        )
    return None


class ChromeParser:
    """Parse Chrome browser history from an SQLite DB or a JSON artifact."""

    def parse(self, source_path: Optional[str] = None) -> List[NormalizedEvent]:
        """Parse browser history.

        Parameters
        ----------
        source_path : str or None
            Path to a Chrome History SQLite file, a JSON artifact, or None to
            auto-detect the system Chrome profile.
        """
        if source_path is None:
            source_path = _default_chrome_path()

        if source_path is None or not os.path.exists(source_path):
            return []

        _, ext = os.path.splitext(source_path)
        if ext.lower() == ".json":
            return self._parse_json(source_path)

        # Assume SQLite (Chrome History DB)
        return self._parse_sqlite(source_path)

    # ------------------------------------------------------------------
    # JSON artifact
    # ------------------------------------------------------------------

    def _parse_json(self, path: str) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            return events

        # Support both a list at the top level and a dict with 'entries'
        if isinstance(data, list):
            entries = data
        elif isinstance(data, dict):
            entries = data.get("entries", [])
        else:
            return events

        for entry in entries:
            ts = parse_utc(entry.get("timestamp") or entry.get("visit_time"))
            url = entry.get("url", "")
            domain = extract_domain(url)
            ev = NormalizedEvent(
                source="browser_history",
                event_type="URL_VISIT",
                timestamp_utc=ts,
                url=url,
                domain=domain,
                description=entry.get("title", url),
                raw=entry,
            )
            events.append(ev)
        return events

    # ------------------------------------------------------------------
    # SQLite (live Chrome database)
    # ------------------------------------------------------------------

    def _parse_sqlite(self, path: str) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        # Chrome may have the DB locked — work from a temp copy
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".db")
        os.close(tmp_fd)
        try:
            shutil.copy2(path, tmp_path)
            conn = sqlite3.connect(f"file:{tmp_path}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()

            cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = {r[0] for r in cur.fetchall()}

            if "history_items" in tables and "history_visits" in tables:
                browser_kind = "safari"
                query = """
                    SELECT
                        i.id,
                        i.url,
                        v.title,
                        i.visit_count,
                        v.visit_time,
                        0 AS transition
                    FROM history_items i
                    JOIN history_visits v ON i.id = v.history_item
                    ORDER BY v.visit_time ASC
                """
            elif "moz_places" in tables and "moz_historyvisits" in tables:
                browser_kind = "firefox"
                query = """
                    SELECT
                        p.id,
                        p.url,
                        p.title,
                        p.visit_count,
                        h.visit_date AS visit_time,
                        h.visit_type AS transition
                    FROM moz_places p
                    JOIN moz_historyvisits h ON p.id = h.place_id
                    ORDER BY h.visit_date ASC
                """
            else:
                browser_kind = "chromium"
                query = """
                    SELECT
                        u.id,
                        u.url,
                        u.title,
                        u.visit_count,
                        u.typed_count,
                        v.visit_time,
                        v.transition
                    FROM urls u
                    JOIN visits v ON u.id = v.url
                    ORDER BY v.visit_time ASC
                """

            try:
                cur.execute(query)
                rows = cur.fetchall()
            except sqlite3.OperationalError:
                rows = []

            for row in rows:
                if browser_kind == "firefox":
                    ts = _firefox_time_to_utc(row["visit_time"])
                elif browser_kind == "safari":
                    ts = _safari_time_to_utc(row["visit_time"])
                else:
                    ts = _chrome_time_to_utc(row["visit_time"])
                url = row["url"] or ""
                domain = extract_domain(url)
                raw = {
                    "id": row["id"],
                    "url": url,
                    "title": row["title"],
                    "visit_count": row["visit_count"],
                    "typed_count": row["typed_count"] if browser_kind == "chromium" else 0,
                    "visit_time": row["visit_time"],
                    "transition": row["transition"],
                    "browser": browser_kind,
                }
                ev = NormalizedEvent(
                    source="browser_history",
                    event_type="URL_VISIT",
                    timestamp_utc=ts,
                    url=url,
                    domain=domain,
                    description=row["title"] or url,
                    raw=raw,
                )
                events.append(ev)

            if browser_kind == "chromium" and "downloads" in tables:
                events.extend(self._parse_chrome_downloads(cur, tables))

            conn.close()
        except Exception:
            pass
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

        return events

    def _parse_chrome_downloads(
        self, cur: sqlite3.Cursor, tables: set
    ) -> List[NormalizedEvent]:
        """Extract browser downloads from Chrome's `downloads` table."""
        events: List[NormalizedEvent] = []
        has_chains = "downloads_url_chains" in tables
        try:
            if has_chains:
                cur.execute(
                    """
                    SELECT
                        d.id,
                        d.target_path,
                        d.start_time,
                        d.received_bytes,
                        d.total_bytes,
                        d.tab_url,
                        d.mime_type,
                        (SELECT url FROM downloads_url_chains c
                         WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1) AS dl_url
                    FROM downloads d
                    ORDER BY d.start_time ASC
                    """
                )
            else:
                cur.execute(
                    """
                    SELECT
                        id,
                        target_path,
                        start_time,
                        received_bytes,
                        total_bytes,
                        tab_url,
                        mime_type,
                        tab_url AS dl_url
                    FROM downloads
                    ORDER BY start_time ASC
                    """
                )
            rows = cur.fetchall()
        except sqlite3.OperationalError:
            return events

        for row in rows:
            ts = _chrome_time_to_utc(row["start_time"])
            target_path = row["target_path"] or ""
            dl_url = row["dl_url"] or row["tab_url"] or ""
            domain = extract_domain(dl_url)
            filename = os.path.basename(target_path.replace("\\", "/")) or target_path
            events.append(
                NormalizedEvent(
                    source="browser_history",
                    event_type="FILE_CREATE",
                    timestamp_utc=ts,
                    url=dl_url,
                    domain=domain,
                    bytes_recv=int(row["received_bytes"] or 0),
                    description=f"Browser download: {filename}",
                    raw={
                        "id": row["id"],
                        "file_path": target_path,
                        "url": dl_url,
                        "tab_url": row["tab_url"] or "",
                        "mime_type": row["mime_type"] or "",
                        "received_bytes": int(row["received_bytes"] or 0),
                        "total_bytes": int(row["total_bytes"] or 0),
                        "browser": "chromium_download",
                    },
                )
            )
        return events
