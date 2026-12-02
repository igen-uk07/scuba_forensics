"""
scuba.parsers.system — System event log parser
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
from datetime import datetime, timezone
from typing import List, Optional

from scuba.models import NormalizedEvent
from scuba.utils import extract_domain, parse_utc

# Windows Event IDs of interest
_SECURITY_EVENT_IDS = {
    4688: "PROCESS_START",
    4624: "LOGIN_SUCCESS",
    4625: "LOGIN_FAIL",
}

# Sysmon Event IDs of interest
_SYSMON_EVENT_IDS = {
    1: "PROCESS_START",
    3: "NETWORK_CONNECT",
    11: "FILE_CREATE",
    13: "REGISTRY_SET",
}


class SystemParser:
    """Parse system logs from JSON artifacts, Windows .evtx, or CSV sysmon."""

    def parse(self, source_path: Optional[str] = None) -> List[NormalizedEvent]:
        if not source_path or not os.path.exists(source_path):
            return []

        _, ext = os.path.splitext(source_path)
        ext = ext.lower()

        if ext == ".evtx":
            return self._parse_evtx(source_path)

        try:
            with open(source_path, "r", encoding="utf-8", errors="replace") as fh:
                raw_text = fh.read()
        except Exception:
            return []

        stripped = raw_text.lstrip()
        if ext == ".json" or stripped.startswith("[") or stripped.startswith("{"):
            try:
                data = json.loads(raw_text)
                return self._parse_json(data)
            except json.JSONDecodeError:
                ndjson_events = self._parse_journal_ndjson(raw_text)
                if ndjson_events:
                    return ndjson_events

        if ext == ".csv":
            return self._parse_csv(raw_text)

        if ext in (".log", ".syslog") or re.match(
            r"^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})",
            stripped,
        ):
            syslog_events = self._parse_syslog(raw_text)
            if syslog_events:
                return syslog_events

        # Last resort: try JSON, NDJSON, CSV, then syslog
        try:
            data = json.loads(raw_text)
            return self._parse_json(data)
        except Exception:
            pass
        ndjson_events = self._parse_journal_ndjson(raw_text)
        if ndjson_events:
            return ndjson_events
        csv_events = self._parse_csv(raw_text)
        if csv_events:
            return csv_events
        return self._parse_syslog(raw_text)

    # ------------------------------------------------------------------
    # JSON (demo artifact)
    # ------------------------------------------------------------------

    def _parse_json(self, data) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []

        if isinstance(data, dict) and "entries" in data:
            entries = data["entries"]
        elif isinstance(data, dict) and ("__REALTIME_TIMESTAMP" in data or "MESSAGE" in data):
            return self._parse_journal_ndjson(json.dumps(data))
        elif isinstance(data, list):
            entries = data
        else:
            return events

        for entry in entries:
            ts = parse_utc(entry.get("timestamp"))
            raw_event_type = entry.get("event_type", "UNKNOWN")

            # Normalise to our EventType constants
            etype = self._normalise_event_type(raw_event_type, entry.get("event_id"))

            process = entry.get("process", "")
            parent = entry.get("parent_process", "")
            file_path = entry.get("file_path", "")
            user = entry.get("user", "")

            domain = ""
            ip = ""
            if entry.get("dst_ip"):
                ip = entry["dst_ip"]
            if entry.get("dst_host"):
                domain = entry["dst_host"]

            description = entry.get("details", f"{etype}: {process or file_path}")

            ev = NormalizedEvent(
                source="system_logs",
                event_type=etype,
                timestamp_utc=ts,
                domain=domain,
                ip=ip,
                description=description,
                raw=entry,
            )
            events.append(ev)
        return events

    def _normalise_event_type(self, raw: str, event_id=None) -> str:
        """Map raw event_type strings and Windows event IDs to our constants."""
        raw_upper = raw.upper()
        mapping = {
            "PROCESS_START": "PROCESS_START",
            "PROCESS_CREATE": "PROCESS_START",
            "PROCESS_END": "PROCESS_END",
            "FILE_CREATE": "FILE_CREATE",
            "FILE_DELETE": "FILE_DELETE",
            "REGISTRY_SET": "REGISTRY_SET",
            "LOGIN_SUCCESS": "LOGIN_SUCCESS",
            "LOGON_SUCCESS": "LOGIN_SUCCESS",
            "LOGIN_FAIL": "LOGIN_FAIL",
            "LOGON_FAIL": "LOGIN_FAIL",
            "DNS_CLIENT": "DNS_CLIENT",
            "NETWORK_CONNECT": "NETWORK_CONNECT",
        }
        for key, val in mapping.items():
            if key in raw_upper:
                return val

        # Fall back to Windows event_id
        if event_id is not None:
            try:
                eid = int(event_id)
                if eid in _SECURITY_EVENT_IDS:
                    return _SECURITY_EVENT_IDS[eid]
                if eid in _SYSMON_EVENT_IDS:
                    return _SYSMON_EVENT_IDS[eid]
            except (ValueError, TypeError):
                pass

        return raw_upper if raw_upper else "UNKNOWN"

    # ------------------------------------------------------------------
    # Windows .evtx
    # ------------------------------------------------------------------

    def _parse_evtx(self, path: str) -> List[NormalizedEvent]:
        """Parse Windows Event Log (.evtx) using the python-evtx library."""
        events: List[NormalizedEvent] = []
        try:
            import Evtx.Evtx as evtx
            import Evtx.Views as e_views
            import xml.etree.ElementTree as ET
        except ImportError:
            # python-evtx not installed — skip gracefully
            return events

        try:
            with evtx.Evtx(path) as log:
                for record in log.records():
                    try:
                        xml_str = record.xml()
                        root = ET.fromstring(xml_str)
                        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

                        sys_elem = root.find("e:System", ns)
                        if sys_elem is None:
                            continue

                        event_id_elem = sys_elem.find("e:EventID", ns)
                        event_id = int(event_id_elem.text) if event_id_elem is not None else -1

                        if event_id not in _SECURITY_EVENT_IDS and event_id not in _SYSMON_EVENT_IDS:
                            continue

                        time_created = sys_elem.find("e:TimeCreated", ns)
                        ts_str = ""
                        if time_created is not None:
                            ts_str = time_created.get("SystemTime", "")
                        ts = parse_utc(ts_str)

                        etype = _SECURITY_EVENT_IDS.get(
                            event_id, _SYSMON_EVENT_IDS.get(event_id, "UNKNOWN")
                        )

                        # Collect EventData key-value pairs
                        raw: dict = {"event_id": event_id}
                        event_data = root.find("e:EventData", ns)
                        if event_data is not None:
                            for data_elem in event_data:
                                name = data_elem.get("Name", "")
                                raw[name] = data_elem.text or ""

                        process = raw.get("NewProcessName", raw.get("Image", ""))
                        parent = raw.get("ParentProcessName", raw.get("ParentImage", ""))
                        ip = raw.get("DestinationIp", "")
                        domain = raw.get("DestinationHostname", extract_domain(ip))

                        ev = NormalizedEvent(
                            source="system_logs",
                            event_type=etype,
                            timestamp_utc=ts,
                            domain=domain,
                            ip=ip,
                            description=f"EventID {event_id}: {etype} — {process}",
                            raw=raw,
                        )
                        events.append(ev)
                    except Exception:
                        continue
        except Exception:
            pass

        return events

    # ------------------------------------------------------------------
    # CSV (Sysmon or generic)
    # ------------------------------------------------------------------

    def _parse_csv(self, text: str) -> List[NormalizedEvent]:
        events: List[NormalizedEvent] = []
        try:
            reader = csv.DictReader(io.StringIO(text))
            for row in reader:
                row = {k.strip().lower(): (v.strip() if v else "") for k, v in row.items() if k}
                ts = parse_utc(row.get("utctime") or row.get("timestamp") or row.get("time"))
                event_id_str = row.get("eventid") or row.get("event_id", "")
                try:
                    event_id = int(event_id_str)
                except ValueError:
                    event_id = -1

                raw_etype = row.get("event_type") or row.get("eventtype", "")
                etype = self._normalise_event_type(raw_etype, event_id)

                process = row.get("image") or row.get("process", "")
                ip = row.get("destinationip") or row.get("dst_ip", "")
                domain = row.get("destinationhostname") or row.get("domain", extract_domain(ip))

                ev = NormalizedEvent(
                    source="system_logs",
                    event_type=etype,
                    timestamp_utc=ts,
                    domain=domain,
                    ip=ip,
                    description=f"{etype}: {process}",
                    raw=dict(row),
                )
                events.append(ev)
        except Exception:
            pass
        return events

    # ------------------------------------------------------------------
    # Linux journalctl -o json (NDJSON) & Syslog
    # ------------------------------------------------------------------

    @staticmethod
    def _infer_linux_event_type(msg: str, proc: str = "") -> str:
        low = msg.lower()
        if any(k in low for k in ("failed password", "authentication failure", "invalid user", "failed publickey")):
            return "LOGIN_FAIL"
        if any(k in low for k in ("accepted password", "accepted publickey", "session opened")):
            return "LOGIN_SUCCESS"
        if any(k in low for k in ("command=", "started ", "exec", "spawned")) or proc in ("sudo", "systemd"):
            return "PROCESS_START"
        return "UNKNOWN"

    @staticmethod
    def _extract_ip_from_msg(msg: str) -> str:
        m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", msg)
        return m.group(0) if m else ""

    def _parse_journal_ndjson(self, text: str) -> List[NormalizedEvent]:
        """Parse `journalctl -o json` line-delimited JSON output."""
        events: List[NormalizedEvent] = []
        for line in text.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue

            ts_us = entry.get("__REALTIME_TIMESTAMP")
            ts = None
            if ts_us is not None:
                try:
                    ts = datetime.fromtimestamp(int(ts_us) / 1_000_000, tz=timezone.utc)
                except (ValueError, TypeError, OverflowError):
                    ts = None
            if ts is None:
                ts = parse_utc(entry.get("TIMESTAMP") or entry.get("timestamp"))

            msg = str(entry.get("MESSAGE", ""))
            proc = str(entry.get("_COMM") or entry.get("SYSLOG_IDENTIFIER") or "")
            etype = self._infer_linux_event_type(msg, proc)
            ip = self._extract_ip_from_msg(msg)

            events.append(
                NormalizedEvent(
                    source="system_logs",
                    event_type=etype,
                    timestamp_utc=ts,
                    ip=ip,
                    domain="",
                    description=f"[{proc}] {msg}".strip() if proc else msg,
                    raw=entry,
                )
            )
        return events

    def _parse_syslog(self, text: str) -> List[NormalizedEvent]:
        """Parse standard RFC3164 or ISO-8601 Linux syslog lines."""
        events: List[NormalizedEvent] = []
        rfc3164_re = re.compile(
            r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
        )
        iso_re = re.compile(
            r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$"
        )
        current_year = datetime.now(timezone.utc).year

        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            m_iso = iso_re.match(line)
            if m_iso:
                ts_str, host, proc, pid, msg = m_iso.groups()
                ts = parse_utc(ts_str)
            else:
                m_rfc = rfc3164_re.match(line)
                if not m_rfc:
                    continue
                ts_str, host, proc, pid, msg = m_rfc.groups()
                try:
                    dt = datetime.strptime(f"{current_year} {ts_str}", "%Y %b %d %H:%M:%S")
                    ts = dt.replace(tzinfo=timezone.utc)
                except ValueError:
                    ts = None

            etype = self._infer_linux_event_type(msg, proc)
            ip = self._extract_ip_from_msg(msg)
            events.append(
                NormalizedEvent(
                    source="system_logs",
                    event_type=etype,
                    timestamp_utc=ts,
                    ip=ip,
                    domain="",
                    description=f"[{proc}] {msg}",
                    raw={"host": host, "process": proc, "pid": pid or "", "message": msg, "source": "syslog"},
                )
            )
        return events
