"""
scuba.correlation.streaming_gaps — Incremental & deferred forensic gap detection.
"""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional, Set, Tuple

from scuba.config import ScubaConfig, load_config
from scuba.correlation.gaps import _SHELL_PARENTS, _is_exe, _is_ip
from scuba.models import ForensicFlag, NormalizedEvent
from scuba.utils import levenshtein


class StreamingGapDetector:
    """Incremental gap detector supporting immediate rules and time-deferred rules."""

    def __init__(
        self,
        exfil_threshold: Optional[int] = None,
        timeline_gap_secs: Optional[int] = None,
        config: Optional[ScubaConfig] = None,
    ) -> None:
        self._cfg = config or load_config()
        self.exfil_threshold = exfil_threshold if exfil_threshold is not None else self._cfg.exfil_threshold
        self.timeline_gap_secs = timeline_gap_secs if timeline_gap_secs is not None else self._cfg.timeline_gap_secs

        self._seen_dns_domains: Set[str] = set()
        self._seen_browser_visits: Dict[str, List[datetime]] = {}
        self._seen_typosquat_domains: Set[str] = set()
        self._last_timed_event: Optional[NormalizedEvent] = None

        # Deferred queues: (event, grace_deadline_secs)
        self._pending_dns: List[NormalizedEvent] = []
        self._pending_exe: List[NormalizedEvent] = []
        self._recent_procs: List[Tuple[str, datetime]] = []

        self.flags: List[ForensicFlag] = []

    def on_event(self, ev: NormalizedEvent) -> List[ForensicFlag]:
        """Process a single event and return any immediately triggered ForensicFlags."""
        new_flags: List[ForensicFlag] = []

        # Track timeline gaps
        if ev.timestamp_utc is not None:
            if self._last_timed_event is not None and self._last_timed_event.timestamp_utc is not None:
                gap = (ev.timestamp_utc - self._last_timed_event.timestamp_utc).total_seconds()
                if gap > self.timeline_gap_secs:
                    new_flags.append(
                        ForensicFlag(
                            rule="TIMELINE_GAP",
                            severity="MEDIUM",
                            description=(
                                f"Timeline gap of {gap / 60:.1f} minutes between events "
                                f"at {self._last_timed_event.timestamp_utc.isoformat()} and "
                                f"{ev.timestamp_utc.isoformat()} — possible log deletion or evasion"
                            ),
                            related_events=[self._last_timed_event, ev],
                            timestamp_utc=ev.timestamp_utc,
                            details={"gap_seconds": gap},
                        )
                    )
            self._last_timed_event = ev

        # Track DNS & cancel/queue deferred DNS_NO_BROWSER_VISIT
        if ev.event_type == "DNS_QUERY" and ev.domain:
            self._seen_dns_domains.add(ev.domain)
            ttl = ev.raw.get("ttl")
            if ttl is not None:
                try:
                    ttl_int = int(ttl)
                    if ttl_int < 60:
                        new_flags.append(
                            ForensicFlag(
                                rule="LOW_TTL_DOMAIN",
                                severity="MEDIUM",
                                description=(
                                    f"DNS query for '{ev.domain}' has very low TTL "
                                    f"({ttl_int}s < 60s) — fast-flux or C2 infrastructure"
                                ),
                                related_events=[ev],
                                timestamp_utc=ev.timestamp_utc,
                                details={"domain": ev.domain, "ttl": ttl_int},
                            )
                        )
                except (ValueError, TypeError):
                    pass

            if ev.timestamp_utc is not None:
                # Check if browser already visited within 120s
                visits = self._seen_browser_visits.get(ev.domain, [])
                if not any(abs((vt - ev.timestamp_utc).total_seconds()) <= 120 for vt in visits):
                    self._pending_dns.append(ev)

        if ev.event_type == "URL_VISIT" and ev.domain and ev.timestamp_utc is not None:
            self._seen_browser_visits.setdefault(ev.domain, []).append(ev.timestamp_utc)
            # Cancel any pending DNS_NO_BROWSER_VISIT for this domain within 120s
            self._pending_dns = [
                d for d in self._pending_dns
                if not (
                    d.domain == ev.domain
                    and d.timestamp_utc is not None
                    and abs((ev.timestamp_utc - d.timestamp_utc).total_seconds()) <= 120
                )
            ]

        # NET_NO_DNS_QUERY
        if ev.source == "network_logs" and ev.domain and ev.timestamp_utc is not None:
            if not _is_ip(ev.domain) and "." in ev.domain and ev.domain not in self._seen_dns_domains:
                new_flags.append(
                    ForensicFlag(
                        rule="NET_NO_DNS_QUERY",
                        severity="HIGH",
                        description=(
                            f"Network connection to '{ev.domain}' with no prior DNS query "
                            f"— possible use of a hardcoded IP or DNS-over-HTTPS evasion"
                        ),
                        related_events=[ev],
                        timestamp_utc=ev.timestamp_utc,
                        details={"domain": ev.domain, "ip": ev.ip},
                    )
                )

        # EXE_DOWNLOAD_NO_EXEC (deferred 300s)
        if ev.event_type == "FILE_CREATE" and ev.timestamp_utc is not None:
            fpath = str(ev.raw.get("file_path", "") or ev.description)
            if _is_exe(fpath):
                self._pending_exe.append(ev)

        if ev.event_type == "PROCESS_START" and ev.timestamp_utc is not None:
            proc_full = str(ev.raw.get("process", "") or ev.raw.get("image", "") or "").lower()
            self._recent_procs.append((proc_full, ev.timestamp_utc))
            # Cancel pending exe download if executed within 300s
            remaining = []
            for fev in self._pending_exe:
                fpath = str(fev.raw.get("file_path", ""))
                exe_name = fpath.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
                delta = (ev.timestamp_utc - fev.timestamp_utc).total_seconds() if fev.timestamp_utc else -1
                if exe_name and 0 <= delta <= 300 and (exe_name in proc_full or proc_full.endswith(exe_name)):
                    continue
                remaining.append(fev)
            self._pending_exe = remaining

            # SUSPICIOUS_PROCESS_CHAIN
            parent = str(ev.raw.get("parent_process", "") or ev.raw.get("parent_image", "") or "").lower()
            is_shell = proc_full.endswith(("cmd.exe", "powershell.exe", "pwsh.exe"))
            parent_name = parent.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
            if is_shell and parent_name and parent_name not in _SHELL_PARENTS:
                new_flags.append(
                    ForensicFlag(
                        rule="SUSPICIOUS_PROCESS_CHAIN",
                        severity="HIGH",
                        description=(
                            f"Shell '{proc_full}' spawned by unexpected parent "
                            f"'{parent_name}' — possible code execution via office macro, exploit, or LOLBin"
                        ),
                        related_events=[ev],
                        timestamp_utc=ev.timestamp_utc,
                        details={"process": proc_full, "parent": parent},
                    )
                )

        # LARGE_OUTBOUND_TRANSFER
        if ev.bytes_sent > self.exfil_threshold:
            sev = "CRITICAL" if ev.bytes_sent > 10 * 1024 * 1024 else "HIGH"
            new_flags.append(
                ForensicFlag(
                    rule="LARGE_OUTBOUND_TRANSFER",
                    severity=sev,
                    description=(
                        f"Large outbound transfer of {ev.bytes_sent:,} bytes "
                        f"to {ev.domain or ev.ip} — possible data exfiltration"
                    ),
                    related_events=[ev],
                    timestamp_utc=ev.timestamp_utc,
                    details={"bytes_sent": ev.bytes_sent, "destination": ev.domain or ev.ip},
                )
            )

        # TYPOSQUATTING
        if ev.domain and ev.domain not in self._seen_typosquat_domains:
            parts = ev.domain.split(".")
            if len(parts) >= 2:
                reg = ".".join(parts[-2:])
                for legit in self._cfg.protected_domains:
                    dist = levenshtein(reg, legit)
                    if 0 < dist <= 2:
                        self._seen_typosquat_domains.add(ev.domain)
                        new_flags.append(
                            ForensicFlag(
                                rule="TYPOSQUATTING",
                                severity="HIGH",
                                description=(
                                    f"Domain '{ev.domain}' is Levenshtein distance {dist} "
                                    f"from legitimate '{legit}' — possible typosquatting"
                                ),
                                related_events=[ev],
                                timestamp_utc=ev.timestamp_utc,
                                details={"domain": ev.domain, "closest_legit": legit, "levenshtein_distance": dist},
                            )
                        )
                        break

        self.flags.extend(new_flags)
        return new_flags

    def tick(self, now: datetime) -> List[ForensicFlag]:
        """Evaluate deferred rules whose grace period has expired by *now*."""
        expired_flags: List[ForensicFlag] = []

        still_pending_dns: List[NormalizedEvent] = []
        for dns_ev in self._pending_dns:
            if dns_ev.timestamp_utc is None:
                continue
            if (now - dns_ev.timestamp_utc).total_seconds() >= 120:
                expired_flags.append(
                    ForensicFlag(
                        rule="DNS_NO_BROWSER_VISIT",
                        severity="MEDIUM",
                        description=(
                            f"DNS query for '{dns_ev.domain}' with no matching browser visit "
                            f"within ±120s — possible non-browser malware or C2 beacon"
                        ),
                        related_events=[dns_ev],
                        timestamp_utc=dns_ev.timestamp_utc,
                        details={"domain": dns_ev.domain},
                    )
                )
            else:
                still_pending_dns.append(dns_ev)
        self._pending_dns = still_pending_dns

        still_pending_exe: List[NormalizedEvent] = []
        for file_ev in self._pending_exe:
            if file_ev.timestamp_utc is None:
                continue
            if (now - file_ev.timestamp_utc).total_seconds() >= 300:
                fpath = str(file_ev.raw.get("file_path", ""))
                exe_name = fpath.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
                expired_flags.append(
                    ForensicFlag(
                        rule="EXE_DOWNLOAD_NO_EXEC",
                        severity="HIGH",
                        description=(
                            f"Executable '{exe_name}' written to disk with no "
                            f"corresponding process launch within 300s — "
                            f"possible staged malware or deferred execution"
                        ),
                        related_events=[file_ev],
                        timestamp_utc=file_ev.timestamp_utc,
                        details={"file_path": fpath},
                    )
                )
            else:
                still_pending_exe.append(file_ev)
        self._pending_exe = still_pending_exe

        self.flags.extend(expired_flags)
        return expired_flags

    def flush(self) -> List[ForensicFlag]:
        """Force-evaluate all remaining deferred rules (end of stream)."""
        from datetime import timedelta

        far_future = datetime(9999, 1, 1, tzinfo=self._last_timed_event.timestamp_utc.tzinfo) if (
            self._last_timed_event and self._last_timed_event.timestamp_utc
        ) else datetime.max.replace(tzinfo=None)
        if far_future.tzinfo is None:
            from datetime import timezone
            far_future = datetime(9999, 1, 1, tzinfo=timezone.utc)
        return self.tick(far_future)
