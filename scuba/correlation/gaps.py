"""
scuba.correlation.gaps — Forensic gap and anomaly detection
"""

from __future__ import annotations

from datetime import timedelta
from typing import List, Optional, Set

from scuba.models import ForensicFlag, NormalizedEvent
from scuba.utils import is_suspicious_domain, levenshtein

# Known legitimate domains for typosquatting checks
_LEGIT_DOMAINS = [
    "bankofamerica.com",
    "paypal.com",
    "google.com",
    "microsoft.com",
    "amazon.com",
]

# Shell processes that are allowed to spawn cmd/powershell
_SHELL_PARENTS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "explorer.exe",
    "taskmgr.exe", "services.exe", "svchost.exe",
}

_LARGE_OUTBOUND_BYTES = 100 * 1024  # 100 KB
_TIMELINE_GAP_SECS = 5 * 60         # 5 minutes


class GapDetector:
    """Detect forensic anomalies and coverage gaps across a set of events."""

    def __init__(self, large_transfer_threshold: int = _LARGE_OUTBOUND_BYTES, exfil_threshold: Optional[int] = None):
        if exfil_threshold is not None:
            self.large_transfer_threshold = exfil_threshold
        else:
            self.large_transfer_threshold = large_transfer_threshold

    def detect(self, events: List[NormalizedEvent]) -> List[ForensicFlag]:
        """Run all detection rules and return a list of ForensicFlags."""
        flags: List[ForensicFlag] = []

        flags.extend(self._rule_dns_no_browser_visit(events))
        flags.extend(self._rule_net_no_dns_query(events))
        flags.extend(self._rule_exe_download_no_exec(events))
        flags.extend(self._rule_suspicious_process_chain(events))
        flags.extend(self._rule_large_outbound_transfer(events))
        flags.extend(self._rule_low_ttl_domain(events))
        flags.extend(self._rule_typosquatting(events))
        flags.extend(self._rule_timeline_gap(events))

        return flags

    # ------------------------------------------------------------------
    # Rule 1: DNS query with no browser visit within ±120s
    # ------------------------------------------------------------------

    def _rule_dns_no_browser_visit(
        self, events: List[NormalizedEvent]
    ) -> List[ForensicFlag]:
        flags: List[ForensicFlag] = []
        dns_events = [e for e in events if e.event_type == "DNS_QUERY" and e.domain]
        browser_events = [e for e in events if e.event_type == "URL_VISIT" and e.domain]

        for dns_ev in dns_events:
            if dns_ev.timestamp_utc is None:
                continue
            domain = dns_ev.domain
            matched = False
            for br_ev in browser_events:
                if br_ev.timestamp_utc is None:
                    continue
                if br_ev.domain != domain:
                    continue
                delta = abs(
                    (br_ev.timestamp_utc - dns_ev.timestamp_utc).total_seconds()
                )
                if delta <= 120:
                    matched = True
                    break
            if not matched:
                flags.append(
                    ForensicFlag(
                        rule="DNS_NO_BROWSER_VISIT",
                        severity="MEDIUM",
                        description=(
                            f"DNS query for '{domain}' with no matching browser visit "
                            f"within ±120s — possible non-browser malware or C2 beacon"
                        ),
                        related_events=[dns_ev],
                        timestamp_utc=dns_ev.timestamp_utc,
                        details={"domain": domain},
                    )
                )
        return flags

    # ------------------------------------------------------------------
    # Rule 2: Network connection with no prior DNS query
    # ------------------------------------------------------------------

    def _rule_net_no_dns_query(
        self, events: List[NormalizedEvent]
    ) -> List[ForensicFlag]:
        flags: List[ForensicFlag] = []
        net_events = [
            e
            for e in events
            if e.source == "network_logs" and e.domain and e.timestamp_utc
        ]
        dns_domains: Set[str] = {
            e.domain for e in events if e.event_type == "DNS_QUERY"
        }

        for net_ev in net_events:
            domain = net_ev.domain
            # Skip pure-IP connections and single-label internal hostnames (e.g. WORKSTATION-06)
            if _is_ip(domain) or "." not in domain:
                continue
            if domain not in dns_domains:
                flags.append(
                    ForensicFlag(
                        rule="NET_NO_DNS_QUERY",
                        severity="HIGH",
                        description=(
                            f"Network connection to '{domain}' with no prior DNS query "
                            f"— possible use of a hardcoded IP or DNS-over-HTTPS evasion"
                        ),
                        related_events=[net_ev],
                        timestamp_utc=net_ev.timestamp_utc,
                        details={"domain": domain, "ip": net_ev.ip},
                    )
                )
        return flags

    # ------------------------------------------------------------------
    # Rule 3: .exe file created with no PROCESS_START within 300s
    # ------------------------------------------------------------------

    def _rule_exe_download_no_exec(
        self, events: List[NormalizedEvent]
    ) -> List[ForensicFlag]:
        flags: List[ForensicFlag] = []
        file_events = [
            e
            for e in events
            if e.event_type == "FILE_CREATE"
            and e.timestamp_utc
            and _is_exe(e.raw.get("file_path", "") or e.description)
        ]
        process_events = [
            e for e in events if e.event_type == "PROCESS_START" and e.timestamp_utc
        ]

        for file_ev in file_events:
            file_path = file_ev.raw.get("file_path", "")
            exe_name = file_path.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].lower()
            matched = False
            for proc_ev in process_events:
                if proc_ev.timestamp_utc is None:
                    continue
                delta = (proc_ev.timestamp_utc - file_ev.timestamp_utc).total_seconds()
                if 0 <= delta <= 300:
                    proc_name = (
                        proc_ev.raw.get("process", "")
                        or proc_ev.raw.get("image", "")
                        or ""
                    ).lower()
                    if exe_name and (exe_name in proc_name or proc_name.endswith(exe_name)):
                        matched = True
                        break
            if not matched:
                flags.append(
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
                        details={"file_path": file_path},
                    )
                )
        return flags

    # ------------------------------------------------------------------
    # Rule 4: cmd.exe / powershell.exe spawned by non-shell parent
    # ------------------------------------------------------------------

    def _rule_suspicious_process_chain(
        self, events: List[NormalizedEvent]
    ) -> List[ForensicFlag]:
        flags: List[ForensicFlag] = []
        for ev in events:
            if ev.event_type != "PROCESS_START":
                continue
            process = (
                ev.raw.get("process", "") or ev.raw.get("image", "") or ""
            ).lower()
            parent = (
                ev.raw.get("parent_process", "")
                or ev.raw.get("parent_image", "")
                or ""
            ).lower()

            is_shell = process.endswith("cmd.exe") or process.endswith("powershell.exe") or process.endswith("pwsh.exe")
            if not is_shell:
                continue

            parent_name = parent.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
            if parent_name and parent_name not in _SHELL_PARENTS:
                flags.append(
                    ForensicFlag(
                        rule="SUSPICIOUS_PROCESS_CHAIN",
                        severity="HIGH",
                        description=(
                            f"Shell '{process}' spawned by unexpected parent "
                            f"'{parent_name}' — possible code execution via "
                            f"office macro, exploit, or LOLBin"
                        ),
                        related_events=[ev],
                        timestamp_utc=ev.timestamp_utc,
                        details={"process": process, "parent": parent},
                    )
                )
        return flags

    # ------------------------------------------------------------------
    # Rule 5: Large outbound transfer (> 100 KB)
    # ------------------------------------------------------------------

    def _rule_large_outbound_transfer(
        self, events: List[NormalizedEvent]
    ) -> List[ForensicFlag]:
        flags: List[ForensicFlag] = []
        for ev in events:
            if ev.bytes_sent > self.large_transfer_threshold:
                severity = "CRITICAL" if ev.bytes_sent > 10 * 1024 * 1024 else "HIGH"
                flags.append(
                    ForensicFlag(
                        rule="LARGE_OUTBOUND_TRANSFER",
                        severity=severity,
                        description=(
                            f"Large outbound transfer of {ev.bytes_sent:,} bytes "
                            f"to {ev.domain or ev.ip} — possible data exfiltration"
                        ),
                        related_events=[ev],
                        timestamp_utc=ev.timestamp_utc,
                        details={
                            "bytes_sent": ev.bytes_sent,
                            "destination": ev.domain or ev.ip,
                        },
                    )
                )
        return flags

    # ------------------------------------------------------------------
    # Rule 6: Low-TTL DNS query (fast-flux / C2)
    # ------------------------------------------------------------------

    def _rule_low_ttl_domain(
        self, events: List[NormalizedEvent]
    ) -> List[ForensicFlag]:
        flags: List[ForensicFlag] = []
        for ev in events:
            if ev.event_type != "DNS_QUERY":
                continue
            ttl = ev.raw.get("ttl")
            if ttl is None:
                continue
            try:
                ttl_int = int(ttl)
            except (ValueError, TypeError):
                continue
            if ttl_int < 60:
                flags.append(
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
        return flags

    # ------------------------------------------------------------------
    # Rule 7: Typosquatting (Levenshtein ≤ 2 from known legitimate domains)
    # ------------------------------------------------------------------

    def _rule_typosquatting(
        self, events: List[NormalizedEvent]
    ) -> List[ForensicFlag]:
        flags: List[ForensicFlag] = []
        seen_domains: Set[str] = set()

        all_domains = [
            e.domain for e in events if e.domain and e.domain not in seen_domains
        ]
        # Deduplicate
        unique_domains: List[str] = []
        for d in all_domains:
            if d not in seen_domains:
                seen_domains.add(d)
                unique_domains.append(d)

        for domain in unique_domains:
            parts = domain.split(".")
            if len(parts) < 2:
                continue
            reg = ".".join(parts[-2:])

            for legit in _LEGIT_DOMAINS:
                dist = levenshtein(reg, legit)
                if 0 < dist <= 2:
                    # Find the first event with this domain
                    related = [e for e in events if e.domain == domain]
                    flags.append(
                        ForensicFlag(
                            rule="TYPOSQUATTING",
                            severity="HIGH",
                            description=(
                                f"Domain '{domain}' is Levenshtein distance {dist} "
                                f"from legitimate '{legit}' — possible typosquatting"
                            ),
                            related_events=related[:3],
                            timestamp_utc=related[0].timestamp_utc if related else None,
                            details={
                                "domain": domain,
                                "closest_legit": legit,
                                "levenshtein_distance": dist,
                            },
                        )
                    )
                    break  # Only flag once per suspicious domain

        return flags

    # ------------------------------------------------------------------
    # Rule 8: Timeline gap > 5 minutes in the main event chain
    # ------------------------------------------------------------------

    def _rule_timeline_gap(
        self, events: List[NormalizedEvent]
    ) -> List[ForensicFlag]:
        flags: List[ForensicFlag] = []
        timed = sorted(
            [e for e in events if e.timestamp_utc is not None],
            key=lambda e: e.timestamp_utc,
        )
        if len(timed) < 2:
            return flags

        for i in range(1, len(timed)):
            prev, curr = timed[i - 1], timed[i]
            gap = (curr.timestamp_utc - prev.timestamp_utc).total_seconds()
            if gap > _TIMELINE_GAP_SECS:
                flags.append(
                    ForensicFlag(
                        rule="TIMELINE_GAP",
                        severity="MEDIUM",
                        description=(
                            f"Timeline gap of {gap / 60:.1f} minutes between events "
                            f"at {prev.timestamp_utc.isoformat()} and "
                            f"{curr.timestamp_utc.isoformat()} — "
                            f"possible log deletion or evasion"
                        ),
                        related_events=[prev, curr],
                        timestamp_utc=curr.timestamp_utc,
                        details={
                            "gap_seconds": gap,
                            "before": prev.timestamp_utc.isoformat(),
                            "after": curr.timestamp_utc.isoformat(),
                        },
                    )
                )
        return flags


# ------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------

def _is_ip(s: str) -> bool:
    """Return True if *s* looks like an IPv4 or IPv6 address."""
    import re
    ipv4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    return bool(ipv4.match(s or "")) or (":" in (s or ""))


def _is_exe(path: str) -> bool:
    """Return True if *path* refers to an executable file."""
    return path.lower().endswith((".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js"))
