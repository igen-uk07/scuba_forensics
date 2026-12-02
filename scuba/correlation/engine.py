"""
scuba.correlation.engine — Multi-source event correlation engine
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

from scuba.models import CorrelatedCluster, ForensicFlag, NormalizedEvent
from scuba.utils import is_suspicious_domain, url_base


def _strip_query(url: str) -> str:
    """Return the URL with query params and fragment stripped."""
    if not url:
        return ""
    return url_base(url)


def _safe_seconds(a: NormalizedEvent, b: NormalizedEvent) -> Optional[float]:
    """Return |b.timestamp - a.timestamp| in seconds, or None if either is missing."""
    if a.timestamp_utc is None or b.timestamp_utc is None:
        return None
    return abs((b.timestamp_utc - a.timestamp_utc).total_seconds())


class CorrelationEngine:
    """Correlate forensic events across sources by domain, IP, and URL."""

    def __init__(self, window_secs: int = 60, min_sources: int = 2):
        self.window_secs = window_secs
        self.min_sources = min_sources

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def correlate(self, events: List[NormalizedEvent]) -> List[CorrelatedCluster]:
        """Correlate events into clusters.

        Strategy
        --------
        1. Build an inverted index mapping pivot keys (domain / IP / url_base)
           to events.
        2. For each pivot key, apply a sliding-window grouper to collect events
           within *window_secs* of each other.
        3. Score each raw cluster by source diversity, time proximity, base
           weight, and suspicious-domain bonus.
        4. Detect redirect chains separately.
        5. Deduplicate overlapping clusters (keep highest confidence).
        """
        if not events:
            return []

        # Sort all events chronologically
        sorted_events = sorted(
            [e for e in events if e.timestamp_utc is not None],
            key=lambda e: e.timestamp_utc,
        )

        inverted: Dict[Tuple[str, str], List[NormalizedEvent]] = defaultdict(list)

        for ev in sorted_events:
            keys: Set[Tuple[str, str]] = set()
            if ev.domain:
                keys.add(("domain", ev.domain))
            if ev.ip and ev.ip not in ("", "0.0.0.0"):
                keys.add(("ip", ev.ip))
            if ev.url:
                ub = _strip_query(ev.url)
                if ub:
                    keys.add(("url_base", ub))

            for key in keys:
                inverted[key].append(ev)

        raw_clusters: List[CorrelatedCluster] = []

        for pivot_key, pivot_events in inverted.items():
            # Only cluster if more than one event maps to this key
            if len(pivot_events) < 2:
                continue
            groups = self._sliding_window_group(pivot_events)
            for group in groups:
                sources = {e.source for e in group}
                if len(sources) < self.min_sources:
                    continue
                cluster = self._build_cluster(group, f"{pivot_key[0]}:{pivot_key[1]}")
                if cluster.confidence > 0:
                    raw_clusters.append(cluster)

        # Redirect chains (single-source but meaningful)
        redirect_clusters = self._detect_redirect_chains(sorted_events)
        raw_clusters.extend(redirect_clusters)

        # Deduplicate
        final = self._deduplicate(raw_clusters)
        final.sort(key=lambda c: c.confidence, reverse=True)
        return final

    def build_attack_chain(
        self,
        clusters: List[CorrelatedCluster],
        flags: Optional[List[ForensicFlag]] = None,
    ) -> List[NormalizedEvent]:
        """Return the highest-confidence linear chain of attack-relevant events.

        Filters clusters to those exhibiting suspicious indicators, redirect
        chains, large outbound transfers, or forensic flags (excluding generic
        TIMELINE_GAP), so benign background browsing is not reported as part
        of the attack chain.
        """
        flagged_ids: Set[str] = set()
        if flags:
            for fl in flags:
                if getattr(fl, "rule", "") == "TIMELINE_GAP":
                    continue
                for rel in getattr(fl, "related_events", []) or []:
                    if getattr(rel, "event_id", None):
                        flagged_ids.add(rel.event_id)

        def _is_attack_cluster(cluster: CorrelatedCluster) -> bool:
            if cluster.is_redirect_chain:
                return True
            for ev in cluster.events:
                if ev.event_id in flagged_ids:
                    return True
                if ev.domain and is_suspicious_domain(ev.domain):
                    return True
                if ev.bytes_sent > 100_000:
                    return True
            return False

        attack_clusters = [c for c in clusters if _is_attack_cluster(c)]
        seen_ids: Set[str] = set()
        chain: List[NormalizedEvent] = []

        sorted_clusters = sorted(attack_clusters, key=lambda c: c.confidence, reverse=True)
        for cluster in sorted_clusters:
            for ev in cluster.events:
                if ev.event_id not in seen_ids:
                    chain.append(ev)
                    seen_ids.add(ev.event_id)

        chain.sort(
            key=lambda e: (
                e.timestamp_utc is None,
                e.timestamp_utc or datetime.max.replace(tzinfo=timezone.utc),
            )
        )
        return chain

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _sliding_window_group(
        self, events: List[NormalizedEvent]
    ) -> List[List[NormalizedEvent]]:
        """Group a sorted list of events using a sliding window."""
        if not events:
            return []

        groups: List[List[NormalizedEvent]] = []
        current_group = [events[0]]

        for ev in events[1:]:
            if ev.timestamp_utc is None:
                continue
            anchor = current_group[0]
            if anchor.timestamp_utc is None:
                current_group = [ev]
                continue
            delta = (ev.timestamp_utc - anchor.timestamp_utc).total_seconds()
            if abs(delta) <= self.window_secs:
                current_group.append(ev)
            else:
                if len(current_group) >= 2:
                    groups.append(current_group)
                current_group = [ev]

        if len(current_group) >= 2:
            groups.append(current_group)

        return groups

    def _build_cluster(
        self, events: List[NormalizedEvent], pivot_key: str
    ) -> CorrelatedCluster:
        """Build a scored CorrelatedCluster from a list of events."""
        sources = list({e.source for e in events})
        timestamps = [e.timestamp_utc for e in events if e.timestamp_utc]
        start = min(timestamps) if timestamps else None
        end = max(timestamps) if timestamps else None

        confidence = self._score(events, pivot_key)

        return CorrelatedCluster(
            events=events,
            confidence=confidence,
            pivot_key=pivot_key,
            source_types=sources,
            start_time=start,
            end_time=end,
            description=self._describe(events, pivot_key),
        )

    def _score(self, events: List[NormalizedEvent], pivot_key: str) -> float:
        """Compute a 0–1 confidence score."""
        # Source diversity (40%) — more distinct sources = higher score
        all_sources = {"browser_history", "dns_logs", "network_logs", "system_logs"}
        event_sources = {e.source for e in events}
        source_diversity = len(event_sources) / len(all_sources)  # 0–1

        # Time proximity (35%) — tighter window = higher score
        timestamps = sorted(
            e.timestamp_utc for e in events if e.timestamp_utc is not None
        )
        if len(timestamps) >= 2:
            span = (timestamps[-1] - timestamps[0]).total_seconds()
            time_proximity = max(0.0, 1.0 - span / (self.window_secs * 2))
        else:
            time_proximity = 0.5

        # Base weight (25%) — number of events (capped)
        base_weight = min(1.0, len(events) / 10.0)

        # Suspicious domain bonus (15%)
        domain = ""
        if pivot_key.startswith("domain:"):
            domain = pivot_key[len("domain:"):]
        elif pivot_key.startswith("url_base:"):
            from scuba.utils import extract_domain
            domain = extract_domain(pivot_key[len("url_base:"):])
        susp_bonus = 0.15 if (domain and is_suspicious_domain(domain)) else 0.0

        score = (
            0.40 * source_diversity
            + 0.35 * time_proximity
            + 0.25 * base_weight
            + susp_bonus
        )
        return min(1.0, score)

    def _describe(self, events: List[NormalizedEvent], pivot_key: str) -> str:
        sources = {e.source for e in events}
        return (
            f"Correlated {len(events)} events across {len(sources)} source(s) "
            f"on pivot '{pivot_key}'"
        )

    def _detect_redirect_chains(
        self, sorted_events: List[NormalizedEvent]
    ) -> List[CorrelatedCluster]:
        """Detect browser redirect chains (referrer of B matches URL of A within 30s)."""
        clusters: List[CorrelatedCluster] = []
        browser_events = [
            e for e in sorted_events if e.source == "browser_history" and e.url
        ]

        # Build URL → event map (take the latest event for a given URL)
        url_to_event: Dict[str, NormalizedEvent] = {}
        for ev in browser_events:
            url_to_event[ev.url] = ev

        visited: Set[str] = set()
        for ev in browser_events:
            referrer = ev.raw.get("referrer") or ev.raw.get("from_url", "")
            if not referrer or referrer == ev.url:
                continue
            parent = url_to_event.get(referrer)
            if parent is None:
                continue
            if _safe_seconds(parent, ev) is None:
                continue
            if _safe_seconds(parent, ev) > 30:
                continue
            key = f"{parent.event_id}→{ev.event_id}"
            if key in visited:
                continue
            visited.add(key)

            chain_events = [parent, ev]
            confidence = self._score(chain_events, f"redirect:{_strip_query(ev.url)}")
            start = parent.timestamp_utc
            end = ev.timestamp_utc
            cluster = CorrelatedCluster(
                events=chain_events,
                confidence=confidence,
                pivot_key=f"redirect:{ev.url[:60]}",
                source_types=["browser_history"],
                start_time=start,
                end_time=end,
                description=f"Redirect chain: {referrer[:40]} → {ev.url[:40]}",
                is_redirect_chain=True,
            )
            clusters.append(cluster)

        return clusters

    def _deduplicate(
        self, clusters: List[CorrelatedCluster]
    ) -> List[CorrelatedCluster]:
        """Remove clusters that are subsets of higher-confidence clusters."""
        # Sort by confidence descending, size descending
        clusters = sorted(
            clusters, key=lambda c: (c.confidence, len(c.events)), reverse=True
        )
        kept: List[CorrelatedCluster] = []
        seen_event_ids: List[Set[str]] = []

        for cluster in clusters:
            ids = {e.event_id for e in cluster.events}
            # Check if this cluster is mostly covered by an existing one
            is_duplicate = False
            for existing_ids in seen_event_ids:
                overlap = len(ids & existing_ids)
                if overlap / max(len(ids), 1) >= 0.8:
                    is_duplicate = True
                    break
            if not is_duplicate:
                kept.append(cluster)
                seen_event_ids.append(ids)

        return kept
