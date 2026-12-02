"""
scuba.correlation.streaming — Incremental streaming correlation & attack-chain state machine.
"""

from __future__ import annotations

import socket
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from scuba.analysis.domain_risk import build_domain_risk
from scuba.analysis.heuristics import detect_redirect_chain, is_suspicious_domain
from scuba.analysis.iocs import extract_iocs
from scuba.analysis.mitre import build_mitre_mapping
from scuba.config import ScubaConfig, load_config
from scuba.correlation.engine import CorrelationEngine, _strip_query
from scuba.correlation.streaming_gaps import StreamingGapDetector
from scuba.models import CorrelatedCluster, ForensicFlag, NormalizedEvent
from scuba.pipeline import serialize_cluster, serialize_event, serialize_flag
from scuba.utils import fmt_ts


ATTACK_STAGES = (
    "delivery",
    "click_redirect",
    "credential_harvest",
    "exfiltration_c2",
    "persistence",
)


class StreamingCorrelator:
    """Incremental sliding-window correlator matching batch CorrelationEngine."""

    def __init__(
        self,
        window_secs: int = 60,
        min_sources: int = 2,
        retention_secs: Optional[int] = None,
    ) -> None:
        self.window_secs = window_secs
        self.min_sources = min_sources
        self.retention_secs = retention_secs
        self._batch_helper = CorrelationEngine(window_secs=window_secs, min_sources=min_sources)

        self._events: List[NormalizedEvent] = []
        self._inverted: Dict[Tuple[str, str], List[NormalizedEvent]] = defaultdict(list)
        self._pivot_clusters: Dict[Tuple[str, str], List[CorrelatedCluster]] = {}
        self._redirect_clusters: List[CorrelatedCluster] = []
        self._url_to_browser: Dict[str, NormalizedEvent] = {}

    def on_event(self, ev: NormalizedEvent) -> List[CorrelatedCluster]:
        """Ingest a single event and return any updated/created clusters for touched pivots."""
        self._events.append(ev)
        if ev.timestamp_utc is None:
            return []

        # Prune old events if retention_secs is configured
        if self.retention_secs is not None and len(self._events) > 5000:
            cutoff = ev.timestamp_utc.timestamp() - self.retention_secs
            self._events = [
                e for e in self._events
                if e.timestamp_utc is None or e.timestamp_utc.timestamp() >= cutoff
            ]

        touched: List[CorrelatedCluster] = []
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
            plist = self._inverted[key]
            plist.append(ev)
            plist.sort(key=lambda e: e.timestamp_utc)
            if len(plist) < 2:
                continue
            groups = self._batch_helper._sliding_window_group(plist)
            built: List[CorrelatedCluster] = []
            for group in groups:
                if len({e.source for e in group}) < self.min_sources:
                    continue
                cl = self._batch_helper._build_cluster(group, f"{key[0]}:{key[1]}")
                if cl.confidence > 0:
                    built.append(cl)
            self._pivot_clusters[key] = built
            touched.extend(built)

        # Redirect chain check
        if ev.source == "browser_history" and ev.url:
            ref = ev.raw.get("referrer") or ev.raw.get("from_url", "")
            if ref and ref != ev.url and ref in self._url_to_browser:
                parent = self._url_to_browser[ref]
                if parent.timestamp_utc is not None:
                    delta = abs((ev.timestamp_utc - parent.timestamp_utc).total_seconds())
                    if delta <= 30:
                        chain_evs = [parent, ev]
                        conf = self._batch_helper._score(chain_evs, f"redirect:{_strip_query(ev.url)}")
                        rc = CorrelatedCluster(
                            events=chain_evs,
                            confidence=conf,
                            pivot_key=f"redirect:{ev.url[:60]}",
                            source_types=["browser_history"],
                            start_time=parent.timestamp_utc,
                            end_time=ev.timestamp_utc,
                            description=f"Redirect chain: {ref[:40]} → {ev.url[:40]}",
                            is_redirect_chain=True,
                        )
                        self._redirect_clusters.append(rc)
                        touched.append(rc)
            self._url_to_browser[ev.url] = ev

        return touched

    def clusters(self) -> List[CorrelatedCluster]:
        """Return deduplicated clusters sorted by confidence descending."""
        raw: List[CorrelatedCluster] = []
        for clist in self._pivot_clusters.values():
            raw.extend(clist)
        raw.extend(self._redirect_clusters)
        deduped = self._batch_helper._deduplicate(raw)
        deduped.sort(key=lambda c: c.confidence, reverse=True)
        return deduped


class StreamingEngine:
    """Combines StreamingCorrelator, StreamingGapDetector, and attack-chain state machine."""

    def __init__(self, config: Optional[ScubaConfig] = None, mode: str = "live") -> None:
        self.config = config or load_config()
        self.mode = mode
        self.correlator = StreamingCorrelator(
            window_secs=self.config.window_secs,
            min_sources=self.config.min_sources,
        )
        self.gap_detector = StreamingGapDetector(
            exfil_threshold=self.config.exfil_threshold,
            timeline_gap_secs=self.config.timeline_gap_secs,
            config=self.config,
        )
        self._events: List[NormalizedEvent] = []
        self._stages: Dict[str, Dict[str, Any]] = {}

    def ingest(self, ev: NormalizedEvent) -> Dict[str, Any]:
        """Ingest one event and return incremental updates."""
        self._events.append(ev)
        touched_clusters = self.correlator.on_event(ev)
        new_flags = self.gap_detector.on_event(ev)
        chain_updates = self._update_attack_stages(ev, new_flags, touched_clusters)
        return {
            "event": ev,
            "cluster_updates": touched_clusters,
            "new_flags": new_flags,
            "chain_updates": chain_updates,
        }

    def tick(self, now: Optional[datetime] = None) -> List[ForensicFlag]:
        """Advance deferred gap-detection rules."""
        ts = now or datetime.now(timezone.utc)
        return self.gap_detector.tick(ts)

    def _update_attack_stages(
        self,
        ev: NormalizedEvent,
        new_flags: List[ForensicFlag],
        clusters: List[CorrelatedCluster],
    ) -> List[Dict[str, Any]]:
        updates: List[Dict[str, Any]] = []
        url_low = (ev.url or "").lower()
        desc_low = (ev.description or "").lower()
        susp_dom = bool(ev.domain and is_suspicious_domain(ev.domain, config=self.config))
        flag_rules = {f.rule for f in new_flags}

        def _record(stage: str, conf: float, summary: str) -> None:
            existing = self._stages.get(stage)
            if existing is None:
                entry = {
                    "stage": stage,
                    "confidence": round(conf, 2),
                    "event_ids": [ev.event_id],
                    "first_seen": fmt_ts(ev.timestamp_utc),
                    "summary": summary,
                }
                self._stages[stage] = entry
                updates.append(entry)
            else:
                if ev.event_id not in existing["event_ids"]:
                    existing["event_ids"].append(ev.event_id)
                if conf > existing["confidence"]:
                    existing["confidence"] = round(conf, 2)
                    updates.append(dict(existing))

        if ev.event_type == "DNS_QUERY" and susp_dom:
            _record("delivery", 0.7, f"Suspicious DNS resolution for {ev.domain}")
        if any(c.is_redirect_chain for c in clusters) or (ev.event_type == "URL_VISIT" and susp_dom):
            _record("click_redirect", 0.85, f"Phishing navigation/redirect to {ev.domain or ev.url}")
        if susp_dom and any(k in url_low or k in desc_low for k in ("signin", "login", "credential", "post")):
            _record("credential_harvest", 0.9, f"Credential submission on {ev.domain}")
        if "LARGE_OUTBOUND_TRANSFER" in flag_rules or (susp_dom and ev.bytes_sent > self.config.exfil_threshold):
            _record("exfiltration_c2", 0.95, f"Outbound exfiltration ({ev.bytes_sent:,}B) to {ev.domain or ev.ip}")
        if ev.event_type == "REGISTRY_SET" or "SUSPICIOUS_PROCESS_CHAIN" in flag_rules:
            _record("persistence", 0.85, ev.description)

        return updates

    def snapshot(self) -> Dict[str, Any]:
        """Produce a full AnalysisResult-compatible dict for the dashboard."""
        clusters = self.correlator.clusters()
        flags = self.gap_detector.flags
        attack_chain = CorrelationEngine(
            window_secs=self.config.window_secs,
            min_sources=self.config.min_sources,
        ).build_attack_chain(clusters, flags=flags)
        iocs = extract_iocs(self._events, flags, config=self.config)
        redirect_chain = detect_redirect_chain(self._events, config=self.config)
        mitre_mapping = build_mitre_mapping(self._events, flags)
        domain_risk = build_domain_risk(self._events, flags=flags, config=self.config)

        return {
            "timeline": [serialize_event(e) for e in self._events],
            "clusters": [serialize_cluster(c) for c in clusters],
            "flags": [serialize_flag(f) for f in flags],
            "attack_chain": [serialize_event(e) for e in attack_chain],
            "attack_stages": [self._stages[s] for s in ATTACK_STAGES if s in self._stages],
            "iocs": iocs,
            "redirect_chain": redirect_chain,
            "mitre_mapping": mitre_mapping,
            "domain_risk": domain_risk,
            "stats": {
                "total_events": len(self._events),
                "sources": sorted({e.source for e in self._events if e.source}),
                "total_clusters": len(clusters),
                "num_clusters": len(clusters),
                "high_conf_clusters": sum(1 for c in clusters if c.confidence >= 0.75),
                "total_flags": len(flags),
                "num_flags": len(flags),
                "critical_flags": sum(1 for f in flags if str(f.severity).upper() == "CRITICAL"),
                "high_flags": sum(1 for f in flags if str(f.severity).upper() == "HIGH"),
                "total_iocs": len(iocs),
            },
            "host": socket.gethostname(),
            "analysis_mode": self.mode,
            "scuba_package": True,
            "generated_at": fmt_ts(datetime.now(timezone.utc)),
            "options": {
                "window_secs": self.config.window_secs,
                "exfil_threshold": self.config.exfil_threshold,
            },
        }
