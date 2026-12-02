"""
scuba.pipeline — Single unified forensic analysis pipeline for CLI and Web UI.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from scuba.analysis.domain_risk import build_domain_risk
from scuba.analysis.heuristics import detect_redirect_chain
from scuba.analysis.iocs import extract_iocs
from scuba.analysis.mitre import build_mitre_mapping
from scuba.config import ScubaConfig, load_config
from scuba.correlation.engine import CorrelationEngine
from scuba.correlation.gaps import GapDetector
from scuba.models import CorrelatedCluster, ForensicFlag, NormalizedEvent
from scuba.utils import fmt_ts


def _confidence_label(score: float) -> str:
    if score >= 0.75:
        return "HIGH"
    if score >= 0.45:
        return "MEDIUM"
    return "LOW"


def serialize_event(ev: NormalizedEvent) -> Dict[str, Any]:
    """Serialize a NormalizedEvent into the canonical dashboard JSON dict."""
    raw = ev.raw if isinstance(ev.raw, dict) else {}
    return {
        "id": ev.event_id,
        "timestamp": fmt_ts(ev.timestamp_utc),
        "timestamp_iso": ev.timestamp_utc.isoformat() if ev.timestamp_utc else "",
        "source": ev.source,
        "domain": ev.domain or "",
        "ip": ev.ip or "",
        "url": ev.url or "",
        "description": ev.description or "",
        "bytes_sent": int(ev.bytes_sent or 0),
        "bytes_recv": int(ev.bytes_recv or 0),
        "event_type": ev.event_type or "",
        "process": str(raw.get("process") or raw.get("image") or ""),
        "details": str(raw.get("details") or ""),
        "note": str(raw.get("note") or ""),
        "title": str(raw.get("title") or ""),
        "transition": str(raw.get("transition") or ""),
        "protocol": str(raw.get("protocol") or ""),
        "ttl": raw.get("ttl", ""),
        "status": str(raw.get("status") or raw.get("state") or ""),
        "query_type": str(raw.get("type") or ""),
    }


def serialize_cluster(c: CorrelatedCluster) -> Dict[str, Any]:
    """Serialize a CorrelatedCluster into the canonical dashboard JSON dict."""
    span = 0.0
    if c.start_time and c.end_time:
        span = round(abs((c.end_time - c.start_time).total_seconds()), 2)
    return {
        "cluster_id": c.cluster_id,
        "indicator": c.pivot_key,
        "pivot_key": c.pivot_key,
        "sources": sorted(c.source_types),
        "span_secs": span,
        "confidence": round(float(c.confidence), 4),
        "confidence_label": _confidence_label(float(c.confidence)),
        "description": c.description,
        "is_redirect_chain": c.is_redirect_chain,
        "events": [serialize_event(e) for e in c.events],
    }


def serialize_flag(f: ForensicFlag) -> Dict[str, Any]:
    """Serialize a ForensicFlag into the canonical dashboard JSON dict."""
    art_id = ""
    if f.related_events:
        art_id = getattr(f.related_events[0], "event_id", "") or ""
    return {
        "flag_id": f.flag_id,
        "check": f.rule,
        "rule": f.rule,
        "severity": str(f.severity or "MEDIUM").upper(),
        "description": f.description,
        "artifact_id": art_id,
        "timestamp": fmt_ts(f.timestamp_utc),
        "details": f.details or {},
    }


@dataclass
class AnalysisResult:
    """Complete result of running the unified SCUBA forensic pipeline."""

    timeline: List[NormalizedEvent]
    clusters: List[CorrelatedCluster]
    flags: List[ForensicFlag]
    attack_chain: List[NormalizedEvent]
    iocs: List[Dict[str, Any]]
    redirect_chain: List[Dict[str, Any]]
    mitre_mapping: List[Dict[str, Any]]
    domain_risk: List[Dict[str, Any]]
    mode: str
    config: ScubaConfig
    host: str = field(default_factory=socket.gethostname)
    live_meta: Optional[Dict[str, Any]] = None
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def stats(self) -> Dict[str, Any]:
        return {
            "total_events": len(self.timeline),
            "sources": sorted({e.source for e in self.timeline if e.source}),
            "total_clusters": len(self.clusters),
            "num_clusters": len(self.clusters),
            "high_conf_clusters": sum(1 for c in self.clusters if c.confidence >= 0.75),
            "total_flags": len(self.flags),
            "num_flags": len(self.flags),
            "critical_flags": sum(1 for f in self.flags if str(f.severity).upper() == "CRITICAL"),
            "high_flags": sum(1 for f in self.flags if str(f.severity).upper() == "HIGH"),
            "total_iocs": len(self.iocs),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timeline": [serialize_event(e) for e in self.timeline],
            "clusters": [serialize_cluster(c) for c in self.clusters],
            "flags": [serialize_flag(f) for f in self.flags],
            "attack_chain": [serialize_event(e) for e in self.attack_chain],
            "iocs": self.iocs,
            "redirect_chain": self.redirect_chain,
            "mitre_mapping": self.mitre_mapping,
            "domain_risk": self.domain_risk,
            "stats": self.stats,
            "host": self.host,
            "analysis_mode": self.mode,
            "live_meta": self.live_meta,
            "scuba_package": True,
            "generated_at": fmt_ts(self.generated_at),
            "options": {
                "window_secs": self.config.window_secs,
                "exfil_threshold": self.config.exfil_threshold,
            },
        }


def run_analysis(
    events: List[NormalizedEvent],
    config: Optional[ScubaConfig] = None,
    mode: str = "demo",
    live_meta: Optional[Dict[str, Any]] = None,
    host: Optional[str] = None,
) -> AnalysisResult:
    """Run the unified SCUBA correlation, gap detection, IOC, MITRE, and risk pipeline."""
    cfg = config or load_config()
    timeline = sorted(
        events,
        key=lambda e: (
            e.timestamp_utc is None,
            e.timestamp_utc or datetime.max.replace(tzinfo=timezone.utc),
        ),
    )

    engine = CorrelationEngine(window_secs=cfg.window_secs, min_sources=cfg.min_sources)
    clusters = engine.correlate(timeline)

    detector = GapDetector(exfil_threshold=cfg.exfil_threshold)
    flags = detector.detect(timeline)

    attack_chain = engine.build_attack_chain(clusters, flags=flags)
    iocs = extract_iocs(timeline, flags, config=cfg)
    redirect_chain = detect_redirect_chain(timeline, config=cfg)
    mitre_mapping = build_mitre_mapping(timeline, flags)
    domain_risk = build_domain_risk(timeline, flags=flags, config=cfg)

    return AnalysisResult(
        timeline=timeline,
        clusters=clusters,
        flags=flags,
        attack_chain=attack_chain,
        iocs=iocs,
        redirect_chain=redirect_chain,
        mitre_mapping=mitre_mapping,
        domain_risk=domain_risk,
        mode=mode,
        config=cfg,
        host=host or socket.gethostname(),
        live_meta=live_meta,
    )
