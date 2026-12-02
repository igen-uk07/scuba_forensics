"""
scuba.analysis.domain_risk — Domain risk scoring from events, flags, and heuristics.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional

from scuba.analysis.heuristics import is_dga_domain, is_suspicious_domain
from scuba.config import ScubaConfig, load_config
from scuba.utils import fmt_ts, levenshtein


def build_domain_risk(
    events: List[Any],
    flags: Optional[List[Any]] = None,
    config: Optional[ScubaConfig] = None,
) -> List[Dict[str, Any]]:
    """Compute a per-domain risk score (0–100) and verdict."""
    cfg = config or load_config()
    domain_stats: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"sources": set(), "events": 0, "bytes_sent": 0, "first_seen": None, "flagged": False}
    )

    flagged_domains = set()
    for flag in flags or []:
        det = getattr(flag, "details", None) if not isinstance(flag, dict) else flag.get("details", {})
        if isinstance(det, dict) and det.get("domain"):
            flagged_domains.add(str(det["domain"]).lower())

    for ev in events:
        dom = (getattr(ev, "domain", None) or (ev.get("domain") if isinstance(ev, dict) else "") or "").lower()
        if not dom:
            continue
        info = domain_stats[dom]
        info["events"] += 1
        src = getattr(ev, "source", None) or (ev.get("source") if isinstance(ev, dict) else "")
        if src:
            info["sources"].add(src)
        bs = getattr(ev, "bytes_sent", 0) if not isinstance(ev, dict) else ev.get("bytes_sent", 0)
        info["bytes_sent"] += int(bs or 0)
        ts = getattr(ev, "timestamp_utc", None) if not isinstance(ev, dict) else ev.get("timestamp")
        if ts is not None and (info["first_seen"] is None or ts < info["first_seen"]):
            info["first_seen"] = ts
        if dom in flagged_domains:
            info["flagged"] = True

    results: List[Dict[str, Any]] = []
    for dom, info in domain_stats.items():
        score = 0
        if is_suspicious_domain(dom, config=cfg):
            score += 45
        if is_dga_domain(dom):
            score += 20
        parts = dom.split(".")
        reg = ".".join(parts[-2:]) if len(parts) >= 2 else dom
        if any(0 < levenshtein(reg, legit) <= 2 for legit in cfg.protected_domains):
            score += 30
        if info["bytes_sent"] > cfg.exfil_threshold:
            score += 30
        if info["flagged"]:
            score += 20

        score = min(100, score)
        verdict = "MALICIOUS" if score >= 60 else ("SUSPICIOUS" if score >= 30 else "BENIGN")
        results.append({
            "domain": dom,
            "sources": sorted(info["sources"]),
            "event_count": info["events"],
            "bytes_sent": info["bytes_sent"],
            "first_seen": fmt_ts(info["first_seen"]),
            "risk_score": score,
            "verdict": verdict,
        })

    results.sort(key=lambda x: (-x["risk_score"], -x["event_count"], x["domain"]))
    return results[:40]
