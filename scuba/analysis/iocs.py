"""
scuba.analysis.iocs — Unified Indicator of Compromise (IOC) extraction.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from scuba.analysis.heuristics import is_suspicious_domain, is_suspicious_url
from scuba.config import ScubaConfig, load_config


def _get_attr(obj: Any, *keys: str, default: Any = "") -> Any:
    for key in keys:
        if isinstance(obj, dict):
            if key in obj and obj[key] is not None:
                return obj[key]
        else:
            val = getattr(obj, key, None)
            if val is not None:
                return val
    return default


def extract_iocs(
    events: List[Any],
    flags: List[Any],
    config: Optional[ScubaConfig] = None,
) -> List[Dict[str, str]]:
    """Extract and deduplicate IOCs from normalized events and forensic flags."""
    cfg = config or load_config()
    seen: Set[Tuple[str, str]] = set()
    iocs: List[Dict[str, str]] = []

    flagged_ids: Set[str] = set()
    for flag in flags:
        rel = _get_attr(flag, "related_events", default=[]) or []
        for ev in rel:
            eid = _get_attr(ev, "event_id", "id", default="")
            if eid:
                flagged_ids.add(str(eid))
        art_id = _get_attr(flag, "artifact_id", default="")
        if art_id:
            flagged_ids.add(str(art_id))

    def add_ioc(ioc_type: str, value: str, context: str, severity: str = "MEDIUM") -> None:
        if not value or not str(value).strip():
            return
        val = str(value).strip()
        key = (ioc_type, val.lower())
        if key in seen:
            return
        seen.add(key)
        iocs.append({
            "type": ioc_type,
            "value": val,
            "context": context[:120],
            "severity": severity,
        })

    for ev in events:
        eid = str(_get_attr(ev, "event_id", "id", default=""))
        domain = str(_get_attr(ev, "domain", default=""))
        ip = str(_get_attr(ev, "ip", default=""))
        url = str(_get_attr(ev, "url", default=""))
        source = str(_get_attr(ev, "source", default=""))
        desc = str(_get_attr(ev, "description", default=""))
        bytes_sent = int(_get_attr(ev, "bytes_sent", default=0) or 0)
        raw = _get_attr(ev, "raw", default={}) or {}

        is_flagged = eid in flagged_ids or bytes_sent > cfg.exfil_threshold
        susp_dom = is_suspicious_domain(domain, config=cfg) if domain else False

        if domain and (susp_dom or is_flagged):
            sev = "HIGH" if susp_dom else "MEDIUM"
            add_ioc("DOMAIN", domain, f"Observed in {source}: {desc}", sev)

        if ip and ip not in ("0.0.0.0", "127.0.0.1", "::1") and (susp_dom or is_flagged):
            sev = "CRITICAL" if bytes_sent > cfg.exfil_threshold else "HIGH"
            add_ioc("IP", ip, f"Connection in {source}: {desc}", sev)

        if url:
            if is_suspicious_url(url, config=cfg):
                add_ioc("URL", url, f"Suspicious URL in {source}", "HIGH")
            elif susp_dom:
                add_ioc("URL", url, f"URL on suspicious domain ({source})", "MEDIUM")

        if isinstance(raw, dict):
            for key in ("sha256", "md5", "hash", "file_hash"):
                val = raw.get(key)
                if val and len(str(val)) in (32, 64):
                    add_ioc("FILE_HASH", str(val), f"File hash from {source}", "HIGH")

            for key in ("registry_key", "reg_key", "target_object"):
                val = raw.get(key)
                if val:
                    add_ioc("REGISTRY", str(val), f"Registry activity in {source}", "HIGH")

            fpath = raw.get("file_path", "")
            if fpath and str(fpath).lower().endswith((".exe", ".bat", ".cmd", ".ps1", ".vbs")):
                add_ioc("FILE_PATH", str(fpath), f"Executable artifact in {source}", "HIGH")

    for flag in flags:
        flag_desc = str(_get_attr(flag, "description", default=""))
        sev = str(_get_attr(flag, "severity", default="MEDIUM")).upper()
        for dom in re.findall(r"(?:[a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}", flag_desc):
            if is_suspicious_domain(dom, config=cfg):
                add_ioc("DOMAIN", dom, f"Flagged: {flag_desc[:80]}", sev)
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", flag_desc):
            if ip not in ("0.0.0.0", "127.0.0.1"):
                add_ioc("IP", ip, f"Flagged: {flag_desc[:80]}", sev)

    return iocs
