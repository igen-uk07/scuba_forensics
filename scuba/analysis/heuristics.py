"""
scuba.analysis.heuristics — Generic, config-driven phishing & C2 heuristics.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any, Dict, List, Optional

from scuba.config import ScubaConfig, load_config
from scuba.models import NormalizedEvent
from scuba.utils import fmt_ts, levenshtein

_HEX_SUBDOMAIN_RE = re.compile(r"[a-f0-9]{8,}(\.|$)")
_GENERIC_AUTH_TOKENS = (
    "secure", "verify", "login", "account", "update", "confirm",
    "banking", "signin", "auth", "credential", "wallet", "recover",
    "c2", "exfil", "beacon", "payload", "proxy",
)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits/char) for a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_dga_domain(domain: str) -> bool:
    """Return True if *domain* exhibits DGA-like entropy or hex/long labels."""
    if not domain:
        return False
    parts = domain.lower().strip(".").split(".")
    if any(len(p) > 50 for p in parts):
        return True
    sub_parts = parts[:-2] if len(parts) > 2 else []
    if sub_parts and _HEX_SUBDOMAIN_RE.search(".".join(sub_parts)):
        return True
    label = parts[-2] if len(parts) >= 2 else parts[0]
    if len(label) >= 12 and shannon_entropy(label) >= 3.8:
        return True
    return False


def is_suspicious_domain(domain: str, config: Optional[ScubaConfig] = None) -> bool:
    """Return True if *domain* exhibits suspicious characteristics."""
    if not domain:
        return False
    cfg = config or load_config()
    dom = domain.lower().strip(".")
    if not dom or "." not in dom:
        return False

    # 1. Configurable suspicious TLDs
    for tld in cfg.bad_tlds:
        if dom.endswith(tld):
            return True

    parts = dom.split(".")
    reg_domain = ".".join(parts[-2:]) if len(parts) >= 2 else dom

    # 2. Typosquatting against protected brands (Levenshtein <= 2)
    for legit in cfg.protected_domains:
        dist = levenshtein(reg_domain, legit)
        if 0 < dist <= 2:
            return True

    # 3. Brand impersonation inside subdomain or hyphenated label
    for legit in cfg.protected_domains:
        brand = legit.split(".")[0]
        if len(brand) >= 5 and brand in dom and reg_domain != legit:
            return True

    # 4. Auth/C2 tokens in subdomains or hyphenated registered labels
    sub_parts = parts[:-2] if len(parts) > 2 else []
    for sub in sub_parts:
        if any(tok in sub for tok in _GENERIC_AUTH_TOKENS):
            return True
    if len(parts) >= 2 and "-" in parts[-2]:
        if any(tok in parts[-2] for tok in _GENERIC_AUTH_TOKENS):
            return True

    # 5. DGA / high-entropy domain
    if is_dga_domain(dom):
        return True

    return False


def is_suspicious_url(url: str, config: Optional[ScubaConfig] = None) -> bool:
    """Return True if *url* combines a suspicious domain with auth/payload paths."""
    if not url:
        return False
    from scuba.utils import extract_domain

    dom = extract_domain(url)
    if not is_suspicious_domain(dom, config=config):
        return False
    low = url.lower()
    patterns = (
        "/signin", "/login", "/verify", "/confirm", "/update",
        "/security", "password", "credential", "account", "secure",
        ".exe", ".ps1", ".bat", ".bin",
    )
    return any(p in low for p in patterns)


def detect_redirect_chain(
    events: List[NormalizedEvent],
    config: Optional[ScubaConfig] = None,
    max_hop_secs: int = 30,
) -> List[Dict[str, Any]]:
    """Build browser redirect-chain entries driven by referrer/transition & timing."""
    cfg = config or load_config()
    browser_evs = sorted(
        [e for e in events if e.source == "browser_history" and e.url],
        key=lambda e: (e.timestamp_utc is None, e.timestamp_utc),
    )
    url_to_ts = {}
    for ev in browser_evs:
        if ev.timestamp_utc is not None:
            url_to_ts[ev.url] = ev.timestamp_utc

    chain: List[Dict[str, Any]] = []
    for ev in browser_evs:
        raw = ev.raw or {}
        ref = raw.get("referrer") or raw.get("from_url") or ""
        transition = str(raw.get("transition", "")).lower()
        is_redirect_hop = False
        if ref and ref != ev.url and ref in url_to_ts and ev.timestamp_utc is not None:
            if abs((ev.timestamp_utc - url_to_ts[ref]).total_seconds()) <= max_hop_secs:
                is_redirect_hop = True
        elif "redirect" in transition:
            is_redirect_hop = True

        proto = "HTTPS" if ev.url.lower().startswith("https") else "HTTP"
        susp = is_suspicious_domain(ev.domain, config=cfg) or is_redirect_hop
        chain.append({
            "url": ev.url,
            "domain": ev.domain,
            "protocol": proto,
            "flagged": bool(susp),
            "referrer": ref or None,
            "is_redirect_hop": is_redirect_hop,
            "timestamp": fmt_ts(ev.timestamp_utc),
        })
    return chain
