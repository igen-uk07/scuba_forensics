"""
scuba.analysis — Unified forensic heuristics, IOC extraction, MITRE mapping, and domain risk.
"""

from scuba.analysis.domain_risk import build_domain_risk
from scuba.analysis.heuristics import (
    detect_redirect_chain,
    is_dga_domain,
    is_suspicious_domain,
    is_suspicious_url,
    shannon_entropy,
)
from scuba.analysis.iocs import extract_iocs
from scuba.analysis.mitre import build_mitre_mapping

__all__ = [
    "shannon_entropy",
    "is_dga_domain",
    "is_suspicious_domain",
    "is_suspicious_url",
    "detect_redirect_chain",
    "extract_iocs",
    "build_mitre_mapping",
    "build_domain_risk",
]
