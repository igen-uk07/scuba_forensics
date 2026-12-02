"""
scuba — Core Forensic Engine
"""

__version__ = "0.1.0"
__author__ = "Scuba Forensics"

from scuba.models import (
    NormalizedEvent,
    CorrelatedCluster,
    ForensicFlag,
    EventSource,
    EventType,
)

__all__ = [
    "__version__",
    "NormalizedEvent",
    "CorrelatedCluster",
    "ForensicFlag",
    "EventSource",
    "EventType",
]
