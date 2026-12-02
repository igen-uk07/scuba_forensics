"""
scuba.models — Core data model definitions
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, List, Optional, Any


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class EventSource(str, Enum):
    BROWSER_HISTORY = "browser_history"
    DNS_LOGS = "dns_logs"
    NETWORK_LOGS = "network_logs"
    SYSTEM_LOGS = "system_logs"
    UNKNOWN = "unknown"


class EventType(str, Enum):
    URL_VISIT = "URL_VISIT"
    DNS_QUERY = "DNS_QUERY"
    TCP_CONNECT = "TCP_CONNECT"
    HTTP_REQUEST = "HTTP_REQUEST"
    PROCESS_START = "PROCESS_START"
    PROCESS_END = "PROCESS_END"
    FILE_CREATE = "FILE_CREATE"
    FILE_DELETE = "FILE_DELETE"
    REGISTRY_SET = "REGISTRY_SET"
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAIL = "LOGIN_FAIL"
    DNS_CLIENT = "DNS_CLIENT"
    NETWORK_CONNECT = "NETWORK_CONNECT"
    UNKNOWN = "UNKNOWN"


# ---------------------------------------------------------------------------
# Core event model
# ---------------------------------------------------------------------------

@dataclass
class NormalizedEvent:
    """A single normalized forensic event from any source."""

    source: str = ""
    event_type: str = ""
    timestamp_utc: Optional[datetime] = None
    domain: str = ""
    ip: str = ""
    url: str = ""
    description: str = ""
    bytes_sent: int = 0
    bytes_recv: int = 0
    confidence: float = 0.5
    raw: Dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def __post_init__(self):
        if not self.event_id:
            self.event_id = str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Correlated cluster
# ---------------------------------------------------------------------------

@dataclass
class CorrelatedCluster:
    """A group of correlated forensic events."""

    cluster_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    events: List[NormalizedEvent] = field(default_factory=list)
    confidence: float = 0.0
    pivot_key: str = ""          # domain / IP / url_base that triggered grouping
    source_types: List[str] = field(default_factory=list)
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    description: str = ""
    is_redirect_chain: bool = False

    def __post_init__(self):
        if not self.cluster_id:
            self.cluster_id = str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Forensic flag / gap
# ---------------------------------------------------------------------------

@dataclass
class ForensicFlag:
    """A detected anomaly, gap, or indicator of suspicious behaviour."""

    flag_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    rule: str = ""               # e.g. "DNS_NO_BROWSER_VISIT"
    severity: str = "MEDIUM"     # LOW / MEDIUM / HIGH / CRITICAL
    description: str = ""
    related_events: List[NormalizedEvent] = field(default_factory=list)
    timestamp_utc: Optional[datetime] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        if not self.flag_id:
            self.flag_id = str(uuid.uuid4())
