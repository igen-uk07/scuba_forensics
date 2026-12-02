"""
scuba.config — Configuration loader with YAML defaults and SCUBA_* env overrides.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


_DEFAULT_PROTECTED_DOMAINS = [
    "bankofamerica.com",
    "paypal.com",
    "google.com",
    "microsoft.com",
    "amazon.com",
    "apple.com",
    "facebook.com",
    "netflix.com",
    "wellsfargo.com",
    "chase.com",
]

_DEFAULT_BAD_TLDS = [
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".top", ".pw", ".cc", ".biz", ".info", ".link",
]

_DEFAULT_SUSPICIOUS_PORTS = [4444, 6666, 1337, 9999, 9050]


@dataclass
class ScubaConfig:
    """Central configuration for SCUBA analysis, collectors, and web server."""

    window_secs: int = 60
    exfil_threshold: int = 100_000
    min_sources: int = 2
    timeline_gap_secs: int = 300
    max_upload_mb: int = 25
    protected_domains: List[str] = field(default_factory=lambda: list(_DEFAULT_PROTECTED_DOMAINS))
    bad_tlds: List[str] = field(default_factory=lambda: list(_DEFAULT_BAD_TLDS))
    suspicious_ports: List[int] = field(default_factory=lambda: list(_DEFAULT_SUSPICIOUS_PORTS))
    replay_speed: float = 5.0
    replay_interval_ms: int = 400
    mode: str = "replay"
    allow_live: bool = True
    host: str = "127.0.0.1"
    port: int = 5000
    cors_origins: str = ""
    access_token: str = ""


def load_config(config_path: Optional[str] = None) -> ScubaConfig:
    """Load configuration from config.yaml (if present) and SCUBA_* env vars."""
    cfg = ScubaConfig()

    if config_path is None:
        root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        candidate = os.path.join(root_dir, "config.yaml")
        if os.path.isfile(candidate):
            config_path = candidate

    if config_path and os.path.isfile(config_path):
        try:
            import yaml  # type: ignore

            with open(config_path, "r", encoding="utf-8") as fh:
                raw: Dict[str, Any] = yaml.safe_load(fh) or {}
            if isinstance(raw, dict):
                if "window_secs" in raw:
                    cfg.window_secs = int(raw["window_secs"])
                if "exfil_threshold" in raw:
                    cfg.exfil_threshold = int(raw["exfil_threshold"])
                if "min_sources" in raw:
                    cfg.min_sources = int(raw["min_sources"])
                if "timeline_gap_secs" in raw:
                    cfg.timeline_gap_secs = int(raw["timeline_gap_secs"])
                if "max_upload_mb" in raw:
                    cfg.max_upload_mb = int(raw["max_upload_mb"])
                if isinstance(raw.get("protected_domains"), list):
                    cfg.protected_domains = [str(d).lower() for d in raw["protected_domains"]]
                if isinstance(raw.get("bad_tlds"), list):
                    cfg.bad_tlds = [str(t).lower() for t in raw["bad_tlds"]]
                if isinstance(raw.get("suspicious_ports"), list):
                    cfg.suspicious_ports = [int(p) for p in raw["suspicious_ports"]]
                replay = raw.get("replay")
                if isinstance(replay, dict):
                    if "speed" in replay:
                        cfg.replay_speed = float(replay["speed"])
                    if "interval_ms" in replay:
                        cfg.replay_interval_ms = int(replay["interval_ms"])
        except Exception:
            pass

    # Environment variable overrides
    if os.environ.get("SCUBA_WINDOW_SECS"):
        cfg.window_secs = int(os.environ["SCUBA_WINDOW_SECS"])
    if os.environ.get("SCUBA_EXFIL_THRESHOLD"):
        cfg.exfil_threshold = int(os.environ["SCUBA_EXFIL_THRESHOLD"])
    if os.environ.get("SCUBA_MODE"):
        cfg.mode = os.environ["SCUBA_MODE"].strip().lower()
    if "SCUBA_ALLOW_LIVE" in os.environ:
        cfg.allow_live = os.environ["SCUBA_ALLOW_LIVE"].strip() not in ("0", "false", "False", "no")
    if os.environ.get("HOST"):
        cfg.host = os.environ["HOST"]
    if os.environ.get("PORT"):
        cfg.port = int(os.environ["PORT"])
    if os.environ.get("SCUBA_CORS_ORIGINS"):
        cfg.cors_origins = os.environ["SCUBA_CORS_ORIGINS"]
    if os.environ.get("SCUBA_ACCESS_TOKEN"):
        cfg.access_token = os.environ["SCUBA_ACCESS_TOKEN"]

    return cfg
