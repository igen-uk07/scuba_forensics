"""
scuba.utils — Shared forensic utilities
"""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone, timedelta
from typing import Optional
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Timestamp helpers
# ---------------------------------------------------------------------------

# Chrome / WebKit epoch: Jan 1 1601 (microseconds)
_CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
# Rough heuristic: Chrome timestamps are very large integers
_CHROME_MIN_MICROSECONDS = 10_000_000_000_000_000  # 1601 + ~317 years ≈ ~2000s range


def parse_utc(ts) -> Optional[datetime]:
    """Parse a timestamp into a timezone-aware UTC datetime.

    Handles:
      - ISO-8601 strings with or without Z / +00:00
      - Unix epoch integers (seconds)
      - Chrome / WebKit microsecond epoch integers (since Jan 1 1601)
      - None / empty → None
    """
    if ts is None:
        return None

    # Integer or float → epoch seconds or Chrome microseconds
    if isinstance(ts, (int, float)):
        val = int(ts)
        if val > _CHROME_MIN_MICROSECONDS:
            # Chrome microsecond timestamp
            return _CHROME_EPOCH + timedelta(microseconds=val)
        else:
            # Unix epoch seconds
            return datetime.fromtimestamp(val, tz=timezone.utc)

    ts_str = str(ts).strip()
    if not ts_str:
        return None

    # Try numeric string
    try:
        val = int(ts_str)
        return parse_utc(val)
    except ValueError:
        pass

    # Normalise Z suffix
    ts_str = ts_str.replace("Z", "+00:00")

    # Try various ISO-8601 formats
    formats = [
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%d %H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(ts_str, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue

    return None


# ---------------------------------------------------------------------------
# URL / domain helpers
# ---------------------------------------------------------------------------

def extract_domain(url: str) -> str:
    """Return the hostname (without port) from a URL string."""
    if not url:
        return ""
    # Prepend a scheme if missing so urlparse works correctly
    if "://" not in url:
        url = "https://" + url
    try:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        return host.lower()
    except Exception:
        return ""


def url_base(url: str) -> str:
    """Strip query parameters and fragment from a URL (scheme+host+path)."""
    if not url:
        return ""
    if "://" not in url:
        url = "https://" + url
    try:
        p = urlparse(url)
        return f"{p.scheme}://{p.netloc}{p.path}".rstrip("/")
    except Exception:
        return url


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------

def fmt_ts(dt: Optional[datetime]) -> str:
    """Format a datetime as 'YYYY-MM-DD HH:MM:SS UTC'."""
    if dt is None:
        return "N/A"
    dt_utc = dt.astimezone(timezone.utc)
    return dt_utc.strftime("%Y-%m-%d %H:%M:%S UTC")


def short_ts(dt: Optional[datetime]) -> str:
    """Format a datetime as 'HH:MM:SS'."""
    if dt is None:
        return "N/A"
    dt_utc = dt.astimezone(timezone.utc)
    return dt_utc.strftime("%H:%M:%S")


# ---------------------------------------------------------------------------
# File hashing
# ---------------------------------------------------------------------------

def compute_sha256(filepath: str) -> str:
    """Return the SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with open(filepath, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Levenshtein distance
# ---------------------------------------------------------------------------

def levenshtein(s1: str, s2: str) -> int:
    """Compute the Levenshtein edit distance between two strings."""
    if s1 == s2:
        return 0
    len1, len2 = len(s1), len(s2)
    if len1 == 0:
        return len2
    if len2 == 0:
        return len1

    # Use a single-row DP for memory efficiency
    prev = list(range(len2 + 1))
    for i, c1 in enumerate(s1, 1):
        curr = [i] + [0] * len2
        for j, c2 in enumerate(s2, 1):
            cost = 0 if c1 == c2 else 1
            curr[j] = min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost)
        prev = curr
    return prev[len2]


# ---------------------------------------------------------------------------
# Suspicious-domain heuristics (delegates to scuba.analysis.heuristics)
# ---------------------------------------------------------------------------


def is_suspicious_domain(domain: str) -> bool:
    """Return True if *domain* exhibits suspicious characteristics."""
    from scuba.analysis.heuristics import is_suspicious_domain as _is_susp

    return _is_susp(domain)
