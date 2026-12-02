"""
scuba.analysis.mitre — MITRE ATT&CK technique mapping from events and forensic flags.
"""

from __future__ import annotations

from typing import Any, Dict, List


def _attr(obj: Any, *keys: str, default: Any = "") -> Any:
    for key in keys:
        if isinstance(obj, dict):
            if key in obj and obj[key] is not None:
                return obj[key]
        else:
            val = getattr(obj, key, None)
            if val is not None:
                return val
    return default


def build_mitre_mapping(events: List[Any], flags: List[Any]) -> List[Dict[str, Any]]:
    """Map detected behaviors to MITRE ATT&CK tactics & techniques."""
    techniques: List[Dict[str, Any]] = []
    seen = set()

    def add(tid: str, name: str, tactic: str, evidence: str, severity: str) -> None:
        if tid in seen:
            return
        seen.add(tid)
        techniques.append({
            "id": tid,
            "name": name,
            "tactic": tactic,
            "evidence": evidence,
            "severity": severity,
        })

    for flag in flags:
        rule = str(_attr(flag, "rule", "check", default="")).upper()
        desc = str(_attr(flag, "description", default=""))
        sev = str(_attr(flag, "severity", default="MEDIUM")).upper()

        if "TYPOSQUAT" in rule:
            add("T1566.002", "Phishing: Spearphishing Link", "Initial Access", desc, "HIGH")
        elif "SUSPICIOUS_PROCESS" in rule or "PROCESS_CHAIN" in rule:
            add("T1059", "Command and Scripting Interpreter", "Execution", desc, sev)
        elif "LARGE_OUTBOUND" in rule or "EXFIL" in rule:
            add("T1041", "Exfiltration Over C2 Channel", "Exfiltration", desc, "CRITICAL")
        elif "LOW_TTL" in rule or "DNS_NO_BROWSER" in rule:
            add("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control", desc, sev)
        elif "NET_NO_DNS" in rule:
            add("T1090", "Proxy / Direct IP C2", "Command and Control", desc, sev)
        elif "EXE_DOWNLOAD" in rule:
            add("T1204.002", "User Execution: Malicious File", "Execution", desc, sev)

    for ev in events:
        raw = _attr(ev, "raw", default={}) or {}
        etype = str(_attr(ev, "event_type", default="")).upper()
        desc = str(_attr(ev, "description", default=""))
        if etype == "REGISTRY_SET" or (isinstance(raw, dict) and raw.get("registry_key")):
            add("T1547.001", "Boot or Logon Autostart: Registry Run Keys", "Persistence", desc, "HIGH")

    return techniques
