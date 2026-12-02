"""
scuba.collectors — Cross-platform (Linux / Windows / macOS) live artifact collectors
"""

from __future__ import annotations

import csv
import io
import os
import platform
import re
import subprocess
from datetime import datetime, timezone
from typing import List, Optional

from scuba.models import NormalizedEvent
from scuba.parsers.browser import _find_available_browser_history

_SUSPICIOUS_LINUX_PROCS = {
    "nc", "ncat", "netcat", "socat", "curl", "wget",
    "python", "python3", "perl", "ruby", "bash", "sh", "zsh",
}

_SUSPICIOUS_WIN_PROCS = {
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe",
    "bitsadmin.exe", "nc.exe", "ncat.exe", "psexec.exe",
    "mimikatz.exe", "procdump.exe", "wmic.exe",
}

_SUSPICIOUS_PORTS = {"4444", "6666", "1337", "9999", "9050"}


def _run_cmd(cmd: List[str], timeout: int = 10) -> str:
    """Run a command safely and return stdout, or empty string on failure."""
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return res.stdout or ""
    except Exception:
        return ""


def find_browser_history() -> Optional[str]:
    """Return path to the first available browser history SQLite database."""
    return _find_available_browser_history()


def collect_live_dns() -> List[NormalizedEvent]:
    """Collect DNS resolver cache / host entries from the current machine."""
    sys_name = platform.system()
    now_utc = datetime.now(timezone.utc)
    if sys_name == "Windows":
        return _collect_windows_dns(now_utc)
    return _collect_linux_dns(now_utc)


def _collect_windows_dns(now_utc: datetime) -> List[NormalizedEvent]:
    output = _run_cmd(["ipconfig", "/displaydns"])
    if not output:
        return []
    events: List[NormalizedEvent] = []
    current_domain: Optional[str] = None
    record_type = "A"
    ttl = 0
    ip_addresses: List[str] = []

    def flush():
        nonlocal current_domain, record_type, ttl, ip_addresses
        if current_domain and ip_addresses:
            dom = current_domain.rstrip(".")
            events.append(
                NormalizedEvent(
                    source="dns_logs",
                    event_type="DNS_QUERY",
                    timestamp_utc=now_utc,
                    domain=dom,
                    ip=ip_addresses[0],
                    description=f"DNS {record_type} {dom} → {', '.join(ip_addresses)}",
                    raw={
                        "query": dom,
                        "response": list(ip_addresses),
                        "type": record_type,
                        "ttl": ttl,
                        "source": "live_dns_cache",
                    },
                )
            )
        current_domain = None
        record_type = "A"
        ttl = 0
        ip_addresses = []

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.endswith("----------") or "Windows IP Configuration" in line or re.match(r"^-+$", line):
            flush()
            continue
        kv = re.match(r"^(.+?)\s*[.:]\s+(.+)$", line)
        if not kv:
            if re.match(r"^[a-zA-Z0-9].*[a-zA-Z0-9]$", line) and "." in line:
                flush()
                current_domain = line
            continue
        key_lower, val = kv.group(1).strip().lower(), kv.group(2).strip()
        if "record name" in key_lower:
            if current_domain and current_domain != val:
                flush()
            current_domain = val
        elif "record type" in key_lower:
            type_map = {"1": "A", "28": "AAAA", "5": "CNAME", "15": "MX", "2": "NS", "16": "TXT"}
            record_type = type_map.get(val, val)
        elif "time to live" in key_lower:
            try:
                ttl = int(val.split()[0])
            except Exception:
                ttl = 0
        elif "a (host) record" in key_lower or (
            "data length" not in key_lower and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", val)
        ):
            ip_addresses.append(val)

    flush()
    return events


def _collect_linux_dns(now_utc: datetime) -> List[NormalizedEvent]:
    events: List[NormalizedEvent] = []
    hosts_path = "/etc/hosts"
    if os.path.isfile(hosts_path):
        try:
            with open(hosts_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.split("#", 1)[0].strip()
                    if not line:
                        continue
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    ip = parts[0]
                    if ip in ("127.0.0.1", "::1", "0.0.0.0", "127.0.1.1"):
                        continue
                    for dom in parts[1:]:
                        events.append(
                            NormalizedEvent(
                                source="dns_logs",
                                event_type="DNS_QUERY",
                                timestamp_utc=now_utc,
                                domain=dom,
                                ip=ip,
                                description=f"/etc/hosts mapping: {dom} → {ip}",
                                raw={"query": dom, "response": [ip], "source": "etc_hosts"},
                            )
                        )
        except OSError:
            pass
    return events


def collect_live_network() -> List[NormalizedEvent]:
    """Collect active network connections from the current machine."""
    sys_name = platform.system()
    now_utc = datetime.now(timezone.utc)
    if sys_name == "Windows":
        return _collect_windows_network(now_utc)
    if sys_name == "Darwin":
        return _collect_macos_network(now_utc)
    return _collect_linux_network(now_utc)


def _collect_macos_network(now_utc: datetime) -> List[NormalizedEvent]:
    output = _run_cmd(["lsof", "-i", "-n", "-P"])
    if not output:
        return []
    events: List[NormalizedEvent] = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 9:
            continue
        comm, pid, proto = parts[0], parts[1], parts[7].upper()
        name = parts[8]
        state = parts[9].strip("()") if len(parts) > 9 else ""
        if "->" not in name or state in ("LISTEN", "TIME_WAIT"):
            continue
        local, remote = name.split("->", 1)
        if ":" not in remote:
            continue
        dst_host, dst_port = remote.rsplit(":", 1)
        dst_host = dst_host.strip("[]")
        if dst_host in ("0.0.0.0", "::", "*", "127.0.0.1", "::1"):
            continue
        events.append(
            NormalizedEvent(
                source="network_logs",
                event_type="HTTP_REQUEST" if dst_port in ("80", "443", "8080", "8443") else "TCP_CONNECT",
                timestamp_utc=now_utc,
                domain="" if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", dst_host) or ":" in dst_host else dst_host,
                ip=dst_host,
                description=f"{proto} {local} → {dst_host}:{dst_port} [{state}] {comm}({pid})",
                raw={"protocol": proto, "local": local, "remote": remote, "state": state, "pid": pid, "process": comm, "dst_port": dst_port, "source": "live_lsof"},
            )
        )
    return events


def _collect_windows_network(now_utc: datetime) -> List[NormalizedEvent]:
    output = _run_cmd(["netstat", "-ano"])
    if not output:
        return []
    events: List[NormalizedEvent] = []
    for line in output.splitlines():
        line = line.strip()
        m = re.match(r"^(TCP|UDP)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)$", line)
        if not m:
            continue
        proto, local, remote, state, pid = m.groups()
        if ":" in remote:
            dst_host, dst_port = remote.rsplit(":", 1)
            dst_host = dst_host.strip("[]")
        else:
            dst_host, dst_port = remote, ""
        if dst_host in ("0.0.0.0", "::", "*", "127.0.0.1", "[::]"):
            continue
        if state in ("LISTENING", "LISTEN", "TIME_WAIT"):
            continue
        events.append(
            NormalizedEvent(
                source="network_logs",
                event_type="HTTP_REQUEST" if dst_port in ("80", "443", "8080", "8443") else "TCP_CONNECT",
                timestamp_utc=now_utc,
                domain=dst_host,
                ip=dst_host,
                description=f"{proto} → {dst_host}:{dst_port} [{state}] PID:{pid}",
                raw={"protocol": proto, "local": local, "remote": remote, "state": state, "pid": pid, "dst_port": dst_port},
            )
        )
    return events


def _collect_linux_network(now_utc: datetime) -> List[NormalizedEvent]:
    output = _run_cmd(["ss", "-tunap"]) or _run_cmd(["ss", "-tuna"])
    if not output:
        return []
    events: List[NormalizedEvent] = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 6:
            continue
        proto = parts[0].upper()
        state = parts[1]
        local = parts[4]
        remote = parts[5]
        proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""

        if state in ("LISTEN", "UNCONN", "TIME-WAIT"):
            continue
        if ":" not in remote:
            continue
        dst_host, dst_port = remote.rsplit(":", 1)
        dst_host = dst_host.strip("[]")
        if dst_host in ("0.0.0.0", "::", "*", "127.0.0.1", "::1"):
            continue

        note = "⚠ Non-standard port" if dst_port in _SUSPICIOUS_PORTS else ""
        events.append(
            NormalizedEvent(
                source="network_logs",
                event_type="HTTP_REQUEST" if dst_port in ("80", "443", "8080", "8443") else "TCP_CONNECT",
                timestamp_utc=now_utc,
                domain=dst_host,
                ip=dst_host,
                description=f"{proto} {local} → {dst_host}:{dst_port} [{state}] {proc_info}".strip(),
                raw={
                    "protocol": proto,
                    "local": local,
                    "remote": remote,
                    "state": state,
                    "dst_port": dst_port,
                    "process": proc_info,
                    "note": note,
                    "source": "live_ss",
                },
            )
        )
    return events


def collect_live_processes() -> List[NormalizedEvent]:
    """Collect running processes from the current machine."""
    sys_name = platform.system()
    now_utc = datetime.now(timezone.utc)
    if sys_name == "Windows":
        return _collect_windows_processes(now_utc)
    return _collect_linux_processes(now_utc)


def _collect_windows_processes(now_utc: datetime) -> List[NormalizedEvent]:
    output = _run_cmd(["tasklist", "/fo", "csv", "/v"], timeout=15)
    if not output:
        return []
    events: List[NormalizedEvent] = []
    reader = csv.DictReader(io.StringIO(output))
    for row in reader:
        name = (row.get("Image Name") or "").strip().lower()
        pid = (row.get("PID") or "").strip()
        user = (row.get("User Name") or "").strip()
        if not name or not pid:
            continue
        events.append(
            NormalizedEvent(
                source="system_logs",
                event_type="PROCESS_START",
                timestamp_utc=now_utc,
                description=f"Running process: {name} (PID {pid}, user={user})",
                raw={
                    "process": name,
                    "pid": pid,
                    "user": user,
                    "suspicious": name in _SUSPICIOUS_WIN_PROCS,
                    "source": "live_tasklist",
                },
            )
        )
    return events


def _collect_linux_processes(now_utc: datetime) -> List[NormalizedEvent]:
    output = _run_cmd(["ps", "-eo", "pid,ppid,user:20,comm,args", "--no-headers"], timeout=10)
    if not output:
        return []
    events: List[NormalizedEvent] = []
    for line in output.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) < 4:
            continue
        pid, ppid, user, comm = parts[0], parts[1], parts[2], parts[3]
        args = parts[4] if len(parts) > 4 else comm
        events.append(
            NormalizedEvent(
                source="system_logs",
                event_type="PROCESS_START",
                timestamp_utc=now_utc,
                description=f"Running process: {comm} (PID {pid}, PPID {ppid}, user={user})",
                raw={
                    "process": comm,
                    "pid": pid,
                    "ppid": ppid,
                    "user": user,
                    "cmdline": args,
                    "suspicious": comm.lower() in _SUSPICIOUS_LINUX_PROCS,
                    "source": "live_ps",
                },
            )
        )
    return events
