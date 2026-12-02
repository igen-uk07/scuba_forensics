# SCUBA Forensics — Live Feed Architecture

## Overview
The Live Feed (`scuba/live/` + `scuba/correlation/streaming.py` + `scuba/web/`) streams forensic events in real time via Server-Sent Events (`GET /api/stream`) with an automatic polling fallback (`GET /api/live/poll?since=<seq>`).

## SSE Event Types
| Event | Payload | Purpose |
|---|---|---|
| `hello` | `{server_time, mode, allow_live, sid}` | Initial handshake |
| `event` | Serialized `NormalizedEvent` | Newly observed host or replayed event |
| `cluster_update` | Serialized `CorrelatedCluster` | Incremental cluster creation/update |
| `flag` | Serialized `ForensicFlag` | Immediate or deferred anomaly alert |
| `chain_update` | `{stage, confidence, event_ids, first_seen, summary}` | Attack-chain stage progression |
| `stats` | `{total_events, total_clusters, total_flags, total_iocs, ...}` | Live dashboard counters |
| `collector_status` | `{mode, running, paused, collectors}` | Per-collector health & precision |
| `heartbeat` | `{ts}` | Keep-alive every 15s |

## Collector Precision Levels
| Collector | Primary Precision | Fallback Precision | Notes |
|---|---|---|---|
| `browser_history` | `visit_time` | — | Incremental read-only SQLite copy (`-wal`/`-shm` aware) |
| `network_logs` | `first_seen_poll` | — | `psutil.net_connections` diff (~1s poll) |
| `system_logs` | `real_time` | `first_seen_poll` | `psutil.process_iter` using OS `create_time` |
| `dns_logs` | `real_time` (`scapy` UDP/53) | `cache_first_seen` | Falls back to DNS cache / `/etc/hosts` diff if unprivileged |

## Troubleshooting
- **No browser events:** Ensure a supported browser (Chrome, Chromium, Brave, Edge, Firefox, Safari) has an existing profile; close the browser if SQLite WAL lock delays appear.
- **DNS collector degraded:** Packet capture requires Administrator + Npcap on Windows, or root/`CAP_NET_RAW` on Linux/macOS. Without privileges, SCUBA safely degrades to `cache_first_seen`.
