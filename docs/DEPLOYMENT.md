# SCUBA Forensics — Deployment Guide

## Safe Hosted Mode (Replay Only)
Public or hosted deployments **must** run with `SCUBA_MODE=replay` and `SCUBA_ALLOW_LIVE=0` so viewers can explore the demo without exposing the host server's local processes or browser history.

## Docker / Docker Compose
```bash
docker compose up --build
```
The dashboard listens on port `5000` (`http://localhost:5000`) with `/healthz` healthchecks enabled and a non-root container user (`scubauser`).

## Environment Variables
| Variable | Default | Description |
|---|---|---|
| `HOST` | `127.0.0.1` | Bind address (`0.0.0.0` in Docker) |
| `PORT` | `5000` | HTTP port |
| `SCUBA_MODE` | `replay` | Default mode (`replay` or `live`) |
| `SCUBA_ALLOW_LIVE` | `1` (`0` in Docker) | Set `0` to disable live host monitoring |
| `SCUBA_CORS_ORIGINS` | `""` (same-origin) | Optional allowed CORS origin |
| `SCUBA_ACCESS_TOKEN` | `""` | Optional `X-Scuba-Token` for `/api/live/start` |

## Presenting from a Laptop (Cloudflare Tunnel / ngrok)
```bash
cloudflared tunnel --url http://127.0.0.1:5000
# or: ngrok http 5000
```
Set `SCUBA_ALLOW_LIVE=0` before sharing a public tunnel URL.
