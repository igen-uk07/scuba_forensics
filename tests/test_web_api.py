"""Web API tests for SCUBA Forensics (Phase 1)."""

import io
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WEB_DIR = os.path.join(ROOT, "web_demo")
if WEB_DIR not in sys.path:
    sys.path.insert(0, WEB_DIR)

import app as web_app  # noqa: E402
from scuba.parsers import ChromeParser, DnsParser, NetworkParser, SystemParser  # noqa: E402
from scuba.pipeline import run_analysis  # noqa: E402
from scuba.reporting.cli import _resolve_artifact  # noqa: E402


def test_healthz_and_analysis():
    client = web_app.app.test_client()
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.get_json()["status"] == "ok"

    r_an = client.get("/api/analysis")
    assert r_an.status_code == 200
    data = r_an.get_json()
    for key in ("timeline", "clusters", "flags", "iocs", "redirect_chain", "mitre_mapping", "domain_risk", "stats"):
        assert key in data


def test_cli_and_web_parity():
    client = web_app.app.test_client()
    web_data = client.post("/api/analyze", json={"mode": "demo"}).get_json()

    events = (
        ChromeParser().parse(_resolve_artifact("browser_history"))
        + DnsParser().parse(_resolve_artifact("dns_logs"))
        + NetworkParser().parse(_resolve_artifact("network_logs"))
        + SystemParser().parse(_resolve_artifact("system_logs"))
    )
    cli_res = run_analysis(events, mode="demo").to_dict()

    assert web_data["stats"]["total_events"] == cli_res["stats"]["total_events"]
    assert web_data["stats"]["total_clusters"] == cli_res["stats"]["total_clusters"]
    assert web_data["stats"]["total_flags"] == cli_res["stats"]["total_flags"]
    assert web_data["stats"]["total_iocs"] == cli_res["stats"]["total_iocs"]


def test_upload_validation_and_exports():
    client = web_app.app.test_client()

    # Empty upload
    r_empty = client.post("/api/upload", data={}, content_type="multipart/form-data")
    assert r_empty.status_code == 400

    # Empty file
    r_zero = client.post(
        "/api/upload",
        data={"files": (io.BytesIO(b""), "empty.csv")},
        content_type="multipart/form-data",
    )
    assert r_zero.status_code == 422

    # Wrong/unrecognized file
    r_bad = client.post(
        "/api/upload",
        data={"files": (io.BytesIO(b"not a valid log format at all"), "random.bin")},
        content_type="multipart/form-data",
    )
    assert r_bad.status_code == 422

    # Good CSV upload
    csv_bytes = (
        b"timestamp,src_ip,dst_ip,dst_port,proto,bytes_sent,bytes_recv,action\n"
        b"2025-07-01T10:00:10Z,10.0.0.5,203.0.113.99,443,HTTPS,250000,1024,ALLOW\n"
    )
    r_ok = client.post(
        "/api/upload",
        data={"files": (io.BytesIO(csv_bytes), "fw.csv")},
        content_type="multipart/form-data",
    )
    assert r_ok.status_code == 200

    # Exports
    r_html = client.get("/api/export/html")
    assert r_html.status_code == 200
    assert b"SCUBA" in r_html.data

    r_json = client.get("/api/export/json")
    assert r_json.status_code == 200

    r_iocs = client.get("/api/iocs")
    assert r_iocs.status_code == 200
    assert "iocs" in r_iocs.get_json()


def test_live_replay_poll_and_allow_live_guard():
    import time
    from scuba.config import ScubaConfig
    from scuba.web import create_app

    # 1. SCUBA_ALLOW_LIVE=0 must block live host mode
    cfg_safe = ScubaConfig(allow_live=False)
    safe_app = create_app(cfg_safe)
    c_safe = safe_app.test_client()
    r_block = c_safe.post("/api/live/start", json={"mode": "live"})
    assert r_block.status_code == 403

    # 2. Replay mode streams events via /api/live/poll and respects pause/resume/stop
    r_start = c_safe.post("/api/live/start", json={"mode": "replay", "speed": 50})
    assert r_start.status_code == 200
    assert r_start.get_json()["running"] is True

    time.sleep(0.3)
    r_poll = c_safe.get("/api/live/poll?since=0")
    assert r_poll.status_code == 200
    poll_data = r_poll.get_json()
    assert len(poll_data["items"]) > 0

    assert c_safe.post("/api/live/pause").get_json()["paused"] is True
    assert c_safe.post("/api/live/resume").get_json()["paused"] is False
    assert c_safe.post("/api/live/stop").get_json()["running"] is False

