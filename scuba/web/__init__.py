"""
scuba.web — Flask app factory with SSE live feed, polling fallback, and per-session state.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from flask import Flask, Response, jsonify, make_response, render_template, request, stream_with_context

from scuba.config import ScubaConfig, load_config
from scuba.correlation.streaming import StreamingEngine
from scuba.live.bus import BusMessage, EventBus
from scuba.live.manager import LiveManager
from scuba.live.replay import ReplayCollector
from scuba.models import NormalizedEvent
from scuba.parsers.browser import ChromeParser, _find_all_browser_histories
from scuba.parsers.dns import DnsParser
from scuba.parsers.network import NetworkParser
from scuba.parsers.system import SystemParser
from scuba.pipeline import (
    AnalysisResult,
    run_analysis as run_scuba_pipeline,
    serialize_cluster,
    serialize_event,
    serialize_flag,
)
from scuba.reporting.cli import _resolve_artifact
from scuba.reporting.html_report import HtmlReportGenerator


def _load_demo_events() -> List[NormalizedEvent]:
    events: List[NormalizedEvent] = []
    for key, parser_cls in (
        ("browser_history", ChromeParser),
        ("dns_logs", DnsParser),
        ("network_logs", NetworkParser),
        ("system_logs", SystemParser),
    ):
        path = _resolve_artifact(key)
        if path:
            events.extend(parser_cls().parse(path))
    return events


class LiveSession:
    """Isolated per-viewer streaming session with bounded SSE/poll message ring."""

    def __init__(self, sid: str, config: ScubaConfig, mode: str = "replay") -> None:
        self.sid = sid
        self.config = config
        self.mode = mode
        self.bus = EventBus(maxlen=5000)
        self.engine = StreamingEngine(config=config, mode=mode)
        self.replay: Optional[ReplayCollector] = None
        self.live_mgr: Optional[LiveManager] = None
        self.running = False
        self.paused = False
        self.last_access = time.monotonic()

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._seq = 0
        self._messages: Deque[Dict[str, Any]] = deque(maxlen=5000)
        self._bus_cb = self._on_bus_message
        self.bus.subscribe(self._bus_cb)

    def _emit(self, event_type: str, data: Dict[str, Any]) -> None:
        with self._cond:
            self._seq += 1
            self._messages.append({"id": self._seq, "event": event_type, "data": data})
            self._cond.notify_all()

    def _on_bus_message(self, msg: BusMessage) -> None:
        ev = msg.event
        res = self.engine.ingest(ev)
        self._emit("event", serialize_event(ev))
        for cl in res["cluster_updates"]:
            self._emit("cluster_update", serialize_cluster(cl))
        for fl in res["new_flags"]:
            self._emit("flag", serialize_flag(fl))
        for ch in res["chain_updates"]:
            self._emit("chain_update", ch)
        self._emit("stats", self.engine.snapshot()["stats"])

    def start(self, mode: str = "replay", speed: float = 5.0, sources: Optional[List[str]] = None) -> None:
        self.stop()
        self.mode = mode
        self.engine = StreamingEngine(config=self.config, mode=mode)
        self.running = True
        self.paused = False
        with self._lock:
            self._messages.clear()

        if mode == "live":
            self.live_mgr = LiveManager(bus=self.bus)
            self.live_mgr.start(sources=sources)
            self._emit("collector_status", self.status_payload())
        else:
            demo_evs = _load_demo_events()
            self.replay = ReplayCollector(demo_evs, speed=speed)
            self.replay.start(self.bus)
            self._emit("collector_status", self.status_payload())

    def stop(self) -> None:
        self.running = False
        if self.replay:
            self.replay.stop()
            self.replay = None
        if self.live_mgr:
            self.live_mgr.stop()
            self.live_mgr = None

    def pause(self) -> None:
        self.paused = True
        if self.replay:
            self.replay.pause()
        self._emit("collector_status", self.status_payload())

    def resume(self) -> None:
        self.paused = False
        if self.replay:
            self.replay.resume()
        self._emit("collector_status", self.status_payload())

    def set_speed(self, speed: float) -> None:
        if self.replay:
            self.replay.set_speed(speed)
        self._emit("collector_status", self.status_payload())

    def status_payload(self) -> Dict[str, Any]:
        collectors: Dict[str, Any] = {}
        if self.live_mgr:
            collectors = {k: v.to_dict() for k, v in self.live_mgr.status().items()}
        elif self.replay:
            collectors = {"replay": self.replay.status().to_dict()}
        return {
            "mode": self.mode,
            "running": self.running,
            "paused": self.paused,
            "collectors": collectors,
        }

    def poll_since(self, last_id: int) -> List[Dict[str, Any]]:
        self.last_access = time.monotonic()
        with self._lock:
            return [m for m in self._messages if m["id"] > last_id]

    def wait_since(self, last_id: int, timeout: float = 15.0) -> List[Dict[str, Any]]:
        self.last_access = time.monotonic()
        with self._cond:
            items = [m for m in self._messages if m["id"] > last_id]
            if not items:
                self._cond.wait(timeout=timeout)
                items = [m for m in self._messages if m["id"] > last_id]
            return items


def _parse_uploaded_file(filename: str, file_bytes: bytes, tmp_path: str) -> tuple[str, List[NormalizedEvent]]:
    low = filename.lower()
    if low.endswith((".pcap", ".pcapng")):
        dns_evs = DnsParser().parse(tmp_path)
        net_evs = NetworkParser().parse(tmp_path)
        return ("network_logs" if net_evs else "dns_logs"), (dns_evs + net_evs)
    if file_bytes.startswith(b"SQLite format 3") or low.endswith((".sqlite", ".db")) or "history" in low:
        return "browser_history", ChromeParser().parse(tmp_path)
    if low.endswith(".evtx") or file_bytes.startswith(b"ElfFile"):
        return "system_logs", SystemParser().parse(tmp_path)
    if low.endswith(".csv"):
        header = file_bytes.splitlines()[0].decode("utf-8", errors="replace").lower()
        if any(k in header for k in ("eventid", "event_id", "utctime", "image")):
            return "system_logs", SystemParser().parse(tmp_path)
        return "network_logs", NetworkParser().parse(tmp_path)
    if file_bytes.lstrip().startswith(b"#separator") or low.endswith("conn.log"):
        return "network_logs", NetworkParser().parse(tmp_path)
    if low.endswith(".json") or file_bytes.lstrip().startswith((b"{", b"[")):
        try:
            content = json.loads(file_bytes.decode("utf-8"))
            entries = content.get("entries", []) if isinstance(content, dict) else []
            if entries and isinstance(entries[0], dict):
                s = entries[0]
                if "url" in s and ("transition" in s or "title" in s):
                    return "browser_history", ChromeParser().parse(tmp_path)
                if "query" in s and "response" in s:
                    return "dns_logs", DnsParser().parse(tmp_path)
                if "dst_ip" in s and "bytes_sent" in s:
                    return "network_logs", NetworkParser().parse(tmp_path)
                if "event_type" in s or "process" in s:
                    return "system_logs", SystemParser().parse(tmp_path)
        except Exception:
            pass
    sys_evs = SystemParser().parse(tmp_path)
    if sys_evs:
        return "system_logs", sys_evs
    dns_evs = DnsParser().parse(tmp_path)
    if dns_evs:
        return "dns_logs", dns_evs
    return "unknown", []


def create_app(config: Optional[ScubaConfig] = None) -> Flask:
    """Create and configure the SCUBA Flask application."""
    cfg = config or load_config()
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    template_dir = os.path.join(root_dir, "web_demo", "templates")
    app = Flask(__name__, template_folder=template_dir)
    app.config["MAX_CONTENT_LENGTH"] = cfg.max_upload_mb * 1024 * 1024

    sessions_lock = threading.Lock()
    sessions: Dict[str, LiveSession] = {}
    batch_results: Dict[str, AnalysisResult] = {}

    def _get_sid() -> str:
        sid = request.cookies.get("scuba_sid") or request.args.get("sid")
        if not sid:
            sid = str(uuid.uuid4())
        return sid

    def _get_session(sid: str) -> LiveSession:
        with sessions_lock:
            # Prune idle sessions if > 64
            if len(sessions) >= 64:
                now_m = time.monotonic()
                stale = [k for k, v in sessions.items() if now_m - v.last_access > 1800]
                for k in stale:
                    sessions[k].stop()
                    del sessions[k]
            if sid not in sessions:
                sessions[sid] = LiveSession(sid, cfg, mode=cfg.mode)
            sess = sessions[sid]
            sess.last_access = time.monotonic()
            return sess

    def _check_live_auth() -> Optional[Response]:
        if cfg.access_token:
            tok = request.headers.get("X-Scuba-Token") or request.args.get("token") or ""
            if tok != cfg.access_token:
                return jsonify({"error": "Unauthorized"}), 401
        return None

    @app.after_request
    def _after(resp: Response) -> Response:
        if cfg.cors_origins:
            resp.headers["Access-Control-Allow-Origin"] = cfg.cors_origins
            resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Scuba-Token"
        return resp

    @app.route("/")
    def index():
        sid = _get_sid()
        resp = make_response(render_template("index.html"))
        resp.set_cookie("scuba_sid", sid, httponly=True, samesite="Lax")
        return resp

    @app.route("/healthz")
    def healthz():
        return jsonify({"status": "ok", "version": "1.0.0", "allow_live": cfg.allow_live})

    @app.route("/api/analysis")
    def api_analysis():
        sid = _get_sid()
        if sid not in batch_results:
            batch_results[sid] = run_scuba_pipeline(_load_demo_events(), config=cfg, mode="demo")
        resp = make_response(jsonify(batch_results[sid].to_dict()))
        resp.set_cookie("scuba_sid", sid, httponly=True, samesite="Lax")
        return resp

    @app.route("/api/analyze", methods=["POST", "OPTIONS"])
    def api_analyze():
        if request.method == "OPTIONS":
            return jsonify({}), 200
        sid = _get_sid()
        body = request.get_json(silent=True) or {}
        mode = str(body.get("mode", "demo")).lower()
        if mode == "live" and not cfg.allow_live:
            return jsonify({"error": "Live host mode is disabled (SCUBA_ALLOW_LIVE=0)."}), 403
        run_cfg = load_config()
        if body.get("window_secs") is not None:
            run_cfg.window_secs = int(body["window_secs"])
        if body.get("exfil_threshold") is not None:
            run_cfg.exfil_threshold = int(body["exfil_threshold"])
        if mode == "live":
            from scuba.collectors import collect_live_dns, collect_live_network, collect_live_processes

            evs = ChromeParser().parse() + collect_live_dns() + collect_live_network() + collect_live_processes()
            res = run_scuba_pipeline(evs, config=run_cfg, mode="live")
        else:
            res = run_scuba_pipeline(_load_demo_events(), config=run_cfg, mode="demo")
        batch_results[sid] = res
        return jsonify(res.to_dict())

    @app.route("/api/live-chrome")
    def api_live_chrome():
        if not cfg.allow_live:
            return jsonify({"available": False, "path": "", "row_count": 0, "reason": "Live mode disabled"})
        candidates = _find_all_browser_histories()
        for p in candidates:
            if not os.path.isfile(p):
                continue
            tmp = None
            try:
                tmp = tempfile.mktemp(suffix=".db")
                shutil.copy2(p, tmp)
                conn = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
                cur = conn.cursor()
                if p.endswith("places.sqlite"):
                    cur.execute("SELECT COUNT(*) FROM moz_places")
                    browser = "Firefox"
                elif p.endswith("History.db"):
                    cur.execute("SELECT COUNT(*) FROM history_items")
                    browser = "Safari"
                else:
                    cur.execute("SELECT COUNT(*) FROM urls")
                    browser = "Chromium"
                cnt = int(cur.fetchone()[0] or 0)
                conn.close()
                return jsonify({"available": True, "path": p, "row_count": cnt, "browser": browser})
            except Exception:
                continue
            finally:
                if tmp and os.path.exists(tmp):
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
        return jsonify({"available": False, "path": "", "row_count": 0})

    @app.route("/api/export/html")
    def api_export_html():
        sid = _get_sid()
        res = batch_results.get(sid) or run_scuba_pipeline(_load_demo_events(), config=cfg, mode="demo")
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = os.path.join(tmpdir, "report.html")
            meta = {
                "host": res.host,
                "analyst": os.environ.get("USER") or os.environ.get("USERNAME") or "Analyst",
                "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
                "case_number": f"SCB-{datetime.now(timezone.utc).strftime('%Y%m%d')}",
            }
            HtmlReportGenerator().generate(res.timeline, res.clusters, res.flags, res.stats, meta, out_path)
            with open(out_path, "r", encoding="utf-8") as fh:
                html = fh.read()
        resp = make_response(html)
        resp.headers["Content-Type"] = "text/html"
        resp.headers["Content-Disposition"] = (
            f"attachment; filename=scuba_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.html"
        )
        return resp

    @app.route("/api/export/json")
    def api_export_json():
        sid = _get_sid()
        res = batch_results.get(sid) or run_scuba_pipeline(_load_demo_events(), config=cfg, mode="demo")
        resp = make_response(jsonify(res.to_dict()))
        resp.headers["Content-Disposition"] = (
            f"attachment; filename=scuba_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
        )
        return resp

    @app.route("/api/upload", methods=["POST", "OPTIONS"])
    def api_upload():
        if request.method == "OPTIONS":
            return jsonify({}), 200
        sid = _get_sid()
        files = request.files.getlist("files")
        if not files:
            return jsonify({"error": "No files uploaded"}), 400
        all_events: List[NormalizedEvent] = []
        file_summary: List[Dict[str, Any]] = []
        errors: List[str] = []
        with tempfile.TemporaryDirectory() as tmpdir:
            for f in files:
                filename = os.path.basename(f.filename or "artifact")
                file_bytes = f.read()
                if not file_bytes:
                    errors.append(f"{filename}: empty file")
                    continue
                tmp_path = os.path.join(tmpdir, filename)
                with open(tmp_path, "wb") as fh:
                    fh.write(file_bytes)
                try:
                    src, evs = _parse_uploaded_file(filename, file_bytes, tmp_path)
                    if not evs:
                        errors.append(f"{filename}: no events parsed")
                        continue
                    all_events.extend(evs)
                    file_summary.append({"source": src, "events": len(evs), "file": filename})
                except Exception as exc:
                    errors.append(f"{filename}: {exc}")
        if not all_events:
            return jsonify({"error": "No events parsed from uploaded files", "details": errors}), 422
        res = run_scuba_pipeline(all_events, config=cfg, mode="upload")
        batch_results[sid] = res
        payload = res.to_dict()
        payload["upload_summary"] = file_summary
        payload["upload_errors"] = errors
        return jsonify(payload)

    @app.route("/api/clear", methods=["POST", "OPTIONS"])
    def api_clear():
        if request.method == "OPTIONS":
            return jsonify({}), 200
        sid = _get_sid()
        batch_results.pop(sid, None)
        return jsonify({"status": "cleared"})

    @app.route("/api/iocs")
    def api_iocs():
        sid = _get_sid()
        res = batch_results.get(sid) or run_scuba_pipeline(_load_demo_events(), config=cfg, mode="demo")
        data = res.to_dict()
        return jsonify({"iocs": data.get("iocs", []), "total": len(data.get("iocs", []))})

    # ── Live SSE & Polling Endpoints ───────────────────────────────────────

    @app.route("/api/live/start", methods=["POST"])
    def api_live_start():
        auth_err = _check_live_auth()
        if auth_err:
            return auth_err
        sid = _get_sid()
        body = request.get_json(silent=True) or {}
        mode = str(body.get("mode", "replay")).lower()
        if mode == "live" and not cfg.allow_live:
            return jsonify({"error": "Live host mode is disabled (SCUBA_ALLOW_LIVE=0)."}), 403
        speed = float(body.get("speed", cfg.replay_speed))
        sources = body.get("sources")
        sess = _get_session(sid)
        sess.start(mode=mode, speed=speed, sources=sources)
        resp = make_response(jsonify(sess.status_payload()))
        resp.set_cookie("scuba_sid", sid, httponly=True, samesite="Lax")
        return resp

    @app.route("/api/live/stop", methods=["POST"])
    def api_live_stop():
        sid = _get_sid()
        sess = _get_session(sid)
        sess.stop()
        return jsonify(sess.status_payload())

    @app.route("/api/live/pause", methods=["POST"])
    def api_live_pause():
        sid = _get_sid()
        sess = _get_session(sid)
        sess.pause()
        return jsonify(sess.status_payload())

    @app.route("/api/live/resume", methods=["POST"])
    def api_live_resume():
        sid = _get_sid()
        sess = _get_session(sid)
        sess.resume()
        return jsonify(sess.status_payload())

    @app.route("/api/live/speed", methods=["POST"])
    def api_live_speed():
        sid = _get_sid()
        body = request.get_json(silent=True) or {}
        speed = float(body.get("speed", 5.0))
        sess = _get_session(sid)
        sess.set_speed(speed)
        return jsonify(sess.status_payload())

    @app.route("/api/live/status")
    def api_live_status():
        sid = _get_sid()
        sess = _get_session(sid)
        payload = sess.status_payload()
        payload["snapshot"] = sess.engine.snapshot()
        return jsonify(payload)

    @app.route("/api/live/poll")
    def api_live_poll():
        sid = _get_sid()
        since = int(request.args.get("since", 0))
        sess = _get_session(sid)
        items = sess.poll_since(since)
        return jsonify({
            "items": items,
            "status": sess.status_payload(),
            "last_id": items[-1]["id"] if items else since,
        })

    @app.route("/api/stream")
    def api_stream():
        sid = _get_sid()
        sess = _get_session(sid)
        last_id = int(request.headers.get("Last-Event-ID") or request.args.get("since") or 0)

        def generate():
            nonlocal last_id
            hello = {
                "server_time": datetime.now(timezone.utc).isoformat(),
                "mode": sess.mode,
                "allow_live": cfg.allow_live,
                "sid": sid,
            }
            yield f"event: hello\ndata: {json.dumps(hello)}\n\n"
            while True:
                items = sess.wait_since(last_id, timeout=15.0)
                if not items:
                    hb = {"ts": datetime.now(timezone.utc).isoformat()}
                    yield f"event: heartbeat\ndata: {json.dumps(hb)}\n\n"
                    continue
                for m in items:
                    last_id = m["id"]
                    yield f"id: {m['id']}\nevent: {m['event']}\ndata: {json.dumps(m['data'])}\n\n"

        resp = Response(stream_with_context(generate()), mimetype="text/event-stream")
        resp.headers["Cache-Control"] = "no-cache"
        resp.headers["X-Accel-Buffering"] = "no"
        resp.set_cookie("scuba_sid", sid, httponly=True, samesite="Lax")
        return resp

    return app
