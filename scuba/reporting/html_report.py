"""
SCUBA Forensics - HTML Report Generator
Generates standalone HTML reports with inline CSS/JS
"""

import json
import os
import re
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional


from scuba.analysis.iocs import extract_iocs  # noqa: E402,F401


def _safe_str(v: Any) -> str:
    if v is None:
        return ""
    return str(v)


def _fmt_dt(dt: Any) -> str:
    if dt is None:
        return ""
    if isinstance(dt, datetime):
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    return str(dt)


def _short_ts(dt: Any) -> str:
    if dt is None:
        return ""
    if isinstance(dt, datetime):
        return dt.strftime("%H:%M")
    s = str(dt)
    # Try to extract HH:MM
    m = re.search(r'(\d{2}:\d{2})', s)
    return m.group(1) if m else s


def _get_attr(obj: Any, *keys: str, default="") -> Any:
    """Get attribute from dataclass or dict."""
    for key in keys:
        if isinstance(obj, dict):
            if key in obj:
                return obj[key]
        else:
            val = getattr(obj, key, None)
            if val is not None:
                return val
    return default


class HtmlReportGenerator:
    """
    Generates standalone HTML forensic reports with inline CSS/JS.
    No external dependencies required.
    """

    VERSION = "1.0.0"

    def generate(
        self,
        timeline: List[Any],
        clusters: List[Any],
        flags: List[Any],
        stats: Dict[str, Any],
        meta: Dict[str, Any],
        output_path: str
    ) -> str:
        """
        Generate HTML report.

        Args:
            timeline: List of NormalizedEvent objects (chronological)
            clusters: List of CorrelatedCluster objects
            flags: List of ForensicFlag objects
            stats: Dict with keys: total_events, sources, num_clusters, num_flags
            meta: Dict with keys: host, analyst, case_number, date
            output_path: File path to save the HTML

        Returns:
            HTML string
        """
        iocs = extract_iocs(timeline, flags)
        attack_chain = self._build_attack_chain(timeline, clusters)
        threat_level = self._compute_threat_level(flags)
        generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        html = self._render_html(
            timeline=timeline,
            clusters=clusters,
            flags=flags,
            stats=stats,
            meta=meta,
            iocs=iocs,
            attack_chain=attack_chain,
            threat_level=threat_level,
            generated_at=generated_at
        )

        # Save to file
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return html

    def _compute_threat_level(self, flags: List[Any]) -> str:
        for flag in flags:
            sev = _get_attr(flag, "severity")
            if str(sev).upper() == "CRITICAL":
                return "CRITICAL"
        for flag in flags:
            sev = _get_attr(flag, "severity")
            if str(sev).upper() == "HIGH":
                return "HIGH"
        return "MEDIUM"

    def _build_attack_chain(self, timeline: List[Any], clusters: List[Any]) -> List[Dict]:
        """Build a simplified attack chain for the diagram."""
        chain = []
        # Pick highest-confidence cluster events
        if clusters:
            top = sorted(clusters, key=lambda c: float(_get_attr(c, "confidence", default=0.0)), reverse=True)
            top10 = top[:10]
            events_seen = set()
            for cluster in top10:
                events = _get_attr(cluster, "events", default=[])
                for ev in events:
                    eid = _get_attr(ev, "event_id", default=id(ev))
                    if eid in events_seen:
                        continue
                    events_seen.add(eid)
                    chain.append({
                        "ts": _short_ts(_get_attr(ev, "timestamp_utc")),
                        "desc": _safe_str(_get_attr(ev, "description")),
                        "source": _safe_str(_get_attr(ev, "source")),
                        "event_type": _safe_str(_get_attr(ev, "event_type")),
                    })
        # Fallback: use timeline
        if not chain and timeline:
            for ev in timeline[:12]:
                chain.append({
                    "ts": _short_ts(_get_attr(ev, "timestamp_utc")),
                    "desc": _safe_str(_get_attr(ev, "description")),
                    "source": _safe_str(_get_attr(ev, "source")),
                    "event_type": _safe_str(_get_attr(ev, "event_type")),
                })
        # Sort by ts
        chain.sort(key=lambda x: x.get("ts", ""))
        return chain[:12]

    def _escape(self, s: str) -> str:
        if not s:
            return ""
        return (str(s)
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;")
                .replace("'", "&#39;"))

    def _threat_badge(self, level: str) -> str:
        colors = {"CRITICAL": "#ff2020", "HIGH": "#ff6600", "MEDIUM": "#ffaa00", "LOW": "#00cc66"}
        color = colors.get(level.upper(), "#888")
        return f'<span class="threat-badge" style="background:{color}">{level}</span>'

    def _sev_color(self, sev: str) -> str:
        colors = {"CRITICAL": "#ff2020", "HIGH": "#ff6600", "MEDIUM": "#ffaa00", "LOW": "#00cc66"}
        return colors.get(str(sev).upper(), "#aaa")

    def _source_badge(self, source: str) -> str:
        badge_colors = {
            "browser_history": "#4a90d9",
            "dns_logs": "#7b68ee",
            "network_logs": "#e67e22",
            "system_logs": "#27ae60",
        }
        color = badge_colors.get(source, "#555")
        label = source.replace("_", " ").upper()
        return f'<span class="source-badge" style="background:{color}">{self._escape(label)}</span>'

    def _render_attack_chain_svg(self, chain: List[Dict]) -> str:
        """Render SVG attack chain diagram."""
        if not chain:
            return "<p style='color:#888'>No attack chain data available.</p>"

        n = len(chain)
        box_w = 160
        box_h = 70
        gap = 40
        arrow_w = 30
        total_w = n * (box_w + arrow_w + gap) + 40
        svg_h = box_h + 100

        # Colors by source
        src_colors = {
            "browser_history": "#4a90d9",
            "dns_logs": "#7b68ee",
            "network_logs": "#e67e22",
            "system_logs": "#27ae60",
        }

        parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="{svg_h}" '
                 f'viewBox="0 0 {total_w} {svg_h}" style="font-family:monospace;overflow-x:auto">']

        x = 20
        for i, step in enumerate(chain):
            src = step.get("source", "")
            color = src_colors.get(src, "#555")
            ts = self._escape(step.get("ts", ""))
            desc = self._escape(step.get("desc", ""))
            # Truncate desc
            if len(desc) > 22:
                desc = desc[:20] + "…"

            # Box
            parts.append(
                f'<rect x="{x}" y="20" width="{box_w}" height="{box_h}" rx="6" '
                f'fill="{color}" fill-opacity="0.25" stroke="{color}" stroke-width="2"/>'
            )
            # Timestamp
            parts.append(
                f'<text x="{x + box_w//2}" y="38" text-anchor="middle" '
                f'fill="{color}" font-size="11" font-weight="bold">{ts}</text>'
            )
            # Description (wrap at ~20 chars)
            words = desc.split()
            line1, line2 = [], []
            cur = line1
            cur_len = 0
            for w in words:
                if cur_len + len(w) > 20 and cur is line1:
                    cur = line2
                    cur_len = 0
                cur.append(w)
                cur_len += len(w) + 1
            parts.append(
                f'<text x="{x + box_w//2}" y="55" text-anchor="middle" '
                f'fill="#ffffff" font-size="10">{" ".join(line1)}</text>'
            )
            if line2:
                parts.append(
                    f'<text x="{x + box_w//2}" y="68" text-anchor="middle" '
                    f'fill="#ffffff" font-size="10">{" ".join(line2)}</text>'
                )

            # Source label
            src_label = src.replace("_", " ").upper()[:10]
            parts.append(
                f'<text x="{x + box_w//2}" y="96" text-anchor="middle" '
                f'fill="{color}" font-size="9">{self._escape(src_label)}</text>'
            )

            # Arrow to next
            if i < n - 1:
                ax = x + box_w
                parts.append(
                    f'<line x1="{ax}" y1="55" x2="{ax + arrow_w + gap - 10}" y2="55" '
                    f'stroke="#888" stroke-width="2"/>'
                )
                # Arrowhead
                ax2 = ax + arrow_w + gap - 8
                parts.append(
                    f'<polygon points="{ax2},50 {ax2+8},55 {ax2},60" fill="#888"/>'
                )

            x += box_w + arrow_w + gap

        parts.append("</svg>")
        return "\n".join(parts)

    def _render_html(
        self,
        timeline, clusters, flags, stats, meta, iocs,
        attack_chain, threat_level, generated_at
    ) -> str:
        # --- CSS ---
        css = """
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
  background: #0a0a0f;
  color: #e0e0e0;
  font-family: 'Segoe UI', system-ui, -apple-system, monospace;
  font-size: 14px;
  line-height: 1.6;
}
a { color: #4a90d9; text-decoration: none; }
h1, h2, h3 { font-weight: 700; }

/* Cover */
.cover {
  background: linear-gradient(135deg, #0a0a0f 0%, #1a0a1a 50%, #0a0f1a 100%);
  border-bottom: 3px solid #ff2020;
  padding: 60px 40px 40px;
  text-align: center;
  position: relative;
  overflow: hidden;
}
.cover::before {
  content: '';
  position: absolute;
  top: 0; left: 0; right: 0; bottom: 0;
  background: repeating-linear-gradient(
    0deg,
    transparent,
    transparent 2px,
    rgba(255,0,0,0.03) 2px,
    rgba(255,0,0,0.03) 4px
  );
  pointer-events: none;
}
.cover-logo {
  font-size: 48px;
  font-weight: 900;
  letter-spacing: 8px;
  color: #ff2020;
  text-shadow: 0 0 30px rgba(255,32,32,0.5);
  margin-bottom: 8px;
}
.cover-sub {
  font-size: 16px;
  color: #888;
  letter-spacing: 4px;
  text-transform: uppercase;
  margin-bottom: 40px;
}
.cover-meta {
  display: inline-block;
  background: rgba(255,255,255,0.05);
  border: 1px solid #333;
  border-radius: 8px;
  padding: 20px 40px;
  margin: 0 auto;
  text-align: left;
}
.cover-meta table { border-collapse: collapse; }
.cover-meta td { padding: 4px 20px 4px 0; color: #aaa; }
.cover-meta td:first-child { color: #666; font-size: 12px; letter-spacing: 1px; text-transform: uppercase; }
.threat-badge {
  display: inline-block;
  padding: 4px 16px;
  border-radius: 4px;
  font-weight: 700;
  font-size: 13px;
  letter-spacing: 2px;
  color: #fff;
  box-shadow: 0 0 15px currentColor;
}

/* Navigation */
.nav {
  background: #111118;
  border-bottom: 1px solid #222;
  padding: 12px 40px;
  position: sticky;
  top: 0;
  z-index: 100;
  display: flex;
  gap: 20px;
  overflow-x: auto;
}
.nav a {
  color: #666;
  font-size: 12px;
  letter-spacing: 1px;
  text-transform: uppercase;
  white-space: nowrap;
  padding: 4px 0;
  border-bottom: 2px solid transparent;
  transition: all 0.2s;
}
.nav a:hover { color: #ff4040; border-bottom-color: #ff4040; }

/* Sections */
.section {
  padding: 40px;
  border-bottom: 1px solid #1a1a2a;
  max-width: 1400px;
  margin: 0 auto;
}
.section-title {
  font-size: 20px;
  font-weight: 700;
  color: #ff4040;
  letter-spacing: 2px;
  text-transform: uppercase;
  margin-bottom: 24px;
  padding-bottom: 12px;
  border-bottom: 1px solid #2a1a1a;
  display: flex;
  align-items: center;
  gap: 12px;
}
.section-title::before {
  content: '';
  display: inline-block;
  width: 4px;
  height: 24px;
  background: #ff2020;
  border-radius: 2px;
}

/* Stats table */
.stats-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
  gap: 16px;
  margin-bottom: 32px;
}
.stat-card {
  background: #111118;
  border: 1px solid #2a2a3a;
  border-radius: 8px;
  padding: 20px;
  text-align: center;
}
.stat-num {
  font-size: 36px;
  font-weight: 900;
  color: #ff4040;
  font-family: monospace;
}
.stat-label {
  font-size: 11px;
  color: #666;
  letter-spacing: 2px;
  text-transform: uppercase;
  margin-top: 4px;
}
.narrative {
  background: #111118;
  border-left: 4px solid #ff4040;
  padding: 16px 20px;
  border-radius: 0 8px 8px 0;
  color: #ccc;
  line-height: 1.8;
}

/* Attack chain diagram */
.chain-container {
  overflow-x: auto;
  background: #0d0d15;
  border: 1px solid #2a2a3a;
  border-radius: 8px;
  padding: 20px;
}

/* Tables */
.data-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}
.data-table th {
  background: #111118;
  color: #666;
  font-size: 11px;
  letter-spacing: 1px;
  text-transform: uppercase;
  padding: 10px 12px;
  text-align: left;
  border-bottom: 2px solid #2a2a3a;
}
.data-table td {
  padding: 8px 12px;
  border-bottom: 1px solid #1a1a2a;
  vertical-align: top;
  font-family: monospace;
  font-size: 12px;
}
.data-table tr:hover td { background: #111120; }
.data-table .ts { color: #7b68ee; white-space: nowrap; }
.data-table .bytes { color: #e67e22; text-align: right; }
.data-table .desc { color: #ccc; }
.source-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 3px;
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.5px;
  color: #fff;
}

/* Clusters */
.cluster {
  background: #111118;
  border: 1px solid #2a2a3a;
  border-radius: 8px;
  margin-bottom: 12px;
  overflow: hidden;
}
.cluster-header {
  padding: 14px 18px;
  cursor: pointer;
  display: flex;
  justify-content: space-between;
  align-items: center;
  user-select: none;
  transition: background 0.2s;
}
.cluster-header:hover { background: #1a1a28; }
.cluster-title { font-weight: 700; color: #e0e0e0; font-family: monospace; }
.cluster-meta { font-size: 11px; color: #666; display: flex; gap: 16px; }
.cluster-body { display: none; padding: 0 18px 14px; }
.cluster-body.open { display: block; }
.conf-bar {
  display: inline-block;
  height: 6px;
  background: linear-gradient(90deg, #ff2020, #ffaa00);
  border-radius: 3px;
  vertical-align: middle;
  margin-left: 8px;
}

/* Flags */
.flag {
  border-left: 4px solid;
  padding: 12px 16px;
  margin-bottom: 10px;
  border-radius: 0 8px 8px 0;
  background: rgba(255,255,255,0.03);
}
.flag-title { font-weight: 700; font-family: monospace; }
.flag-desc { font-size: 12px; color: #aaa; margin-top: 4px; }

/* IOC table */
.ioc-type {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 3px;
  font-size: 10px;
  font-weight: 700;
  background: #2a2a3a;
  color: #aaa;
  letter-spacing: 1px;
}

/* Footer */
.footer {
  background: #0d0d15;
  border-top: 1px solid #1a1a2a;
  padding: 20px 40px;
  text-align: center;
  color: #444;
  font-size: 11px;
  letter-spacing: 1px;
}

/* Scrollbar */
::-webkit-scrollbar { width: 6px; height: 6px; }
::-webkit-scrollbar-track { background: #0a0a0f; }
::-webkit-scrollbar-thumb { background: #333; border-radius: 3px; }
::-webkit-scrollbar-thumb:hover { background: #555; }

/* Responsive */
@media (max-width: 768px) {
  .cover { padding: 30px 20px; }
  .section { padding: 20px; }
  .nav { padding: 12px 20px; }
}
"""

        # --- JS ---
        js = """
function toggleCluster(id) {
  var body = document.getElementById('cluster-body-' + id);
  var icon = document.getElementById('cluster-icon-' + id);
  if (body) {
    body.classList.toggle('open');
    if (icon) icon.textContent = body.classList.contains('open') ? '▲' : '▼';
  }
}

// Smooth scroll for nav
document.addEventListener('DOMContentLoaded', function() {
  document.querySelectorAll('.nav a').forEach(function(a) {
    a.addEventListener('click', function(e) {
      var target = document.querySelector(this.getAttribute('href'));
      if (target) {
        e.preventDefault();
        target.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    });
  });
});
"""

        # --- Cover ---
        host = self._escape(str(meta.get("host", "Unknown")))
        analyst = self._escape(str(meta.get("analyst", "Unknown")))
        date = self._escape(str(meta.get("date", generated_at[:10])))
        case_num = self._escape(str(meta.get("case_number", "N/A")))

        cover_html = f"""
<div class="cover">
  <div class="cover-logo">SCUBA</div>
  <div class="cover-sub">Forensic Investigation Report</div>
  <div class="cover-meta">
    <table>
      <tr><td>CASE</td><td>{case_num}</td></tr>
      <tr><td>HOST</td><td>{host}</td></tr>
      <tr><td>ANALYST</td><td>{analyst}</td></tr>
      <tr><td>DATE</td><td>{date}</td></tr>
      <tr><td>THREAT LEVEL</td><td>{self._threat_badge(threat_level)}</td></tr>
    </table>
  </div>
</div>
"""

        # --- Nav ---
        nav_html = """
<nav class="nav">
  <a href="#summary">Executive Summary</a>
  <a href="#chain">Attack Chain</a>
  <a href="#timeline">Timeline</a>
  <a href="#clusters">Clusters</a>
  <a href="#flags">Flags &amp; Anomalies</a>
  <a href="#iocs">IOCs</a>
</nav>
"""

        # --- Executive Summary ---
        total_events = stats.get("total_events", len(timeline))
        sources_count = stats.get("sources", 0)
        num_clusters = stats.get("num_clusters", len(clusters))
        num_flags = stats.get("num_flags", len(flags))

        # Count flags by severity
        crit_count = sum(1 for f in flags if str(_get_attr(f, "severity")).upper() == "CRITICAL")
        high_count = sum(1 for f in flags if str(_get_attr(f, "severity")).upper() == "HIGH")
        med_count = sum(1 for f in flags if str(_get_attr(f, "severity")).upper() == "MEDIUM")

        narrative = self._build_narrative(timeline, flags, stats, threat_level)

        summary_html = f"""
<div id="summary" class="section">
  <h2 class="section-title">Executive Summary</h2>
  <div class="stats-grid">
    <div class="stat-card">
      <div class="stat-num">{total_events}</div>
      <div class="stat-label">Events Analysed</div>
    </div>
    <div class="stat-card">
      <div class="stat-num">{sources_count}</div>
      <div class="stat-label">Data Sources</div>
    </div>
    <div class="stat-card">
      <div class="stat-num">{num_clusters}</div>
      <div class="stat-label">Correlated Clusters</div>
    </div>
    <div class="stat-card">
      <div class="stat-num">{num_flags}</div>
      <div class="stat-label">Anomalies Flagged</div>
    </div>
    <div class="stat-card">
      <div class="stat-num" style="color:#ff2020">{crit_count}</div>
      <div class="stat-label">Critical Flags</div>
    </div>
    <div class="stat-card">
      <div class="stat-num" style="color:#ff6600">{high_count}</div>
      <div class="stat-label">High Flags</div>
    </div>
  </div>
  <div class="narrative">{self._escape(narrative)}</div>
</div>
"""

        # --- Attack Chain Diagram ---
        svg = self._render_attack_chain_svg(attack_chain)
        chain_html = f"""
<div id="chain" class="section">
  <h2 class="section-title">Attack Chain Diagram</h2>
  <div class="chain-container">
    {svg}
  </div>
</div>
"""

        # --- Timeline ---
        rows = []
        for ev in timeline[:200]:  # Limit to 200 for perf
            ts = self._escape(_fmt_dt(_get_attr(ev, "timestamp_utc")))
            source = str(_get_attr(ev, "source"))
            desc = self._escape(str(_get_attr(ev, "description")))
            bytes_sent = _get_attr(ev, "bytes_sent", default=0)
            bs = f"{int(bytes_sent):,}" if bytes_sent else "—"
            rows.append(f"""
<tr>
  <td class="ts">{ts}</td>
  <td>{self._source_badge(source)}</td>
  <td class="desc">{desc}</td>
  <td class="bytes">{bs}</td>
</tr>""")

        timeline_html = f"""
<div id="timeline" class="section">
  <h2 class="section-title">Chronological Event Timeline</h2>
  <div style="overflow-x:auto">
  <table class="data-table">
    <thead>
      <tr>
        <th>Timestamp (UTC)</th>
        <th>Source</th>
        <th>Description</th>
        <th>Bytes Sent</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows) if rows else '<tr><td colspan="4" style="color:#666;text-align:center">No events</td></tr>'}
    </tbody>
  </table>
  </div>
</div>
"""

        # --- Clusters ---
        cluster_items = []
        top_clusters = sorted(
            clusters,
            key=lambda c: float(_get_attr(c, "confidence", default=0.0)),
            reverse=True
        )[:10]

        for i, cluster in enumerate(top_clusters):
            conf = float(_get_attr(cluster, "confidence", default=0.0))
            conf_pct = int(conf * 100)
            conf_bar_w = max(10, conf_pct)
            domain = self._escape(str(_get_attr(cluster, "pivot_key", "domain", default="unknown")))
            events = _get_attr(cluster, "events", default=[])
            n_ev = len(events)

            event_rows = []
            for ev in events[:20]:
                ts = self._escape(_fmt_dt(_get_attr(ev, "timestamp_utc")))
                desc = self._escape(str(_get_attr(ev, "description")))
                source = str(_get_attr(ev, "source"))
                event_rows.append(f"""
<tr>
  <td class="ts">{ts}</td>
  <td>{self._source_badge(source)}</td>
  <td class="desc">{desc}</td>
</tr>""")

            cluster_items.append(f"""
<div class="cluster">
  <div class="cluster-header" onclick="toggleCluster({i})">
    <div>
      <span class="cluster-title">{domain}</span>
      <span class="conf-bar" style="width:{conf_bar_w}px"></span>
      <span style="color:#888;font-size:11px;margin-left:8px">{conf_pct}% confidence</span>
    </div>
    <div class="cluster-meta">
      <span>{n_ev} events</span>
      <span id="cluster-icon-{i}">▼</span>
    </div>
  </div>
  <div id="cluster-body-{i}" class="cluster-body">
    <table class="data-table">
      <thead><tr><th>Timestamp</th><th>Source</th><th>Description</th></tr></thead>
      <tbody>{"".join(event_rows) if event_rows else '<tr><td colspan="3" style="color:#666">No events</td></tr>'}</tbody>
    </table>
  </div>
</div>""")

        clusters_html = f"""
<div id="clusters" class="section">
  <h2 class="section-title">Correlated Evidence Clusters (Top 10)</h2>
  {"".join(cluster_items) if cluster_items else '<p style="color:#666">No clusters found.</p>'}
</div>
"""

        # --- Flags ---
        flag_items = []
        for flag in flags:
            sev = str(_get_attr(flag, "severity", default="MEDIUM")).upper()
            color = self._sev_color(sev)
            flag_type = self._escape(str(_get_attr(flag, "rule", "flag_type", "flag_id", default="UNKNOWN")))
            desc = self._escape(str(_get_attr(flag, "description")))
            ts = self._escape(_fmt_dt(_get_attr(flag, "timestamp_utc")))
            flag_items.append(f"""
<div class="flag" style="border-color:{color}">
  <div class="flag-title" style="color:{color}">[{sev}] {flag_type}</div>
  <div class="flag-desc">{desc}</div>
  {f'<div style="color:#555;font-size:11px;margin-top:4px">{ts}</div>' if ts else ''}
</div>""")

        flags_html = f"""
<div id="flags" class="section">
  <h2 class="section-title">Forensic Gaps &amp; Anomalies</h2>
  {"".join(flag_items) if flag_items else '<p style="color:#666">No anomalies detected.</p>'}
</div>
"""

        # --- IOCs ---
        ioc_rows = []
        ioc_colors = {
            "DOMAIN": "#7b68ee",
            "IP": "#e67e22",
            "URL": "#4a90d9",
            "FILE_HASH": "#27ae60",
            "REGISTRY": "#c0392b",
        }
        for ioc in iocs:
            ioc_type = ioc.get("type", "UNKNOWN")
            color = ioc_colors.get(ioc_type, "#555")
            value = self._escape(str(ioc.get("value", "")))
            context = self._escape(str(ioc.get("context", "")))
            sev = str(ioc.get("severity", "MEDIUM")).upper()
            sev_color = self._sev_color(sev)
            ioc_rows.append(f"""
<tr>
  <td><span class="ioc-type" style="background:{color}20;color:{color}">{self._escape(ioc_type)}</span></td>
  <td style="font-family:monospace;word-break:break-all">{value}</td>
  <td style="color:#888">{context}</td>
  <td style="color:{sev_color}">{sev}</td>
</tr>""")

        iocs_html = f"""
<div id="iocs" class="section">
  <h2 class="section-title">Indicators of Compromise (IOCs)</h2>
  <div style="overflow-x:auto">
  <table class="data-table">
    <thead>
      <tr><th>Type</th><th>Value</th><th>Context</th><th>Severity</th></tr>
    </thead>
    <tbody>
      {"".join(ioc_rows) if ioc_rows else '<tr><td colspan="4" style="color:#666;text-align:center">No IOCs extracted.</td></tr>'}
    </tbody>
  </table>
  </div>
</div>
"""

        # --- Footer ---
        footer_html = f"""
<div class="footer">
  SCUBA FORENSICS v{self.VERSION} &nbsp;|&nbsp;
  Generated: {self._escape(generated_at)} &nbsp;|&nbsp;
  Confidential — For Authorized Use Only
</div>
"""

        # --- Assemble ---
        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SCUBA Forensic Report — {case_num}</title>
<style>
{css}
</style>
</head>
<body>
{cover_html}
{nav_html}
{summary_html}
{chain_html}
{timeline_html}
{clusters_html}
{flags_html}
{iocs_html}
{footer_html}
<script>
{js}
</script>
</body>
</html>"""

        return html

    def _build_narrative(self, timeline, flags, stats, threat_level):
        """Build an executive narrative paragraph."""
        total = stats.get("total_events", len(timeline))
        num_clusters = stats.get("num_clusters", 0)
        num_flags = stats.get("num_flags", len(flags))
        sources = stats.get("sources", 0)

        crit = [f for f in flags if str(_get_attr(f, "severity")).upper() == "CRITICAL"]
        high = [f for f in flags if str(_get_attr(f, "severity")).upper() == "HIGH"]

        narrative = (
            f"Analysis of {total} events across {sources} data sources identified {num_clusters} correlated evidence clusters "
            f"and {num_flags} forensic anomalies. "
        )

        if threat_level == "CRITICAL":
            narrative += (
                "The investigation reveals a CRITICAL threat posture indicating a likely successful multi-stage attack. "
            )
        elif threat_level == "HIGH":
            narrative += (
                "The investigation reveals a HIGH threat posture with significant indicators of compromise. "
            )

        if crit:
            desc = str(_get_attr(crit[0], "description"))[:120]
            narrative += f"The most severe finding: {desc}. "

        if high:
            narrative += f"Additionally, {len(high)} high-severity anomalies were detected requiring immediate investigation. "

        narrative += (
            "All Indicators of Compromise (IOCs) are catalogued in the IOC section below. "
            "Recommend immediate isolation of affected systems and preservation of all forensic artifacts."
        )
        return narrative
