"""Minimal, zero-dependency local SecOps Web Dashboard for TriageGuard."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>TriageGuard — SecOps Triage & Vulnerability Dashboard</title>
  <style>
    :root { --bg:#0b101b; --card:#131a29; --border:#233049; --text:#e6edf7; --muted:#94a3b8;
            --red:#f43f5e; --amber:#f59e0b; --green:#10b981; --blue:#38bdf8; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
    header { padding:18px 28px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
    header h1 { margin:0; font-size:1.3rem; }
    header p { margin:3px 0 0; color:var(--muted); font-size:0.86rem; }
    main { max-width:1180px; margin:0 auto; padding:22px 28px 50px; }
    .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:14px; margin-bottom:20px; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:18px; }
    .kpi-label { font-size:0.76rem; text-transform:uppercase; color:var(--muted); letter-spacing:0.5px; }
    .kpi-val { font-size:1.7rem; font-weight:700; margin-top:4px; }
    .red{color:var(--red)} .green{color:var(--green)} .blue{color:var(--blue)} .amber{color:var(--amber)}
    button, a.btn { background:var(--blue); color:#04111f; border:none; border-radius:7px; padding:8px 14px; font-weight:700; cursor:pointer; text-decoration:none; font-size:0.85rem; }
    a.btn.sec { background:var(--card); color:var(--text); border:1px solid var(--border); }
    table { width:100%; border-collapse:collapse; font-size:0.85rem; }
    th, td { text-align:left; padding:9px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
    th { color:var(--muted); font-size:0.75rem; text-transform:uppercase; }
    .badge { padding:2px 8px; border-radius:999px; font-size:0.72rem; font-weight:700; display:inline-block; }
    .CRITICAL { background:rgba(244,63,94,0.2); color:var(--red); }
    .HIGH { background:rgba(245,158,11,0.2); color:var(--amber); }
    .MEDIUM { background:rgba(56,189,248,0.2); color:var(--blue); }
    .LOW { background:rgba(16,185,129,0.2); color:var(--green); }
    pre { background:#080c14; border:1px solid var(--border); border-radius:8px; padding:12px; overflow-x:auto; font-size:0.79rem; color:#cbd5e1; }
    .step { padding:6px 0; border-bottom:1px dashed var(--border); font-size:0.84rem; }
    .step:last-child { border-bottom:none; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>TriageGuard — SecOps Triage, Posture & IR Pipeline</h1>
      <p id="meta">Loading latest triage run...</p>
    </div>
    <div style="display:flex;gap:10px;">
      <a class="btn sec" href="/api/sarif" target="_blank">SARIF v2.1</a>
      <button id="rerun" onclick="rerun()">Re-Run Pipeline</button>
    </div>
  </header>
  <main>
    <div class="kpis" id="kpis"></div>
    <div id="incidents-area"></div>
    <div class="card">
      <h2 style="margin-top:0;font-size:1.05rem;">Prioritized Vulnerabilities & Cloud Misconfigurations (CISA KEV + Context Risk)</h2>
      <table>
        <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>CVSS</th><th>KEV</th><th>Context Score</th><th>NIST / SOC 2</th></tr></thead>
        <tbody id="findings-body"></tbody>
      </table>
    </div>
    <div class="card">
      <h2 style="margin-top:0;font-size:1.05rem;">Closed-Loop Remediation Diffs (Verified Re-Scan)</h2>
      <div id="diffs-area"></div>
    </div>
  </main>
  <script>
    function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}
    async function load(){
      const res = await fetch('/api/result');
      render(await res.json());
    }
    async function rerun(){
      const b = document.getElementById('rerun'); b.disabled=true; b.textContent='Running...';
      try { const res = await fetch('/api/run',{method:'POST'}); render(await res.json()); }
      finally { b.disabled=false; b.textContent='Re-Run Pipeline'; }
    }
    function render(d){
      document.getElementById('meta').textContent =
        `Triage Mode: ${d.triage.triage_mode} (${d.triage.model})  •  Scanner: ${d.scan.scanner_engine}`;
      document.getElementById('kpis').innerHTML = `
        <div class="card" style="margin:0"><div class="kpi-label">Alert Noise Reduction</div>
          <div class="kpi-val blue">${d.detection.raw_events_processed} → ${d.triage.incidents_triaged}</div>
          <div style="color:var(--muted);font-size:0.8rem">${d.triage.true_positives} critical intrusion, ${d.triage.noise_suppressed} blocked noise</div></div>
        <div class="card" style="margin:0"><div class="kpi-label">Before Remediation</div>
          <div class="kpi-val red">${d.remediation.before_total_findings} Findings</div>
          <div style="color:var(--muted);font-size:0.8rem">${d.remediation.before_critical} Critical • ${d.remediation.before_kev} CISA KEV</div></div>
        <div class="card" style="margin:0"><div class="kpi-label">After Verified Fix</div>
          <div class="kpi-val green">${d.remediation.after_total_findings} Findings</div>
          <div style="color:var(--muted);font-size:0.8rem">Re-scan verified clean: ${d.remediation.verified_clean}</div></div>
      `;
      document.getElementById('incidents-area').innerHTML = d.triage.incidents.map(inc => `
        <div class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
            <h2 style="margin:0;font-size:1.05rem;">${esc(inc.incident_id)}: ${esc(inc.title)}</h2>
            <span class="badge ${esc(inc.severity)}">${esc(inc.triage.verdict)}</span>
          </div>
          <p style="font-size:0.88rem;color:#cbd5e1;">${esc(inc.triage.executive_summary)}</p>
          <div style="font-size:0.8rem;color:var(--muted);margin-bottom:10px;">
            <strong>MITRE:</strong> ${esc(inc.mitre_attack.join(' | '))}<br/>
            <strong>Compliance:</strong> ${esc(inc.nist_csf.join(', '))} • ${esc(inc.soc2.join(', '))} • ${esc(inc.pci_dss.join(', '))}
          </div>
          <strong>Correlated Timeline:</strong>
          ${inc.timeline.map(ev => `<div class="step"><code>${esc(ev.timestamp)}</code> <span class="badge ${esc(ev.severity)}">${esc(ev.source)}</span> <strong>${esc(ev.title)}</strong> — ${esc(ev.evidence)}</div>`).join('')}
          <div style="margin-top:10px;"><strong>Human-Approved Containment Plan:</strong></div>
          ${(inc.triage.containment_actions||[]).map(c => `<div class="step">Step ${c.step} (${c.requires_human_approval?'APPROVAL REQUIRED':'AUTO-SAFE'}): ${esc(c.action)}<br/><code>${esc(c.command)}</code></div>`).join('')}
        </div>
      `).join('');

      document.getElementById('findings-body').innerHTML = d.scan.findings.map(f => `
        <tr>
          <td><code>${esc(f.id)}</code></td>
          <td><strong>${esc(f.title)}</strong><br/><span style="color:var(--muted);font-size:0.78rem;">${esc(f.remediation_hint)}</span></td>
          <td><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span></td>
          <td>${f.cvss}</td>
          <td>${f.in_cisa_kev ? '<span class="badge CRITICAL">KEV</span>' : 'No'}</td>
          <td><strong>${f.contextual_risk_score}</strong></td>
          <td style="font-size:0.78rem;">${esc(f.nist_csf.split(' ')[0])}<br/>${esc(f.soc2.split(' ')[0])}</td>
        </tr>
      `).join('');

      document.getElementById('diffs-area').innerHTML = Object.entries(d.remediation.diffs).map(([name, diff]) => `
        <div style="margin-bottom:12px;"><strong>${esc(name)}</strong><pre>${esc(diff)}</pre></div>
      `).join('');
    }
    load();
  </script>
</body>
</html>
"""


def serve_dashboard(
    run_fn: Callable[[], Dict[str, Any]],
    output_dir: Path,
    host: str = "127.0.0.1",
    port: int = 8085,
) -> None:
    result_path = output_dir / "triage_result.json"
    if not result_path.exists():
        run_fn()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
            return

        def _json(self, data: Dict[str, Any], code: int = 200) -> None:
            raw = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/index.html"):
                body = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/api/result":
                self._json(json.loads(result_path.read_text(encoding="utf-8")))
            elif self.path == "/api/sarif":
                sarif_p = output_dir / "triageguard.sarif.json"
                self._json(json.loads(sarif_p.read_text(encoding="utf-8")) if sarif_p.exists() else {}, 200)
            else:
                self._json({"error": "not found"}, 404)

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/api/run":
                self._json(run_fn())
            else:
                self._json({"error": "not found"}, 404)

    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"TriageGuard Dashboard running at http://{host}:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped TriageGuard Dashboard.")
    finally:
        srv.server_close()
