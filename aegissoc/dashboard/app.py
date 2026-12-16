"""FastAPI SOC Dashboard & REST API for AegisSOC."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

from aegissoc.hunting.hunter import HUNT_PLAYBOOKS, ThreatHunter
from aegissoc.pipeline import AegisPipeline
from aegissoc.purple_team.simulator import PurpleTeamSimulator

DB_PATH = os.getenv("AEGISSOC_DB_PATH", "data/aegissoc.db")
pipeline = AegisPipeline(db_path=DB_PATH)
hunter = ThreatHunter(pipeline.store)
simulator = PurpleTeamSimulator(pipeline)

app = FastAPI(
    title="AegisSOC — Blue Team SIEM, Detection & SOAR Platform",
    version="1.0.0",
)


class IngestRequest(BaseModel):
    source_type: str
    raw_log: dict[str, Any] | str


@app.get("/", response_class=HTMLResponse)
def soc_dashboard() -> str:
    """Render the live dark-mode SOC Console."""
    return _DASHBOARD_HTML


@app.get("/api/metrics")
def get_metrics() -> dict[str, Any]:
    return pipeline.store.get_metrics()


@app.get("/api/alerts")
def get_alerts(limit: int = 50) -> list[dict[str, Any]]:
    return [a.model_dump() for a in pipeline.store.list_alerts(limit=limit)]


@app.get("/api/incidents")
def get_incidents(limit: int = 30) -> list[dict[str, Any]]:
    return [i.model_dump() for i in pipeline.store.list_incidents(limit=limit)]


@app.get("/api/incidents/{incident_id}/report", response_class=PlainTextResponse)
def get_incident_report(incident_id: str) -> str:
    path = pipeline.dfir.generate_markdown_report(incident_id)
    if not path:
        raise HTTPException(status_code=404, detail="Incident not found")
    return path.read_text(encoding="utf-8")


@app.patch("/api/incidents/{incident_id}/stage")
def update_incident_stage(incident_id: str, stage: str) -> dict[str, Any]:
    inc = pipeline.dfir.update_stage(incident_id, stage)
    if not inc:
        raise HTTPException(status_code=400, detail="Invalid incident ID or PICERL stage")
    return inc.model_dump()


@app.get("/api/report/executive", response_class=PlainTextResponse)
def get_executive_report() -> str:
    return pipeline.dfir.generate_executive_summary()


@app.get("/api/assets")
def get_assets() -> list[dict[str, Any]]:
    return pipeline.assets.list_assets()


@app.get("/api/soar/audit")
def get_soar_audit() -> dict[str, Any]:
    return {
        "blocked_ips": pipeline.store.list_blocked_ips(),
        "isolated_hosts": pipeline.store.list_isolated_hosts(),
        "audit_log": pipeline.store.list_soar_audit(),
    }


@app.get("/api/hunt")
def run_hunt(q: str = "", playbook: str = "") -> dict[str, Any]:
    if playbook:
        return hunter.run_playbook(playbook)
    events = hunter.ad_hoc_hunt(q) if q else pipeline.store.list_events(limit=25)
    return {"keyword": q, "hit_count": len(events), "events": [e.model_dump() for e in events]}


@app.get("/api/hunt/playbooks")
def list_playbooks() -> dict[str, Any]:
    return HUNT_PLAYBOOKS


@app.post("/api/ingest")
def ingest_log(req: IngestRequest) -> dict[str, Any]:
    event, alerts = pipeline.ingest(req.source_type, req.raw_log)
    return {
        "event_id": event.event_id,
        "alerts_triggered": len(alerts),
        "alerts": [a.model_dump() for a in alerts],
    }


@app.post("/api/simulate")
def run_purple_team_simulation() -> dict[str, Any]:
    return simulator.run_all_scenarios()


_DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AegisSOC — Blue Team Operations Console</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans">
  <header class="border-b border-slate-800 bg-slate-900/80 px-6 py-4 flex flex-wrap items-center justify-between gap-4">
    <div>
      <h1 class="text-2xl font-bold text-cyan-400 tracking-tight">🛡️ AegisSOC — Blue Team Operations Console</h1>
      <p class="text-xs text-slate-400">SIEM • Sigma & YARA • Asset/CVE Context • CTI • SOAR • PICERL DFIR</p>
    </div>
    <div class="flex flex-wrap gap-3">
      <button onclick="runSimulation()" class="bg-rose-600 hover:bg-rose-500 text-white text-sm font-semibold px-4 py-2 rounded-lg transition">
        ⚡ Run Purple Team Simulation
      </button>
      <a href="/api/report/executive" target="_blank" class="bg-emerald-700 hover:bg-emerald-600 text-white text-sm font-semibold px-4 py-2 rounded-lg transition">
        📊 Executive Shift Report
      </a>
      <button onclick="refreshAll()" class="bg-slate-800 hover:bg-slate-700 text-slate-200 text-sm px-4 py-2 rounded-lg transition">
        ↻ Refresh
      </button>
    </div>
  </header>

  <main class="max-w-7xl mx-auto p-6 space-y-6">
    <!-- KPIs -->
    <section class="grid grid-cols-2 md:grid-cols-6 gap-4" id="kpis"></section>

    <!-- Visual Analytics Charts -->
    <section class="grid grid-cols-1 md:grid-cols-2 gap-6">
      <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
        <h2 class="text-sm font-semibold text-slate-200 mb-2">📈 Alert Severity Distribution</h2>
        <div class="h-48"><canvas id="sevChart"></canvas></div>
      </div>
      <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
        <h2 class="text-sm font-semibold text-slate-200 mb-2">🎯 MITRE ATT&CK Detections by Technique</h2>
        <div class="h-48"><canvas id="mitreChart"></canvas></div>
      </div>
    </section>

    <!-- Threat Hunting Bar -->
    <section class="bg-slate-900 border border-slate-800 rounded-xl p-4">
      <div class="flex flex-wrap gap-3 items-center">
        <span class="text-sm font-semibold text-cyan-300">🔍 Threat Hunting:</span>
        <input id="huntInput" type="text" placeholder="Search command_line, IP, payload (e.g. mimikatz, -enc, UNION)..."
          class="flex-1 min-w-[240px] bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:border-cyan-500" />
        <button onclick="runHunt()" class="bg-cyan-600 hover:bg-cyan-500 text-white text-sm px-4 py-1.5 rounded-lg">Hunt</button>
      </div>
      <div id="huntResults" class="mt-3 text-xs text-slate-300 hidden"></div>
    </section>

    <!-- Alerts & MITRE -->
    <div class="grid grid-cols-1 lg:grid-cols-3 gap-6">
      <section class="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-4">
        <h2 class="text-lg font-semibold text-slate-100 mb-3">🚨 Recent Detections & Alerts</h2>
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead class="text-slate-400 border-b border-slate-800">
              <tr>
                <th class="py-2">Severity</th>
                <th>Rule / Engine</th>
                <th>MITRE</th>
                <th>Host / Src IP</th>
                <th>Risk</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody id="alertsTable" class="divide-y divide-slate-800/70"></tbody>
          </table>
        </div>
      </section>

      <section class="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
        <div>
          <h2 class="text-lg font-semibold text-slate-100 mb-2">🎯 MITRE ATT&CK Coverage</h2>
          <div id="mitreList" class="space-y-1.5 text-xs"></div>
        </div>
        <div>
          <h2 class="text-lg font-semibold text-slate-100 mb-2">🔒 SOAR Containment</h2>
          <div id="soarList" class="space-y-1.5 text-xs text-slate-300"></div>
        </div>
      </section>
    </div>

    <!-- Incidents -->
    <section class="bg-slate-900 border border-slate-800 rounded-xl p-4">
      <h2 class="text-lg font-semibold text-slate-100 mb-3">📁 PICERL Incident Cases & DFIR</h2>
      <div id="incidentsList" class="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs"></div>
    </section>

    <!-- Asset & CVE Inventory -->
    <section class="bg-slate-900 border border-slate-800 rounded-xl p-4">
      <h2 class="text-lg font-semibold text-slate-100 mb-3">🖥️ Monitored Asset & CVE Vulnerability Inventory</h2>
      <div id="assetsList" class="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs"></div>
    </section>
  </main>

  <script>
    let sevChartInstance = null;
    let mitreChartInstance = null;

    const sevBadge = (s) => {
      const map = {
        critical: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
        high: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
        medium: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40',
        low: 'bg-sky-500/20 text-sky-300 border-sky-500/40'
      };
      return `<span class="px-2 py-0.5 rounded border ${map[s] || map.low} uppercase font-semibold">${s}</span>`;
    };

    function renderCharts(metrics) {
      const sevData = metrics.severity_breakdown || {};
      const mitreData = metrics.mitre_breakdown || {};

      if (sevChartInstance) sevChartInstance.destroy();
      sevChartInstance = new Chart(document.getElementById('sevChart'), {
        type: 'doughnut',
        data: {
          labels: Object.keys(sevData),
          datasets: [{
            data: Object.values(sevData),
            backgroundColor: ['#f43f5e', '#f59e0b', '#eab308', '#38bdf8'],
            borderWidth: 0
          }]
        },
        options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'right', labels: { color: '#cbd5e1' } } } }
      });

      if (mitreChartInstance) mitreChartInstance.destroy();
      mitreChartInstance = new Chart(document.getElementById('mitreChart'), {
        type: 'bar',
        data: {
          labels: Object.keys(mitreData),
          datasets: [{
            label: 'Detections',
            data: Object.values(mitreData),
            backgroundColor: '#06b6d4',
            borderRadius: 4
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: { ticks: { color: '#94a3b8' }, grid: { display: false } },
            y: { ticks: { color: '#94a3b8', stepSize: 1 }, grid: { color: '#1e293b' } }
          }
        }
      });
    }

    async function setStage(id, stage) {
      await fetch(`/api/incidents/${id}/stage?stage=${encodeURIComponent(stage)}`, { method: 'PATCH' });
      await refreshAll();
    }

    async function refreshAll() {
      const [metrics, alerts, incidents, soar, assets] = await Promise.all([
        fetch('/api/metrics').then(r => r.json()),
        fetch('/api/alerts?limit=25').then(r => r.json()),
        fetch('/api/incidents?limit=10').then(r => r.json()),
        fetch('/api/soar/audit').then(r => r.json()),
        fetch('/api/assets').then(r => r.json())
      ]);

      renderCharts(metrics);

      const kpis = [
        ['Total Events', metrics.total_events, 'text-cyan-400'],
        ['Total Alerts', metrics.total_alerts, 'text-amber-400'],
        ['Critical/High', metrics.critical_alerts, 'text-rose-400'],
        ['Incidents', metrics.total_incidents, 'text-purple-400'],
        ['Blocked IPs', metrics.blocked_ips, 'text-emerald-400'],
        ['Avg MTTD / MTTR', `${metrics.avg_mttd_seconds}s / ${metrics.avg_mttr_seconds}s`, 'text-sky-400']
      ];
      document.getElementById('kpis').innerHTML = kpis.map(([label, val, cls]) => `
        <div class="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div class="text-xs text-slate-400">${label}</div>
          <div class="text-xl font-bold mt-1 ${cls}">${val}</div>
        </div>
      `).join('');

      document.getElementById('alertsTable').innerHTML = alerts.map(a => `
        <tr class="hover:bg-slate-800/40">
          <td class="py-2">${sevBadge(a.severity)}</td>
          <td><div class="font-medium text-slate-200">${a.rule_title}</div><div class="text-slate-400">${a.engine.toUpperCase()} • ${a.cti_summary}</div></td>
          <td class="font-mono text-cyan-300">${a.mitre_technique}</td>
          <td>${a.host_name}<br/><span class="text-slate-400 font-mono">${a.src_ip || '-'}</span></td>
          <td class="font-bold">${a.risk_score}/100</td>
          <td class="uppercase text-emerald-400 font-semibold">${a.status}</td>
        </tr>
      `).join('') || '<tr><td colspan="6" class="py-4 text-center text-slate-500">No alerts yet. Click "Run Purple Team Simulation" to test detections!</td></tr>';

      const mitreEntries = Object.entries(metrics.mitre_breakdown || {});
      document.getElementById('mitreList').innerHTML = mitreEntries.map(([tech, cnt]) => `
        <div class="flex justify-between bg-slate-950 px-3 py-1.5 rounded border border-slate-800">
          <span class="font-mono text-cyan-300">${tech}</span>
          <span class="font-semibold text-slate-200">${cnt} hits</span>
        </div>
      `).join('') || '<div class="text-slate-500">No MITRE techniques triggered yet.</div>';

      const blocked = (soar.blocked_ips || []).map(b => `<div class="bg-rose-950/40 border border-rose-900/50 px-2.5 py-1.5 rounded">🚫 Blocked IP: <span class="font-mono text-rose-300">${b.ip}</span></div>`);
      const isolated = (soar.isolated_hosts || []).map(h => `<div class="bg-amber-950/40 border border-amber-900/50 px-2.5 py-1.5 rounded">🔒 Isolated Host: <span class="font-mono text-amber-300">${h.host_name}</span></div>`);
      document.getElementById('soarList').innerHTML = [...blocked, ...isolated].join('') || '<div class="text-slate-500">No active containments.</div>';

      document.getElementById('incidentsList').innerHTML = incidents.map(inc => `
        <div class="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1.5">
          <div class="flex justify-between items-center">
            <span class="font-mono font-bold text-cyan-300">${inc.incident_id}</span>
            ${sevBadge(inc.severity)}
          </div>
          <div class="font-semibold text-slate-100">${inc.title}</div>
          <div class="text-slate-400">Stage: <span class="text-emerald-400 font-semibold">${inc.picerl_stage}</span> • Hosts: ${inc.affected_hosts.join(', ')}</div>
          <div class="text-slate-400">SOAR: ${inc.soar_actions.join(' → ') || 'None'}</div>
          <div class="flex flex-wrap gap-2 pt-1 items-center">
            <a href="/api/incidents/${inc.incident_id}/report" target="_blank" class="text-cyan-400 hover:underline">📄 DFIR Report</a>
            <button onclick="setStage('${inc.incident_id}', 'Eradication')" class="bg-slate-800 hover:bg-slate-700 px-2 py-0.5 rounded text-slate-200">→ Eradication</button>
            <button onclick="setStage('${inc.incident_id}', 'Recovery')" class="bg-slate-800 hover:bg-slate-700 px-2 py-0.5 rounded text-slate-200">→ Recovery</button>
            <button onclick="setStage('${inc.incident_id}', 'Lessons Learned')" class="bg-emerald-900/60 hover:bg-emerald-800 px-2 py-0.5 rounded text-emerald-200">✓ Close</button>
          </div>
        </div>
      `).join('') || '<div class="text-slate-500">No incidents opened yet.</div>';

      document.getElementById('assetsList').innerHTML = assets.map(a => `
        <div class="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
          <div class="flex justify-between items-center">
            <span class="font-mono font-bold text-slate-100">${a.host_name}</span>
            ${sevBadge(a.criticality)}
          </div>
          <div class="text-slate-400">${a.ip_address} • ${a.os_type}</div>
          <div class="text-slate-400">Ports: <span class="font-mono text-cyan-300">${a.open_ports.join(', ')}</span></div>
          <div class="text-rose-300 font-mono">${a.known_cves.length ? 'CVEs: ' + a.known_cves.join(', ') : '✅ No Known CVEs'}</div>
        </div>
      `).join('');
    }

    async function runSimulation() {
      await fetch('/api/simulate', { method: 'POST' });
      await refreshAll();
    }

    async function runHunt() {
      const q = document.getElementById('huntInput').value;
      const res = await fetch(`/api/hunt?q=${encodeURIComponent(q)}`).then(r => r.json());
      const box = document.getElementById('huntResults');
      box.classList.remove('hidden');
      box.innerHTML = `<div class="font-semibold text-cyan-300 mb-1">Found ${res.hit_count} matching events:</div>` +
        res.events.slice(0, 5).map(e => `<div class="font-mono bg-slate-950 p-2 rounded border border-slate-800 mb-1">[${e.source_type}] ${e.host_name} (${e.src_ip || '-'}) → ${e.command_line || e.payload || e.event_action}</div>`).join('');
    }

    refreshAll();
  </script>
</body>
</html>
"""
