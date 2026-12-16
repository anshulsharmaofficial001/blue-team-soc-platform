"""Comprehensive end-to-end test suite for AegisSOC Blue Team Platform."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from aegissoc.collectors.watcher import replay_jsonl
from aegissoc.dashboard.app import app
from aegissoc.pipeline import AegisPipeline
from aegissoc.purple_team.simulator import PurpleTeamSimulator


def test_purple_team_end_to_end(tmp_path: Path) -> None:
    db_file = tmp_path / "test_soc.db"
    pipeline = AegisPipeline(db_path=db_file)
    pipeline.dfir.evidence_dir = tmp_path / "evidence"
    pipeline.dfir.reports_dir = tmp_path / "reports"
    pipeline.dfir.evidence_dir.mkdir(parents=True, exist_ok=True)
    pipeline.dfir.reports_dir.mkdir(parents=True, exist_ok=True)

    sim = PurpleTeamSimulator(pipeline)
    result = sim.run_all_scenarios()

    assert result["events_ingested"] == 14
    assert result["alerts_generated"] >= 7

    metrics = result["metrics"]
    assert metrics["total_incidents"] >= 4
    assert metrics["blocked_ips"] >= 3
    assert metrics["isolated_hosts"] >= 1
    assert "T1059.001" in metrics["mitre_breakdown"]
    assert "T1003" in metrics["mitre_breakdown"]
    assert "T1110.001" in metrics["mitre_breakdown"]


def test_dfir_chain_of_custody_and_report(tmp_path: Path) -> None:
    pipeline = AegisPipeline(db_path=tmp_path / "dfir.db")
    pipeline.dfir.evidence_dir = tmp_path / "evidence"
    pipeline.dfir.reports_dir = tmp_path / "reports"
    pipeline.dfir.evidence_dir.mkdir(parents=True, exist_ok=True)
    pipeline.dfir.reports_dir.mkdir(parents=True, exist_ok=True)

    _, alerts = pipeline.ingest(
        "sysmon",
        {
            "host_name": "win-dc-01",
            "src_ip": "185.220.101.42",
            "process_name": "cmd.exe",
            "command_line": "mimikatz.exe sekurlsa::logonpasswords",
        },
    )
    assert len(alerts) == 1
    incidents = pipeline.store.list_incidents()
    assert len(incidents) == 1
    inc = incidents[0]
    assert len(inc.evidence_hashes) == 1

    report_path = pipeline.dfir.generate_markdown_report(inc.incident_id)
    assert report_path is not None
    assert report_path.exists()
    assert "Chain of Custody" in report_path.read_text(encoding="utf-8")


def test_dashboard_api_endpoints() -> None:
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    assert "AegisSOC" in resp.text

    metrics_resp = client.get("/api/metrics")
    assert metrics_resp.status_code == 200
    assert "total_events" in metrics_resp.json()

    sim_resp = client.post("/api/simulate")
    assert sim_resp.status_code == 200
    assert sim_resp.json()["alerts_generated"] >= 7

    assets_resp = client.get("/api/assets")
    assert assets_resp.status_code == 200
    assert len(assets_resp.json()) >= 4

    exec_resp = client.get("/api/report/executive")
    assert exec_resp.status_code == 200
    assert "Executive Shift Handover Report" in exec_resp.text

    incidents = client.get("/api/incidents").json()
    inc_id = incidents[0]["incident_id"]
    stage_resp = client.patch(f"/api/incidents/{inc_id}/stage?stage=Eradication")
    assert stage_resp.status_code == 200
    assert stage_resp.json()["picerl_stage"] == "Eradication"


def test_jsonl_replay_and_asset_cve_context(tmp_path: Path) -> None:
    pipeline = AegisPipeline(db_path=tmp_path / "replay.db")
    pipeline.dfir.evidence_dir = tmp_path / "evidence"
    pipeline.dfir.reports_dir = tmp_path / "reports"
    pipeline.dfir.evidence_dir.mkdir(parents=True, exist_ok=True)
    pipeline.dfir.reports_dir.mkdir(parents=True, exist_ok=True)

    count = replay_jsonl(pipeline, "samples/attack_logs.jsonl")
    assert count == 4
    alerts = pipeline.store.list_alerts()
    assert len(alerts) >= 4
    assert any("Unpatched CVEs" in a.cti_summary for a in alerts)
