"""SQLite-backed SIEM store for events, alerts, incidents, blocked IPs, and SOAR logs."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from aegissoc.models import Alert, Incident, NormalizedEvent, utc_now_iso


class SIEMStore:
    """Thread-safe local SIEM persistence layer."""

    def __init__(self, db_path: str | Path = "data/aegissoc.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    source_type TEXT NOT NULL,
                    event_category TEXT,
                    event_action TEXT,
                    outcome TEXT,
                    host_name TEXT,
                    user_name TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    dst_port INTEGER,
                    process_name TEXT,
                    command_line TEXT,
                    payload TEXT,
                    data_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);

                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    rule_id TEXT NOT NULL,
                    rule_title TEXT NOT NULL,
                    engine TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    mitre_tactic TEXT,
                    mitre_technique TEXT,
                    host_name TEXT,
                    src_ip TEXT,
                    status TEXT NOT NULL,
                    data_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    picerl_stage TEXT NOT NULL,
                    data_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS blocked_ips (
                    ip TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    blocked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS isolated_hosts (
                    host_name TEXT PRIMARY KEY,
                    reason TEXT NOT NULL,
                    isolated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS soar_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    playbook TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    details TEXT
                );
                """
            )

    def save_event(self, event: NormalizedEvent) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO events
                (event_id, timestamp, source_type, event_category, event_action, outcome,
                 host_name, user_name, src_ip, dst_ip, dst_port, process_name, command_line, payload, data_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.timestamp,
                    event.source_type,
                    event.event_category,
                    event.event_action,
                    event.outcome,
                    event.host_name,
                    event.user_name,
                    event.src_ip,
                    event.dst_ip,
                    event.dst_port,
                    event.process_name,
                    event.command_line,
                    event.payload,
                    event.model_dump_json(),
                ),
            )

    def save_alert(self, alert: Alert) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO alerts
                (alert_id, created_at, rule_id, rule_title, engine, severity, risk_score,
                 mitre_tactic, mitre_technique, host_name, src_ip, status, data_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.created_at,
                    alert.rule_id,
                    alert.rule_title,
                    alert.engine,
                    alert.severity,
                    alert.risk_score,
                    alert.mitre_tactic,
                    alert.mitre_technique,
                    alert.host_name,
                    alert.src_ip,
                    alert.status,
                    alert.model_dump_json(),
                ),
            )

    def save_incident(self, incident: Incident) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO incidents
                (incident_id, created_at, updated_at, title, severity, picerl_stage, data_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident.incident_id,
                    incident.created_at,
                    incident.updated_at,
                    incident.title,
                    incident.severity,
                    incident.picerl_stage,
                    incident.model_dump_json(),
                ),
            )

    def block_ip(self, ip: str, reason: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO blocked_ips (ip, reason, blocked_at) VALUES (?, ?, ?)",
                (ip, reason, utc_now_iso()),
            )

    def isolate_host(self, host_name: str, reason: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO isolated_hosts (host_name, reason, isolated_at) VALUES (?, ?, ?)",
                (host_name, reason, utc_now_iso()),
            )

    def log_soar_action(self, playbook: str, action: str, target: str, status: str, details: str = "") -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO soar_audit (timestamp, playbook, action, target, status, details)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (utc_now_iso(), playbook, action, target, status, details),
            )

    def list_events(self, limit: int = 100, src_ip: str | None = None) -> list[NormalizedEvent]:
        with self._connect() as conn:
            if src_ip:
                rows = conn.execute(
                    "SELECT data_json FROM events WHERE src_ip = ? ORDER BY timestamp DESC LIMIT ?",
                    (src_ip, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT data_json FROM events ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [NormalizedEvent.model_validate_json(r["data_json"]) for r in rows]

    def list_alerts(self, limit: int = 100) -> list[Alert]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT data_json FROM alerts ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [Alert.model_validate_json(r["data_json"]) for r in rows]

    def list_incidents(self, limit: int = 50) -> list[Incident]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT data_json FROM incidents ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [Incident.model_validate_json(r["data_json"]) for r in rows]

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT data_json FROM incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return Incident.model_validate_json(row["data_json"]) if row else None

    def list_blocked_ips(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT ip, reason, blocked_at FROM blocked_ips ORDER BY blocked_at DESC").fetchall()
        return [dict(r) for r in rows]

    def list_isolated_hosts(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT host_name, reason, isolated_at FROM isolated_hosts ORDER BY isolated_at DESC").fetchall()
        return [dict(r) for r in rows]

    def list_soar_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT timestamp, playbook, action, target, status, details FROM soar_audit ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def hunt_events(self, keyword: str, limit: int = 100) -> list[NormalizedEvent]:
        """Search events across command_line, payload, event_action, and src_ip."""
        pattern = f"%{keyword}%"
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT data_json FROM events
                WHERE command_line LIKE ? OR payload LIKE ? OR event_action LIKE ? OR src_ip LIKE ? OR host_name LIKE ?
                ORDER BY timestamp DESC LIMIT ?
                """,
                (pattern, pattern, pattern, pattern, pattern, limit),
            ).fetchall()
        return [NormalizedEvent.model_validate_json(r["data_json"]) for r in rows]

    def get_metrics(self) -> dict[str, Any]:
        with self._connect() as conn:
            total_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            critical_alerts = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE severity IN ('high', 'critical')"
            ).fetchone()[0]
            total_incidents = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            blocked_count = conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0]
            isolated_count = conn.execute("SELECT COUNT(*) FROM isolated_hosts").fetchone()[0]

            mitre_rows = conn.execute(
                "SELECT mitre_technique, COUNT(*) as cnt FROM alerts GROUP BY mitre_technique"
            ).fetchall()
            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
            ).fetchall()

        incidents = self.list_incidents(limit=100)
        avg_mttd = round(sum(i.mttd_seconds for i in incidents) / len(incidents), 2) if incidents else 0.0
        avg_mttr = round(sum(i.mttr_seconds for i in incidents) / len(incidents), 2) if incidents else 0.0

        return {
            "total_events": total_events,
            "total_alerts": total_alerts,
            "critical_alerts": critical_alerts,
            "total_incidents": total_incidents,
            "blocked_ips": blocked_count,
            "isolated_hosts": isolated_count,
            "avg_mttd_seconds": avg_mttd,
            "avg_mttr_seconds": avg_mttr,
            "mitre_breakdown": {r["mitre_technique"]: r["cnt"] for r in mitre_rows},
            "severity_breakdown": {r["severity"]: r["cnt"] for r in sev_rows},
        }
