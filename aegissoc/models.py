"""ECS-aligned data models for AegisSOC telemetry, alerts, incidents, and SOAR."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class NormalizedEvent(BaseModel):
    """Unified Elastic Common Schema (ECS)-inspired telemetry event."""

    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: str = Field(default_factory=utc_now_iso)
    source_type: Literal["sysmon", "suricata", "cowrie", "linux_auth", "web", "custom"] = "custom"
    event_category: str = "unknown"
    event_action: str = "observed"
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    host_name: str = "unknown-host"
    user_name: str | None = None
    src_ip: str | None = None
    src_port: int | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    process_name: str | None = None
    command_line: str | None = None
    file_path: str | None = None
    file_hash: str | None = None
    domain: str | None = None
    url: str | None = None
    payload: str | None = None
    raw_log: dict[str, Any] = Field(default_factory=dict)


class Alert(BaseModel):
    """Security detection alert enriched with MITRE ATT&CK and CTI risk score."""

    alert_id: str = Field(default_factory=lambda: f"ALT-{uuid4().hex[:8].upper()}")
    created_at: str = Field(default_factory=utc_now_iso)
    rule_id: str
    rule_title: str
    engine: Literal["sigma", "yara", "correlation", "ueba"]
    severity: Literal["low", "medium", "high", "critical"]
    risk_score: int = Field(ge=0, le=100)
    mitre_tactic: str = "Unknown"
    mitre_technique: str = "Unknown"
    host_name: str = "unknown-host"
    src_ip: str | None = None
    user_name: str | None = None
    description: str
    iocs: list[str] = Field(default_factory=list)
    cti_summary: str = ""
    event_ids: list[str] = Field(default_factory=list)
    status: Literal["open", "triaged", "contained", "closed"] = "open"


class Incident(BaseModel):
    """PICERL Incident Response case."""

    incident_id: str = Field(default_factory=lambda: f"INC-{uuid4().hex[:8].upper()}")
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    picerl_stage: Literal[
        "Preparation",
        "Identification",
        "Containment",
        "Eradication",
        "Recovery",
        "Lessons Learned",
    ] = "Identification"
    mitre_techniques: list[str] = Field(default_factory=list)
    affected_hosts: list[str] = Field(default_factory=list)
    attacker_ips: list[str] = Field(default_factory=list)
    alert_ids: list[str] = Field(default_factory=list)
    soar_actions: list[str] = Field(default_factory=list)
    evidence_hashes: dict[str, str] = Field(default_factory=dict)
    mttd_seconds: float = 0.0
    mttr_seconds: float = 0.0
    notes: str = ""
