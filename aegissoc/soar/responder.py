"""SOAR (Security Orchestration, Automation & Response) Playbook Runner."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import requests
import yaml

from aegissoc.dfir.case_manager import DFIRCaseManager
from aegissoc.models import Alert
from aegissoc.siem.store import SIEMStore


class SOARResponder:
    """Execute automated containment playbooks based on risk score and MITRE technique."""

    def __init__(
        self,
        store: SIEMStore,
        dfir: DFIRCaseManager,
        playbooks_path: str | Path = "configs/playbooks.yaml",
    ) -> None:
        self.store = store
        self.dfir = dfir
        self.playbooks_path = Path(playbooks_path)
        self.playbooks: list[dict[str, Any]] = self._load_playbooks()
        self.webhook_url = os.getenv("ALERT_WEBHOOK_URL", "").strip()

    def _load_playbooks(self) -> list[dict[str, Any]]:
        if not self.playbooks_path.exists():
            return []
        data = yaml.safe_load(self.playbooks_path.read_text(encoding="utf-8")) or {}
        return data.get("playbooks", [])

    def handle_alert(self, alert: Alert) -> list[str]:
        """Match alert against SOAR playbooks and execute containment actions."""
        executed: list[str] = []
        created_incident = None

        for pb in self.playbooks:
            trigger = pb.get("trigger", {})
            min_score = int(trigger.get("min_risk_score", 75))
            techniques = trigger.get("mitre_techniques", [])

            if alert.risk_score >= min_score and (
                not techniques or alert.mitre_technique in techniques
            ):
                pb_name = pb.get("name", "unnamed_playbook")
                for action in pb.get("actions", []):
                    if action == "block_ip" and alert.src_ip:
                        self.store.block_ip(alert.src_ip, f"{pb_name}: {alert.rule_title}")
                        self.store.log_soar_action(pb_name, "block_ip", alert.src_ip, "executed")
                        executed.append(f"Blocked IP {alert.src_ip}")

                    elif action == "isolate_host" and alert.host_name:
                        self.store.isolate_host(alert.host_name, f"{pb_name}: {alert.rule_title}")
                        self.store.log_soar_action(pb_name, "isolate_host", alert.host_name, "executed")
                        executed.append(f"Isolated Host {alert.host_name}")

                    elif action == "create_incident":
                        created_incident = self.dfir.create_or_update_incident(alert, executed)
                        self.store.log_soar_action(pb_name, "create_incident", created_incident.incident_id, "executed")
                        executed.append(f"Opened Incident {created_incident.incident_id}")

                    elif action == "capture_evidence" and created_incident:
                        sha = self.dfir.preserve_evidence(created_incident, alert)
                        self.store.log_soar_action(pb_name, "capture_evidence", created_incident.incident_id, "executed", sha)
                        executed.append(f"Preserved Evidence (SHA256:{sha[:10]}...)")

                    elif action == "notify_soc":
                        self._send_webhook(alert, executed)
                        self.store.log_soar_action(pb_name, "notify_soc", alert.alert_id, "executed")
                        executed.append("Notified SOC")

                if executed:
                    alert.status = "contained"
                    self.store.save_alert(alert)
                break

        return executed

    def _send_webhook(self, alert: Alert, actions: list[str]) -> None:
        if not self.webhook_url:
            return
        try:
            requests.post(
                self.webhook_url,
                json={
                    "text": f"[AegisSOC] {alert.severity.upper()} | {alert.rule_title} ({alert.mitre_technique}) | Actions: {actions}"
                },
                timeout=2,
            )
        except requests.RequestException:
            pass
