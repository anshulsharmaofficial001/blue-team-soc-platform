"""Proactive Threat Hunting playbooks for hypothesis-driven SIEM queries."""

from __future__ import annotations

from aegissoc.models import NormalizedEvent
from aegissoc.siem.store import SIEMStore

HUNT_PLAYBOOKS = {
    "encoded_powershell": {
        "hypothesis": "Adversaries may use Base64-encoded PowerShell (-enc / IEX) to evade CLI logging.",
        "mitre": "T1059.001",
        "keyword": "-enc",
    },
    "credential_access": {
        "hypothesis": "Attackers may attempt LSASS / Mimikatz / /etc/shadow credential harvesting.",
        "mitre": "T1003",
        "keyword": "mimikatz",
    },
    "webshell_rce": {
        "hypothesis": "Web servers may be exploited via SQLi or PHP webshell primitives.",
        "mitre": "T1505.003",
        "keyword": "eval($_POST",
    },
    "honeypot_scanners": {
        "hypothesis": "External scanners interacting with Cowrie honeypot reveal active TTPs.",
        "mitre": "T1046",
        "keyword": "cowrie",
    },
}


class ThreatHunter:
    """Execute saved threat hunting playbooks or ad-hoc keyword hunts."""

    def __init__(self, store: SIEMStore) -> None:
        self.store = store

    def run_playbook(self, name: str) -> dict:
        pb = HUNT_PLAYBOOKS.get(name)
        if not pb:
            return {"error": f"Unknown playbook: {name}", "available": list(HUNT_PLAYBOOKS.keys())}
        hits = self.store.hunt_events(pb["keyword"])
        return {
            "playbook": name,
            "hypothesis": pb["hypothesis"],
            "mitre": pb["mitre"],
            "hit_count": len(hits),
            "events": [e.model_dump() for e in hits],
        }

    def ad_hoc_hunt(self, keyword: str) -> list[NormalizedEvent]:
        return self.store.hunt_events(keyword)
