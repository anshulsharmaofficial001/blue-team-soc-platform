"""Cyber Threat Intelligence (CTI) IOC enrichment and dynamic risk scoring."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import requests

from aegissoc.models import Alert, NormalizedEvent


class CTIEnricher:
    """Enrich alerts with IOC reputation from local threat feeds and optional live CTI APIs."""

    def __init__(self, feed_path: str | Path = "configs/local_threat_feed.json") -> None:
        self.feed_path = Path(feed_path)
        self.feed: dict[str, dict[str, Any]] = self._load_feed()
        self.abuseipdb_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
        self._cache: dict[str, dict[str, Any]] = {}

    def _load_feed(self) -> dict[str, dict[str, Any]]:
        if not self.feed_path.exists():
            return {"malicious_ips": {}, "malicious_domains": {}, "malicious_hashes": {}}
        return json.loads(self.feed_path.read_text(encoding="utf-8"))

    def lookup_ip(self, ip: str) -> dict[str, Any] | None:
        if ip in self._cache:
            return self._cache[ip]

        if ip in self.feed.get("malicious_ips", {}):
            res = self.feed["malicious_ips"][ip]
            self._cache[ip] = res
            return res

        if self.abuseipdb_key:
            try:
                resp = requests.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    headers={"Key": self.abuseipdb_key, "Accept": "application/json"},
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    timeout=3,
                )
                if resp.status_code == 200:
                    data = resp.json().get("data", {})
                    score = int(data.get("abuseConfidenceScore", 0))
                    if score > 0:
                        res = {"score": score, "category": "AbuseIPDB Report", "source": "AbuseIPDB-Live"}
                        self._cache[ip] = res
                        return res
            except requests.RequestException:
                pass
        return None

    def enrich_alert(self, alert: Alert, event: NormalizedEvent) -> Alert:
        """Extract IOCs from the event, check reputation, and adjust risk score."""
        iocs: list[str] = []
        notes: list[str] = []
        boost = 0

        if event.src_ip:
            iocs.append(f"ip:{event.src_ip}")
            intel = self.lookup_ip(event.src_ip)
            if intel:
                boost = max(boost, 15)
                notes.append(f"IP {event.src_ip} flagged ({intel['category']}, score={intel['score']}, src={intel['source']})")

        if event.domain:
            iocs.append(f"domain:{event.domain}")
            dom_intel = self.feed.get("malicious_domains", {}).get(event.domain)
            if dom_intel:
                boost = max(boost, 15)
                notes.append(f"Domain {event.domain} flagged ({dom_intel['category']}, src={dom_intel['source']})")

        if event.file_hash:
            iocs.append(f"hash:{event.file_hash}")
            hash_intel = self.feed.get("malicious_hashes", {}).get(event.file_hash)
            if hash_intel:
                boost = max(boost, 20)
                notes.append(f"Hash {event.file_hash[:12]}... flagged ({hash_intel['category']})")

        alert.iocs = iocs
        alert.risk_score = min(100, alert.risk_score + boost)
        if alert.risk_score >= 90:
            alert.severity = "critical"
        elif alert.risk_score >= 75:
            alert.severity = "high"
        alert.cti_summary = "; ".join(notes) if notes else "No prior malicious CTI match; behavioral/rule detection."
        return alert
