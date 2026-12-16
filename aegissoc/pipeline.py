"""End-to-end AegisSOC Blue Team Detection, Enrichment, and Response Pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from aegissoc.collectors.normalizer import LogNormalizer
from aegissoc.cti.enricher import CTIEnricher
from aegissoc.detection.correlator import CorrelationEngine
from aegissoc.detection.sigma_engine import SigmaEngine
from aegissoc.detection.yara_scanner import YaraScanner
from aegissoc.dfir.case_manager import DFIRCaseManager
from aegissoc.models import Alert, NormalizedEvent
from aegissoc.siem.store import SIEMStore
from aegissoc.soar.responder import SOARResponder
from aegissoc.vuln.scanner import AssetInventory


class AegisPipeline:
    """Orchestrates log normalization, SIEM storage, detection, CTI, SOAR, and DFIR."""

    def __init__(self, db_path: str | Path = "data/aegissoc.db") -> None:
        self.store = SIEMStore(db_path=db_path)
        self.sigma = SigmaEngine()
        self.yara = YaraScanner()
        self.correlator = CorrelationEngine()
        self.cti = CTIEnricher()
        self.assets = AssetInventory()
        self.dfir = DFIRCaseManager(self.store)
        self.soar = SOARResponder(self.store, self.dfir)

    def ingest(self, source_type: str, raw_log: dict[str, Any] | str) -> tuple[NormalizedEvent, list[Alert]]:
        """Ingest a single raw log through the complete Blue Team pipeline."""
        event = LogNormalizer.normalize(source_type, raw_log)
        self.store.save_event(event)

        raw_alerts: list[Alert] = []
        raw_alerts.extend(self.sigma.evaluate(event))
        raw_alerts.extend(self.yara.scan_event(event))
        raw_alerts.extend(self.correlator.process(event))

        final_alerts: list[Alert] = []
        for alert in raw_alerts:
            enriched = self.cti.enrich_alert(alert, event)
            ctx_boost, ctx_note = self.assets.calculate_context_boost(event.host_name)
            if ctx_boost:
                enriched.risk_score = min(100, enriched.risk_score + ctx_boost)
                enriched.cti_summary = f"{enriched.cti_summary} | Asset Context: {ctx_note}"
                if enriched.risk_score >= 90:
                    enriched.severity = "critical"
            self.store.save_alert(enriched)
            self.soar.handle_alert(enriched)
            final_alerts.append(enriched)

        return event, final_alerts
