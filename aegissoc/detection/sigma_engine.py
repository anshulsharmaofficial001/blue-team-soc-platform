"""Sigma YAML rule loader and evaluator for NormalizedEvent objects."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from aegissoc.models import Alert, NormalizedEvent

_SEVERITY_SCORE = {"low": 30, "medium": 55, "high": 78, "critical": 92}


class SigmaEngine:
    """Evaluate ECS-normalized events against Sigma YAML detection rules."""

    def __init__(self, rules_dir: str | Path | None = None) -> None:
        default_dir = Path(__file__).parent / "sigma_rules"
        self.rules_dir = Path(rules_dir) if rules_dir else default_dir
        self.rules: list[dict[str, Any]] = self._load_rules()

    def _load_rules(self) -> list[dict[str, Any]]:
        loaded: list[dict[str, Any]] = []
        if not self.rules_dir.exists():
            return loaded
        for rule_file in sorted(self.rules_dir.glob("*.y*ml")):
            with rule_file.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh)
                if isinstance(data, dict) and "detection" in data:
                    loaded.append(data)
        return loaded

    def evaluate(self, event: NormalizedEvent) -> list[Alert]:
        """Return all Sigma-triggered alerts for a single event."""
        alerts: list[Alert] = []
        event_dict = event.model_dump()

        for rule in self.rules:
            selection = rule.get("detection", {}).get("selection", {})
            if self._matches_selection(event_dict, selection):
                sev = rule.get("level", "medium").lower()
                mitre = rule.get("mitre", {})
                alerts.append(
                    Alert(
                        rule_id=rule.get("id", "sigma-unknown"),
                        rule_title=rule.get("title", "Sigma Detection"),
                        engine="sigma",
                        severity=sev if sev in _SEVERITY_SCORE else "medium",  # type: ignore[arg-type]
                        risk_score=_SEVERITY_SCORE.get(sev, 55),
                        mitre_tactic=mitre.get("tactic", "Unknown"),
                        mitre_technique=mitre.get("technique", "Unknown"),
                        host_name=event.host_name,
                        src_ip=event.src_ip,
                        user_name=event.user_name,
                        description=rule.get("description", ""),
                        event_ids=[event.event_id],
                    )
                )
        return alerts

    @staticmethod
    def _matches_selection(event_dict: dict[str, Any], selection: dict[str, Any]) -> bool:
        if not selection:
            return False

        for key, expected in selection.items():
            if "|" in key:
                field, modifier = key.split("|", 1)
            else:
                field, modifier = key, "equals"

            actual = event_dict.get(field)
            if actual is None:
                return False
            actual_str = str(actual)
            expected_list = expected if isinstance(expected, list) else [expected]

            if not any(SigmaEngine._match_value(actual_str, str(exp), modifier) for exp in expected_list):
                return False
        return True

    @staticmethod
    def _match_value(actual: str, expected: str, modifier: str) -> bool:
        a_low, e_low = actual.lower(), expected.lower()
        if modifier == "contains":
            return e_low in a_low
        if modifier == "startswith":
            return a_low.startswith(e_low)
        if modifier == "endswith":
            return a_low.endswith(e_low)
        if modifier == "re":
            return bool(re.search(expected, actual, re.IGNORECASE))
        return a_low == e_low
