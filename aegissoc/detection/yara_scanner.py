"""Pure-Python YARA-compatible signature scanner for payloads, commands, and files."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from aegissoc.models import Alert, NormalizedEvent

_RULE_RE = re.compile(r"rule\s+(?P<name>\w+)\s*\{(?P<body>.*?)\}", re.DOTALL)
_STRING_RE = re.compile(r'\$\w+\s*=\s*"(?P<val>(?:\\.|[^"\\])*)"')
_META_RE = re.compile(r'(?P<key>\w+)\s*=\s*"(?P<val>[^"]*)"')


@dataclass
class YaraRule:
    name: str
    description: str
    severity: str
    mitre_technique: str
    strings: list[str]


class YaraScanner:
    """Scan event payloads and command lines against .yar signature rules."""

    def __init__(self, rules_dir: str | Path | None = None) -> None:
        default_dir = Path(__file__).parent / "yara_rules"
        self.rules_dir = Path(rules_dir) if rules_dir else default_dir
        self.rules: list[YaraRule] = self._load_rules()

    def _load_rules(self) -> list[YaraRule]:
        parsed: list[YaraRule] = []
        if not self.rules_dir.exists():
            return parsed

        for yar_file in sorted(self.rules_dir.glob("*.yar")):
            content = yar_file.read_text(encoding="utf-8")
            for match in _RULE_RE.finditer(content):
                body = match.group("body")
                meta = {m.group("key"): m.group("val") for m in _META_RE.finditer(body)}
                strings = [
                    m.group("val").replace("\\\\", "\\")
                    for m in _STRING_RE.finditer(body)
                ]
                if strings:
                    parsed.append(
                        YaraRule(
                            name=match.group("name"),
                            description=meta.get("description", "YARA signature match"),
                            severity=meta.get("severity", "high"),
                            mitre_technique=meta.get("mitre_technique", "T1059"),
                            strings=strings,
                        )
                    )
        return parsed

    def scan_event(self, event: NormalizedEvent) -> list[Alert]:
        """Scan event command_line and payload for YARA signature matches."""
        haystack = " ".join(filter(None, [event.command_line, event.payload, event.url]))
        if not haystack:
            return []

        alerts: list[Alert] = []
        haystack_low = haystack.lower()
        for rule in self.rules:
            if any(sig.lower() in haystack_low for sig in rule.strings):
                sev = rule.severity if rule.severity in {"low", "medium", "high", "critical"} else "high"
                alerts.append(
                    Alert(
                        rule_id=f"yara-{rule.name.lower()}",
                        rule_title=f"YARA Match: {rule.name}",
                        engine="yara",
                        severity=sev,  # type: ignore[arg-type]
                        risk_score=90 if sev == "critical" else 78,
                        mitre_tactic="Execution",
                        mitre_technique=rule.mitre_technique,
                        host_name=event.host_name,
                        src_ip=event.src_ip,
                        user_name=event.user_name,
                        description=rule.description,
                        event_ids=[event.event_id],
                    )
                )
        return alerts
