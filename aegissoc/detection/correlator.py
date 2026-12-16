"""Stateful correlation and UEBA anomaly detection engine."""

from __future__ import annotations

from collections import defaultdict, deque

from aegissoc.models import Alert, NormalizedEvent


class CorrelationEngine:
    """Detect multi-event attack chains such as brute-force compromise and port scans."""

    def __init__(self, brute_force_threshold: int = 5, port_scan_threshold: int = 4) -> None:
        self.brute_force_threshold = brute_force_threshold
        self.port_scan_threshold = port_scan_threshold
        self._failed_logins: dict[str, deque[str]] = defaultdict(lambda: deque(maxlen=50))
        self._seen_ports: dict[str, set[int]] = defaultdict(set)
        self._alerted_bf: set[str] = set()
        self._alerted_scan: set[str] = set()

    def process(self, event: NormalizedEvent) -> list[Alert]:
        """Evaluate an incoming event against stateful correlation windows."""
        alerts: list[Alert] = []
        src_ip = event.src_ip
        if not src_ip:
            return alerts

        # 1. Authentication Brute-Force & Account Compromise Correlation (T1110.001)
        if event.event_category == "authentication":
            if event.outcome == "failure":
                self._failed_logins[src_ip].append(event.event_id)
                if len(self._failed_logins[src_ip]) >= self.brute_force_threshold and src_ip not in self._alerted_bf:
                    self._alerted_bf.add(src_ip)
                    alerts.append(
                        Alert(
                            rule_id="corr-brute-force-001",
                            rule_title="SSH/Auth Brute Force Attack Detected",
                            engine="correlation",
                            severity="high",
                            risk_score=82,
                            mitre_tactic="Credential Access",
                            mitre_technique="T1110.001",
                            host_name=event.host_name,
                            src_ip=src_ip,
                            user_name=event.user_name,
                            description=(
                                f"Detected {len(self._failed_logins[src_ip])} failed authentication attempts "
                                f"from {src_ip} targeting host {event.host_name}."
                            ),
                            event_ids=list(self._failed_logins[src_ip]),
                        )
                    )
            elif event.outcome == "success" and len(self._failed_logins[src_ip]) >= self.brute_force_threshold:
                alerts.append(
                    Alert(
                        rule_id="corr-account-compromise-002",
                        rule_title="Successful Login After Brute Force (Account Compromise)",
                        engine="correlation",
                        severity="critical",
                        risk_score=96,
                        mitre_tactic="Initial Access",
                        mitre_technique="T1078",
                        host_name=event.host_name,
                        src_ip=src_ip,
                        user_name=event.user_name,
                        description=(
                            f"CRITICAL: IP {src_ip} succeeded login as '{event.user_name}' immediately after "
                            f"{len(self._failed_logins[src_ip])} failed attempts."
                        ),
                        event_ids=list(self._failed_logins[src_ip]) + [event.event_id],
                    )
                )

        # 2. Network Port Scan / Reconnaissance Correlation (T1046)
        if event.dst_port is not None and event.event_category in {"network", "deception"}:
            self._seen_ports[src_ip].add(event.dst_port)
            if len(self._seen_ports[src_ip]) >= self.port_scan_threshold and src_ip not in self._alerted_scan:
                self._alerted_scan.add(src_ip)
                alerts.append(
                    Alert(
                        rule_id="corr-port-scan-003",
                        rule_title="Multi-Port Network Reconnaissance / Scan",
                        engine="ueba",
                        severity="medium",
                        risk_score=72,
                        mitre_tactic="Discovery",
                        mitre_technique="T1046",
                        host_name=event.host_name,
                        src_ip=src_ip,
                        description=(
                            f"Source IP {src_ip} probed {len(self._seen_ports[src_ip])} distinct destination ports "
                            f"({sorted(self._seen_ports[src_ip])})."
                        ),
                        event_ids=[event.event_id],
                    )
                )

        return alerts
