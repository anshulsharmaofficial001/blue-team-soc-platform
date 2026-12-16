"""Multi-source log normalizer converting raw telemetry into ECS-aligned events."""

from __future__ import annotations

import re
from typing import Any

from aegissoc.models import NormalizedEvent, utc_now_iso

_SSH_FAIL_RE = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)
_SSH_OK_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+) port (?P<port>\d+)"
)


class LogNormalizer:
    """Normalize raw logs from Suricata, Cowrie, Sysmon, Linux Auth, and Web servers."""

    @staticmethod
    def normalize(source_type: str, raw: dict[str, Any] | str) -> NormalizedEvent:
        """Dispatch raw log to the appropriate source normalizer."""
        if isinstance(raw, str):
            return LogNormalizer._normalize_syslog_line(source_type, raw)

        handlers = {
            "suricata": LogNormalizer._normalize_suricata,
            "cowrie": LogNormalizer._normalize_cowrie,
            "sysmon": LogNormalizer._normalize_sysmon,
            "web": LogNormalizer._normalize_web,
        }
        handler = handlers.get(source_type, LogNormalizer._normalize_generic)
        return handler(raw, source_type)

    @staticmethod
    def _normalize_suricata(raw: dict[str, Any], _: str) -> NormalizedEvent:
        alert = raw.get("alert", {})
        return NormalizedEvent(
            timestamp=raw.get("timestamp", utc_now_iso()),
            source_type="suricata",
            event_category="network",
            event_action=alert.get("signature", raw.get("event_type", "network_alert")),
            outcome="success",
            host_name=raw.get("host", "ids-sensor-01"),
            src_ip=raw.get("src_ip"),
            src_port=raw.get("src_port"),
            dst_ip=raw.get("dest_ip") or raw.get("dst_ip"),
            dst_port=raw.get("dest_port") or raw.get("dst_port"),
            protocol=raw.get("proto"),
            domain=raw.get("dns", {}).get("rrname") if isinstance(raw.get("dns"), dict) else None,
            url=raw.get("http", {}).get("url") if isinstance(raw.get("http"), dict) else None,
            payload=raw.get("payload_printable") or alert.get("signature"),
            raw_log=raw,
        )

    @staticmethod
    def _normalize_cowrie(raw: dict[str, Any], _: str) -> NormalizedEvent:
        event_id = raw.get("eventid", "cowrie.session")
        outcome = "success" if "success" in event_id else ("failure" if "failed" in event_id else "unknown")
        return NormalizedEvent(
            timestamp=raw.get("timestamp", utc_now_iso()),
            source_type="cowrie",
            event_category="deception",
            event_action=event_id,
            outcome=outcome,
            host_name=raw.get("sensor", "honeypot-ssh-01"),
            user_name=raw.get("username"),
            src_ip=raw.get("src_ip"),
            src_port=raw.get("src_port"),
            dst_ip=raw.get("dst_ip"),
            dst_port=raw.get("dst_port", 2222),
            protocol="ssh",
            command_line=raw.get("input"),
            file_hash=raw.get("shasum"),
            url=raw.get("url"),
            payload=raw.get("input") or raw.get("message"),
            raw_log=raw,
        )

    @staticmethod
    def _normalize_sysmon(raw: dict[str, Any], _: str) -> NormalizedEvent:
        return NormalizedEvent(
            timestamp=raw.get("timestamp", utc_now_iso()),
            source_type="sysmon",
            event_category=raw.get("category", "process"),
            event_action=raw.get("action", "process_create"),
            outcome=raw.get("outcome", "success"),
            host_name=raw.get("host_name", "win-endpoint-01"),
            user_name=raw.get("user_name"),
            src_ip=raw.get("src_ip"),
            dst_ip=raw.get("dst_ip"),
            dst_port=raw.get("dst_port"),
            process_name=raw.get("process_name"),
            command_line=raw.get("command_line"),
            file_path=raw.get("file_path"),
            file_hash=raw.get("file_hash"),
            payload=raw.get("command_line") or raw.get("payload"),
            raw_log=raw,
        )

    @staticmethod
    def _normalize_web(raw: dict[str, Any], _: str) -> NormalizedEvent:
        status = int(raw.get("status", 200))
        return NormalizedEvent(
            timestamp=raw.get("timestamp", utc_now_iso()),
            source_type="web",
            event_category="web",
            event_action=f"{raw.get('method', 'GET')} {raw.get('path', '/')}",
            outcome="failure" if status >= 400 else "success",
            host_name=raw.get("host_name", "web-prod-01"),
            user_name=raw.get("user_name"),
            src_ip=raw.get("src_ip"),
            dst_port=raw.get("dst_port", 443),
            protocol="https",
            url=raw.get("url") or raw.get("path"),
            payload=raw.get("payload") or raw.get("user_agent"),
            raw_log=raw,
        )

    @staticmethod
    def _normalize_generic(raw: dict[str, Any], source_type: str) -> NormalizedEvent:
        valid_source = source_type if source_type in {"sysmon", "suricata", "cowrie", "linux_auth", "web"} else "custom"
        return NormalizedEvent(
            timestamp=raw.get("timestamp", utc_now_iso()),
            source_type=valid_source,  # type: ignore[arg-type]
            event_category=raw.get("event_category", "system"),
            event_action=raw.get("event_action", "observed"),
            outcome=raw.get("outcome", "unknown"),
            host_name=raw.get("host_name", "unknown-host"),
            user_name=raw.get("user_name"),
            src_ip=raw.get("src_ip"),
            dst_ip=raw.get("dst_ip"),
            dst_port=raw.get("dst_port"),
            process_name=raw.get("process_name"),
            command_line=raw.get("command_line"),
            file_path=raw.get("file_path"),
            file_hash=raw.get("file_hash"),
            domain=raw.get("domain"),
            url=raw.get("url"),
            payload=raw.get("payload"),
            raw_log=raw,
        )

    @staticmethod
    def _normalize_syslog_line(source_type: str, line: str) -> NormalizedEvent:
        if m := _SSH_FAIL_RE.search(line):
            return NormalizedEvent(
                source_type="linux_auth",
                event_category="authentication",
                event_action="ssh_login",
                outcome="failure",
                host_name="linux-srv-01",
                user_name=m.group("user"),
                src_ip=m.group("ip"),
                src_port=int(m.group("port")),
                dst_port=22,
                protocol="ssh",
                payload=line,
                raw_log={"line": line},
            )
        if m := _SSH_OK_RE.search(line):
            return NormalizedEvent(
                source_type="linux_auth",
                event_category="authentication",
                event_action="ssh_login",
                outcome="success",
                host_name="linux-srv-01",
                user_name=m.group("user"),
                src_ip=m.group("ip"),
                src_port=int(m.group("port")),
                dst_port=22,
                protocol="ssh",
                payload=line,
                raw_log={"line": line},
            )
        return NormalizedEvent(
            source_type="linux_auth" if source_type == "linux_auth" else "custom",
            event_category="system",
            event_action="syslog_line",
            payload=line,
            raw_log={"line": line},
        )
