"""Context-aware Asset Inventory & CVE Vulnerability Management module."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Asset:
    host_name: str
    ip_address: str
    os_type: str
    criticality: str  # low, medium, high, critical
    open_ports: list[int] = field(default_factory=list)
    known_cves: list[str] = field(default_factory=list)


DEFAULT_ASSETS: dict[str, Asset] = {
    "win-dc-01": Asset(
        host_name="win-dc-01",
        ip_address="10.10.10.5",
        os_type="Windows Server 2022",
        criticality="critical",
        open_ports=[53, 88, 135, 389, 445],
        known_cves=["CVE-2021-42287", "CVE-2022-26923"],
    ),
    "web-prod-01": Asset(
        host_name="web-prod-01",
        ip_address="10.10.20.15",
        os_type="Ubuntu 22.04 LTS",
        criticality="high",
        open_ports=[22, 80, 443],
        known_cves=["CVE-2024-6387", "CVE-2023-44487"],
    ),
    "linux-srv-01": Asset(
        host_name="linux-srv-01",
        ip_address="10.10.20.20",
        os_type="Debian 12",
        criticality="high",
        open_ports=[22, 5432],
        known_cves=["CVE-2024-6387"],
    ),
    "win-wks-04": Asset(
        host_name="win-wks-04",
        ip_address="10.10.14.22",
        os_type="Windows 11 Enterprise",
        criticality="medium",
        open_ports=[135, 445],
        known_cves=[],
    ),
}


class AssetInventory:
    """Provide asset context & CVE risk weighting to SIEM alerts."""

    def __init__(self, assets: dict[str, Asset] | None = None) -> None:
        self.assets = assets or DEFAULT_ASSETS

    def get_asset(self, host_name: str) -> Asset | None:
        return self.assets.get(host_name)

    def list_assets(self) -> list[dict]:
        return [
            {
                "host_name": a.host_name,
                "ip_address": a.ip_address,
                "os_type": a.os_type,
                "criticality": a.criticality,
                "open_ports": a.open_ports,
                "known_cves": a.known_cves,
            }
            for a in self.assets.values()
        ]

    def calculate_context_boost(self, host_name: str) -> tuple[int, str]:
        """Return (risk_boost, context_note) based on asset criticality and unpatched CVEs."""
        asset = self.get_asset(host_name)
        if not asset:
            return 0, ""
        boost = 0
        notes: list[str] = []
        if asset.criticality == "critical":
            boost += 10
            notes.append(f"Critical asset ({asset.os_type})")
        elif asset.criticality == "high":
            boost += 5
            notes.append(f"High-value asset ({asset.os_type})")
        if asset.known_cves:
            boost += 5
            notes.append(f"Unpatched CVEs: {', '.join(asset.known_cves)}")
        return boost, " | ".join(notes)
