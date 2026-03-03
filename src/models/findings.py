"""Normalized vulnerability finding schema with risk scoring."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_SCORES = {
    Severity.INFO: 0,
    Severity.LOW: 2.5,
    Severity.MEDIUM: 5.0,
    Severity.HIGH: 7.5,
    Severity.CRITICAL: 9.5,
}

RISKY_PORTS = {
    21: "FTP",
    23: "Telnet",
    445: "SMB",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
}


@dataclass
class VulnerabilityFinding:
    """Unified vulnerability finding that normalizes output from any tool."""

    id: str
    source_tool: str
    title: str
    severity: Severity
    target: str
    port: int | None = None
    service: str | None = None
    description: str = ""
    remediation: str = ""
    evidence: str = ""
    cve_ids: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    raw_data: dict[str, Any] = field(default_factory=dict)

    @property
    def risk_score(self) -> float:
        """Composite risk score: base severity + CVE bonus, capped at 10.0."""
        base = SEVERITY_SCORES.get(self.severity, 0)
        cve_bonus = min(len(self.cve_ids) * 0.5, 2.0)
        return min(base + cve_bonus, 10.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source_tool": self.source_tool,
            "title": self.title,
            "severity": self.severity.value,
            "target": self.target,
            "port": self.port,
            "service": self.service,
            "description": self.description,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "cve_ids": self.cve_ids,
            "cwe_ids": self.cwe_ids,
            "cvss_score": self.cvss_score,
            "risk_score": self.risk_score,
            "references": self.references,
            "tags": self.tags,
            "timestamp": self.timestamp,
        }

    @staticmethod
    def from_nuclei(data: dict) -> VulnerabilityFinding:
        """Parse a Nuclei JSONL finding into a normalized VulnerabilityFinding."""
        info = data.get("info", {})
        classification = info.get("classification", {})
        sev_map = {
            "info": Severity.INFO,
            "low": Severity.LOW,
            "medium": Severity.MEDIUM,
            "high": Severity.HIGH,
            "critical": Severity.CRITICAL,
        }
        host = data.get("host", "")
        return VulnerabilityFinding(
            id=(
                f"nuclei-{data.get('template-id', 'unknown')}-"
                f"{hashlib.md5(host.encode()).hexdigest()[:8]}"
            ),
            source_tool="nuclei",
            title=info.get("name", "Unknown"),
            severity=sev_map.get(info.get("severity", ""), Severity.INFO),
            target=host,
            evidence=data.get("matched-at", ""),
            description=info.get("description", ""),
            remediation=info.get("remediation", ""),
            cve_ids=classification.get("cve-id") or [],
            cwe_ids=classification.get("cwe-id") or [],
            tags=info.get("tags") or [],
            references=info.get("reference") or [],
            raw_data=data,
        )

    @staticmethod
    def from_nmap_service(
        ip: str, port: int, service: str, version: str = ""
    ) -> VulnerabilityFinding:
        """Create a finding from an nmap-discovered open service."""
        return VulnerabilityFinding(
            id=f"nmap-{ip}-{port}",
            source_tool="nmap",
            title=f"Open {RISKY_PORTS.get(port, service)} on port {port}",
            severity=Severity.MEDIUM if port in RISKY_PORTS else Severity.INFO,
            target=ip,
            port=port,
            service=f"{service} {version}".strip(),
        )
