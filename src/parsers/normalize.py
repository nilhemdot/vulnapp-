"""Unified normalization layer that re-exports VulnerabilityFinding and helpers."""

from __future__ import annotations

from ..models.findings import Severity, VulnerabilityFinding


def severity_from_string(s: str) -> Severity:
    """Convert a severity string to a Severity enum, defaulting to INFO."""
    mapping = {
        "info": Severity.INFO,
        "informational": Severity.INFO,
        "low": Severity.LOW,
        "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "high": Severity.HIGH,
        "critical": Severity.CRITICAL,
    }
    return mapping.get(s.lower().strip(), Severity.INFO)


def deduplicate_findings(
    findings: list[VulnerabilityFinding],
) -> list[VulnerabilityFinding]:
    """Deduplicate findings by their id, keeping the first occurrence."""
    seen: set[str] = set()
    result: list[VulnerabilityFinding] = []
    for f in findings:
        if f.id not in seen:
            seen.add(f.id)
            result.append(f)
    return result


def sort_by_risk(findings: list[VulnerabilityFinding]) -> list[VulnerabilityFinding]:
    """Sort findings by risk score descending."""
    return sorted(findings, key=lambda f: f.risk_score, reverse=True)


__all__ = [
    "VulnerabilityFinding",
    "Severity",
    "severity_from_string",
    "deduplicate_findings",
    "sort_by_risk",
]
