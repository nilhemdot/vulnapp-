"""Nuclei JSONL output parser."""

from __future__ import annotations

import json
from typing import Any

from ..models.findings import VulnerabilityFinding


class NucleiParser:
    """Parse Nuclei JSONL output into normalized findings."""

    @staticmethod
    def parse_jsonl(content: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in content.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return results

    @staticmethod
    def parse_file(path: str) -> list[dict[str, Any]]:
        with open(path) as f:
            return NucleiParser.parse_jsonl(f.read())

    @staticmethod
    def to_findings(results: list[dict[str, Any]]) -> list[VulnerabilityFinding]:
        return [VulnerabilityFinding.from_nuclei(r) for r in results]

    @staticmethod
    def group_by_severity(findings: list[VulnerabilityFinding]) -> dict[str, list[VulnerabilityFinding]]:
        groups: dict[str, list[VulnerabilityFinding]] = {}
        for f in findings:
            sev = f.severity.value
            groups.setdefault(sev, []).append(f)
        return groups
