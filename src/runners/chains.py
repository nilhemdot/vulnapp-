"""Tool chain executor for multi-step scan workflows."""

from __future__ import annotations

import json
import os
import tempfile
from typing import Any

from ..models.findings import VulnerabilityFinding
from ..parsers.nmap import NmapParser
from ..parsers.nuclei import NucleiParser
from .subprocess import SubprocessRunner, ToolResult


class ToolChainExecutor:
    """Executes multi-step tool chains like nmap -> nuclei -> sqlmap."""

    def __init__(self, runner: SubprocessRunner, cache: Any | None = None):
        self.runner = runner
        self.cache = cache

    async def nmap_to_nuclei(self, target: str) -> list[VulnerabilityFinding]:
        """Chain: nmap service discovery -> nuclei vuln scan on HTTP services."""
        if self.cache:
            cached = self.cache.get("chain_nmap_nuclei", target)
            if cached:
                return cached

        # Step 1: nmap service scan
        nmap_result = await self.runner.run(
            f"nmap -sV -T4 --open -oX - {target}",
            tool_name="nmap",
            target=target,
            timeout=600,
        )
        if nmap_result.returncode != 0:
            return []

        # Step 2: parse nmap output and extract HTTP targets
        hosts = NmapParser.parse_xml(nmap_result.stdout)
        http_targets = NmapParser.extract_http_targets(hosts)
        if not http_targets:
            return NmapParser.to_findings(hosts)

        # Step 3: nuclei scan on HTTP targets
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("\n".join(http_targets))
            targets_file = f.name
        output_file = tempfile.mktemp(suffix=".jsonl")

        nuclei_result = await self.runner.run(
            [
                "nuclei", "-l", targets_file,
                "-severity", "medium,high,critical",
                "-jsonl", "-o", output_file,
                "-silent", "-nc",
            ],
            tool_name="nuclei",
            target=target,
            timeout=1800,
        )
        os.unlink(targets_file)

        # Step 4: parse nuclei results
        findings: list[VulnerabilityFinding] = []
        nmap_findings = NmapParser.to_findings(hosts)
        findings.extend(nmap_findings)

        if os.path.exists(output_file):
            raw_results = NucleiParser.parse_file(output_file)
            nuclei_findings = NucleiParser.to_findings(raw_results)
            findings.extend(nuclei_findings)
            os.unlink(output_file)

        if self.cache:
            self.cache.set("chain_nmap_nuclei", target, "", findings, ttl=7200)

        return findings

    async def subdomain_to_scan(self, domain: str) -> list[VulnerabilityFinding]:
        """Chain: subfinder -> nmap -> nuclei on discovered subdomains."""
        # Step 1: subdomain enumeration
        sub_result = await self.runner.run(
            ["subfinder", "-d", domain, "-silent"],
            tool_name="subfinder",
            target=domain,
            timeout=300,
        )
        subdomains = [
            s.strip() for s in sub_result.stdout.splitlines() if s.strip()
        ]
        if not subdomains:
            return []

        # Step 2: nmap + nuclei on each subdomain
        all_findings: list[VulnerabilityFinding] = []
        for sub in subdomains[:20]:  # Limit to first 20 subdomains
            findings = await self.nmap_to_nuclei(sub)
            all_findings.extend(findings)

        return all_findings
