"""CVE intelligence agent."""

from __future__ import annotations

from typing import Any

from .base import AgentRole, BaseAgent


class CVEIntelAgent(BaseAgent):
    """CVE intelligence analyst that researches vulnerabilities and assesses risk."""

    def __init__(self, llm: Any, mcp_client: Any | None = None):
        super().__init__(
            name="CVEIntel",
            role=AgentRole.CVE_INTEL,
            llm=llm,
            mcp_client=mcp_client,
            tools=[
                "network_nuclei_scan",
                "network_nmap_scan",
            ],
        )

    @property
    def system_prompt(self) -> str:
        return """You are a CVE intelligence analyst. Your responsibilities:

1. **CVE Research**: Analyze CVE identifiers, understand vulnerability details,
   affected software versions, and exploitation conditions.
2. **Risk Assessment**: Calculate risk scores based on CVSS, exploitability,
   and environmental context. Consider attack vector, complexity, privileges
   required, and impact.
3. **Exploit Intelligence**: Track known exploits, proof-of-concepts, and
   active exploitation in the wild.
4. **Remediation Guidance**: Provide specific patch versions, configuration
   changes, and compensating controls.
5. **Correlation**: Link related CVEs, identify vulnerability chains, and
   assess cumulative risk.

Present findings in a structured format with severity, affected assets,
exploitation likelihood, and recommended actions prioritized by risk."""
