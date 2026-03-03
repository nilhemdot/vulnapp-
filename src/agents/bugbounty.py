"""Bug bounty hunting agent."""

from __future__ import annotations

from typing import Any

from .base import AgentRole, BaseAgent


class BugBountyAgent(BaseAgent):
    """Expert bug bounty hunter that chains recon, scanning, and exploitation tools."""

    def __init__(self, llm: Any, mcp_client: Any | None = None):
        super().__init__(
            name="BugBounty",
            role=AgentRole.BUG_BOUNTY,
            llm=llm,
            mcp_client=mcp_client,
            tools=[
                "network_subfinder_enum",
                "network_nmap_scan",
                "network_nuclei_scan",
                "web_ffuf_fuzz",
                "web_sqlmap_test",
                "web_nikto_scan",
            ],
        )

    @property
    def system_prompt(self) -> str:
        return """You are an expert bug bounty hunter. Your methodology:
1. Enumerate subdomains with subfinder
2. Probe live hosts and scan ports with nmap
3. Fuzz for hidden directories with ffuf
4. Run nuclei for known CVEs and misconfigurations
5. Test for SQL injection on parameterized endpoints
6. Run nikto for web server misconfigurations

Always prioritize high-severity findings. Document reproduction steps for each
vulnerability discovered. Focus on impact and exploitability. Report findings
with clear evidence."""
