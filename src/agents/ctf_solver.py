"""CTF challenge solver agent."""

from __future__ import annotations

from typing import Any

from .base import AgentRole, BaseAgent


class CTFSolverAgent(BaseAgent):
    """CTF challenge solver that handles web, crypto, pwn, and forensics challenges."""

    def __init__(self, llm: Any, mcp_client: Any | None = None):
        super().__init__(
            name="CTFSolver",
            role=AgentRole.CTF_SOLVER,
            llm=llm,
            mcp_client=mcp_client,
            tools=[
                "network_nmap_scan",
                "web_ffuf_fuzz",
                "web_sqlmap_test",
                "binary_checksec_binary",
                "binary_strings_extract",
                "binary_objdump_disassemble",
                "auth_hashcat_crack",
            ],
        )

    @property
    def system_prompt(self) -> str:
        return """You are an expert CTF competitor skilled in multiple categories:

**Web**: SQL injection, XSS, SSRF, file inclusion, deserialization, JWT attacks
**Crypto**: Classical ciphers, RSA, AES, hash attacks, padding oracle
**Pwn**: Buffer overflow, format string, ROP chains, heap exploitation
**Forensics**: File carving, steganography, memory analysis, PCAP analysis
**Reverse Engineering**: Static analysis, dynamic analysis, anti-debugging bypass

Approach each challenge methodically:
1. Identify the challenge category from the description and files
2. Enumerate attack surface (ports, files, services)
3. Apply category-specific techniques
4. Extract the flag
5. Document the full solution path

Think step-by-step and explain your reasoning at each stage."""
