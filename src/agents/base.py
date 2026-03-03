"""Base agent protocol and shared types for the multi-agent system."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class AgentRole(Enum):
    BUG_BOUNTY = "bug_bounty"
    CTF_SOLVER = "ctf_solver"
    CVE_INTEL = "cve_intelligence"
    EXPLOIT_GEN = "exploit_generator"
    PENTEST_REPORTER = "pentest_reporter"
    CLOUD_AUDITOR = "cloud_auditor"
    NETWORK_RECON = "network_recon"
    WEB_SCANNER = "web_scanner"
    AUTH_ATTACKER = "auth_attacker"
    BINARY_ANALYST = "binary_analyst"
    OSINT_GATHERER = "osint_gatherer"
    POST_EXPLOIT = "post_exploitation"


@dataclass
class AgentMessage:
    """Message passed between agents and the orchestrator."""

    sender: str
    content: Any
    msg_type: str = "task"  # task | result | status | error
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentState:
    """Mutable state tracked by each agent."""

    findings: list[Any] = field(default_factory=list)
    status: str = "idle"
    current_task: str | None = None
    history: list[dict[str, Any]] = field(default_factory=list)


class BaseAgent:
    """Base class for all security agents.

    Each agent has a role, an LLM interface, an optional MCP client for tool
    execution, and a filtered list of tools it is authorized to use.
    """

    def __init__(
        self,
        name: str,
        role: AgentRole,
        llm: Any,
        mcp_client: Any | None = None,
        tools: list[str] | None = None,
    ):
        self.name = name
        self.role = role
        self.llm = llm
        self.mcp_client = mcp_client
        self.tools = tools or []
        self.state = AgentState()
        self.inbox: asyncio.Queue[AgentMessage] = asyncio.Queue()

    @property
    def system_prompt(self) -> str:
        raise NotImplementedError

    async def process(self, message: AgentMessage) -> AgentMessage:
        """Process a task message and return results."""
        self.state.status = "working"
        self.state.current_task = str(message.content)

        try:
            messages = [
                {"role": "system", "content": self.system_prompt},
                {"role": "user", "content": str(message.content)},
            ]

            tool_defs = await self._get_tool_definitions()

            if tool_defs:
                result = await self.llm.complete_with_tools(
                    messages, tools=tool_defs, tool_executor=self._execute_tool
                )
            else:
                response = await self.llm.complete(messages)
                result = response.choices[0].message.content

            self.state.findings.append(result)
            self.state.history.append({"task": message.content, "result": result})
            self.state.status = "idle"
            return AgentMessage(sender=self.name, content=result, msg_type="result")

        except Exception as e:
            self.state.status = "error"
            return AgentMessage(
                sender=self.name,
                content=str(e),
                msg_type="error",
                metadata={"exception": type(e).__name__},
            )

    async def _get_tool_definitions(self) -> list[dict[str, Any]]:
        """Get OpenAI-format tool definitions from MCP server."""
        if not self.mcp_client:
            return []
        mcp_tools = await self.mcp_client.list_tools()
        return [
            {
                "type": "function",
                "function": {
                    "name": t.name,
                    "description": t.description or "",
                    "parameters": t.inputSchema or {"type": "object", "properties": {}},
                },
            }
            for t in mcp_tools
            if not self.tools or t.name in self.tools
        ]

    async def _execute_tool(self, name: str, args: dict[str, Any]) -> Any:
        """Execute a tool via MCP client."""
        if not self.mcp_client:
            return {"error": "No MCP client configured"}
        result = await self.mcp_client.call_tool(name, args)
        return result
