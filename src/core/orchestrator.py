"""Supervisor-router orchestrator that dispatches tasks to specialized agents."""

from __future__ import annotations

import json
from typing import Any

from ..agents.base import AgentMessage, BaseAgent


class Orchestrator:
    """LLM-powered supervisor that routes tasks to specialized agents."""

    def __init__(self, llm: Any, agents: dict[str, BaseAgent]):
        self.llm = llm
        self.agents = agents

    async def route_task(self, task: str, context: dict[str, Any] | None = None) -> dict[str, Any]:
        """Route a task to the most appropriate agent using LLM-based selection."""
        agent_descriptions = "\n".join(
            f"- {name}: {agent.role.value} — tools: {agent.tools}"
            for name, agent in self.agents.items()
        )

        routing_prompt = [
            {
                "role": "system",
                "content": f"""You are a security assessment supervisor.
Available agents:
{agent_descriptions}

Given a task, select the best agent and explain why.
Return JSON: {{"agent": "agent_name", "subtask": "refined task description", "reason": "why this agent"}}""",
            },
            {
                "role": "user",
                "content": f"Task: {task}\nContext: {json.dumps(context or {})}",
            },
        ]

        response = await self.llm.complete(routing_prompt)
        raw_content = response.choices[0].message.content

        try:
            decision = json.loads(raw_content)
        except json.JSONDecodeError:
            # Fallback: try to extract JSON from markdown code block
            import re
            match = re.search(r"\{[^}]+\}", raw_content, re.DOTALL)
            if match:
                decision = json.loads(match.group())
            else:
                return {
                    "agent": "unknown",
                    "reason": "Failed to parse routing decision",
                    "result": raw_content,
                    "status": "error",
                }

        agent_name = decision.get("agent", "")
        if agent_name not in self.agents:
            # Find closest match
            for name in self.agents:
                if name.lower() in agent_name.lower() or agent_name.lower() in name.lower():
                    agent_name = name
                    break
            else:
                agent_name = next(iter(self.agents))

        agent = self.agents[agent_name]
        result = await agent.process(
            AgentMessage(sender="orchestrator", content=decision.get("subtask", task))
        )

        return {
            "agent": agent_name,
            "reason": decision.get("reason", ""),
            "result": result.content,
            "status": result.msg_type,
        }

    async def run_chain(self, tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Execute a sequence of agent tasks, passing context forward."""
        results: list[dict[str, Any]] = []
        context: dict[str, Any] = {}

        for task_def in tasks:
            result = await self.route_task(task_def["task"], context)
            results.append(result)
            context[result["agent"]] = result["result"]

        return results

    async def run_parallel(self, tasks: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Execute multiple independent tasks concurrently."""
        import asyncio

        coros = [self.route_task(t["task"], t.get("context")) for t in tasks]
        return list(await asyncio.gather(*coros, return_exceptions=False))

    def get_agent_statuses(self) -> dict[str, dict[str, Any]]:
        """Get current status of all registered agents."""
        return {
            name: {
                "role": agent.role.value,
                "status": agent.state.status,
                "current_task": agent.state.current_task,
                "findings_count": len(agent.state.findings),
            }
            for name, agent in self.agents.items()
        }
