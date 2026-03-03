"""Unified LLM interface with automatic fallback across providers via LiteLLM."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Awaitable

import yaml
from litellm import Router


@dataclass
class LLMConfig:
    """Configuration for multi-provider LLM access."""

    primary_model: str = "anthropic/claude-sonnet-4-20250514"
    fallback_models: list[str] = field(
        default_factory=lambda: ["openai/gpt-4o", "ollama_chat/llama3.1"]
    )
    ollama_base_url: str = "http://localhost:11434"
    temperature: float = 0.3
    max_retries: int = 3
    timeout: int = 60

    @classmethod
    def from_yaml(cls, path: str) -> LLMConfig:
        with open(path) as f:
            data = yaml.safe_load(f)
        return cls(**data.get("llm", {}))


class UnifiedLLM:
    """Unified LLM interface with automatic fallback across providers."""

    def __init__(self, config: LLMConfig):
        self.config = config
        model_list = [
            {
                "model_name": "primary",
                "litellm_params": {
                    "model": config.primary_model,
                    "temperature": config.temperature,
                },
            },
        ]

        for fb in config.fallback_models:
            params: dict[str, Any] = {"model": fb, "temperature": config.temperature}
            if fb.startswith("ollama"):
                params["api_base"] = config.ollama_base_url
            model_list.append(
                {"model_name": fb.split("/")[-1], "litellm_params": params}
            )

        self.router = Router(
            model_list=model_list,
            fallbacks=[
                {"primary": [m.split("/")[-1] for m in config.fallback_models]}
            ],
            num_retries=config.max_retries,
            timeout=config.timeout,
            retry_policy={
                "AuthenticationErrorRetries": 0,
                "TimeoutErrorRetries": 3,
                "RateLimitErrorRetries": 3,
            },
        )

    async def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        stream: bool = False,
    ) -> Any:
        kwargs: dict[str, Any] = {"model": "primary", "messages": messages}
        if tools:
            kwargs["tools"] = tools
            kwargs["tool_choice"] = "auto"
        if stream:
            return await self.router.acompletion(**kwargs, stream=True)
        return await self.router.acompletion(**kwargs)

    async def complete_with_tools(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        tool_executor: Callable[[str, dict[str, Any]], Awaitable[Any]],
    ) -> str:
        """Full tool-calling loop: call LLM -> execute tools -> return final answer."""
        response = await self.complete(messages, tools=tools)
        msg = response.choices[0].message

        while msg.tool_calls:
            messages.append(msg)
            for tc in msg.tool_calls:
                result = await tool_executor(
                    tc.function.name, json.loads(tc.function.arguments)
                )
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(result) if isinstance(result, dict) else str(result),
                    }
                )
            response = await self.complete(messages, tools=tools)
            msg = response.choices[0].message

        return msg.content or ""
