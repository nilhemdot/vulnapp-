"""Decision engine for attack chain selection using YAML rules + LLM augmentation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml


@dataclass
class ToolSelection:
    """A single tool selected for execution in a given phase."""

    name: str
    phase: str
    priority: int
    reason: str


class DecisionEngine:
    """Hybrid rule-based + LLM-augmented tool selection engine.

    Deterministic YAML rules handle base tool selection, while the LLM
    can adaptively modify chains based on findings from earlier phases.
    """

    def __init__(self, config_path: str = "config/chains.yaml"):
        with open(config_path) as f:
            self.config = yaml.safe_load(f)

    def select_tools(self, target_info: dict[str, Any], phase: str) -> list[ToolSelection]:
        """Select tools for a given phase based on target characteristics."""
        selections: list[ToolSelection] = []

        for phase_def in self.config.get("phases", []):
            if phase_def["name"] != phase:
                continue
            for tool in phase_def.get("tools", []):
                if target_info.get("type") not in tool.get("target_types", []):
                    continue
                if not self._check_conditions(tool.get("conditions", {}), target_info):
                    continue
                selections.append(
                    ToolSelection(
                        name=tool["name"],
                        phase=phase,
                        priority=tool.get("priority", 99),
                        reason=f"Matched target type '{target_info['type']}' for {phase}",
                    )
                )

        return sorted(selections, key=lambda s: s.priority)

    def get_chain(self, template: str) -> list[str]:
        """Get the ordered list of phases for a chain template."""
        tmpl = self.config.get("chain_templates", {}).get(template, {})
        return tmpl.get("phases", [])

    def get_chain_tools(self, template: str) -> list[str] | None:
        """Get tool overrides for a chain template, if any."""
        tmpl = self.config.get("chain_templates", {}).get(template, {})
        return tmpl.get("tools_override")

    def list_templates(self) -> dict[str, str]:
        """List all available chain templates with descriptions."""
        return {
            name: tmpl.get("description", "")
            for name, tmpl in self.config.get("chain_templates", {}).items()
        }

    def _check_conditions(self, conditions: dict[str, Any], target: dict[str, Any]) -> bool:
        """Evaluate tool conditions against target characteristics."""
        for key, expected in conditions.items():
            if key == "has_service":
                services = target.get("services", [])
                if isinstance(expected, list):
                    if not any(s in services for s in expected):
                        return False
                elif expected not in services:
                    return False
            elif key == "has_params" and expected:
                if not target.get("parameters"):
                    return False
            elif key == "has_tech":
                techs = target.get("technologies", [])
                if expected not in techs:
                    return False
            elif key == "subnet_size_gt":
                if target.get("subnet_size", 0) <= expected:
                    return False
        return True
