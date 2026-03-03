"""Scan job and result models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from .findings import VulnerabilityFinding


class ScanStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class ScanJob:
    """Represents a single scan job dispatched to a tool."""

    id: str
    tool: str
    target: str
    options: dict[str, Any] = field(default_factory=dict)
    status: ScanStatus = ScanStatus.PENDING
    agent: str | None = None
    phase: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    started_at: str | None = None
    completed_at: str | None = None

    def mark_running(self) -> None:
        self.status = ScanStatus.RUNNING
        self.started_at = datetime.now(timezone.utc).isoformat()

    def mark_completed(self) -> None:
        self.status = ScanStatus.COMPLETED
        self.completed_at = datetime.now(timezone.utc).isoformat()

    def mark_failed(self) -> None:
        self.status = ScanStatus.FAILED
        self.completed_at = datetime.now(timezone.utc).isoformat()


@dataclass
class ScanResult:
    """Result from a completed scan job."""

    job_id: str
    tool: str
    target: str
    success: bool
    findings: list[VulnerabilityFinding] = field(default_factory=list)
    raw_output: str = ""
    error: str | None = None
    duration: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        from .findings import Severity
        return sum(1 for f in self.findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        from .findings import Severity
        return sum(1 for f in self.findings if f.severity == Severity.HIGH)
