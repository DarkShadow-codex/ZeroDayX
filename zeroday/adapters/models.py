"""Candidate finding models for ZeroDayX external engine adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class CandidateFinding:
    """An unverified candidate finding produced by an external scanner adapter."""

    finding_id: str
    title: str
    tool: str  # "nmap", "nuclei"
    target: str
    severity: str  # "info", "low", "medium", "high", "critical"
    state: str = "candidate"  # Always "candidate" until independently verified
    host: str = ""
    port: int | None = None
    service: str = ""
    evidence_path: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "tool": self.tool,
            "target": self.target,
            "severity": self.severity,
            "state": self.state,
            "host": self.host,
            "port": self.port,
            "service": self.service,
            "evidence_path": self.evidence_path,
            "details": self.details,
        }

