"""Data models for the ZeroDayX API Authorization Testing Wedge (v1 MVP)."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any


class AccessControlOutcome(enum.Enum):
    SAFE = "SAFE"
    CONFIRMED_VULNERABILITY = "CONFIRMED_VULNERABILITY"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"


@dataclass
class AccountIdentity:
    """Represents a testing persona / tenant identity."""

    name: str  # e.g. "tenant_a", "tenant_b", "admin", "unauthenticated"
    role: str  # e.g. "user", "admin", "guest"
    headers: dict[str, str] = field(default_factory=dict)
    user_id: str = ""
    owned_resources: dict[str, str] = field(default_factory=dict)  # resource_name -> resource_id


@dataclass
class APIOperation:
    """An operation defined in an OpenAPI specification."""

    path: str
    method: str
    operation_id: str
    parameters: list[dict[str, Any]] = field(default_factory=list)
    requires_auth: bool = True
    summary: str = ""


@dataclass
class MatrixTestItem:
    """A test case in the Cartesian authorization matrix."""

    operation: APIOperation
    tester_identity: AccountIdentity
    victim_identity: AccountIdentity | None
    test_type: str  # "BOLA_IDOR", "PRIVILEGE_ESCALATION", "UNAUTHENTICATED_ACCESS"
    target_url: str
    headers: dict[str, str]
    body: Any = None


@dataclass
class VerifiedFinding:
    """A verified, reproducible authorization finding."""

    finding_id: str
    title: str
    severity: str
    state: str  # "confirmed", "inconclusive", "candidate"
    endpoint: str
    method: str
    test_type: str
    tester: str
    victim: str | None
    reason: str
    reproduction_curl: str
    request_evidence: str
    response_evidence: str
    status_code: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity,
            "state": self.state,
            "endpoint": self.endpoint,
            "method": self.method,
            "test_type": self.test_type,
            "tester": self.tester,
            "victim": self.victim,
            "reason": self.reason,
            "reproduction_curl": self.reproduction_curl,
            "request_evidence": self.request_evidence,
            "response_evidence": self.response_evidence,
            "status_code": self.status_code,
        }

