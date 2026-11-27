"""Canonical Data Models for ZeroDayX Security Tools Workspace & Evidence Engine."""

from __future__ import annotations

import enum
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


class ToolCategory(str, enum.Enum):
    SAST = "sast"
    SECRETS = "secrets"
    SCA = "sca"
    CONTAINER = "container"
    IAC = "iac"
    DAST = "dast"
    API = "api"


class JobStatus(str, enum.Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"
    POLICY_BLOCKED = "policy_blocked"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, enum.Enum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INCONCLUSIVE = "inconclusive"


class ValidationState(str, enum.Enum):
    CANDIDATE = "candidate"
    UNCONFIRMED = "unconfirmed"
    CORROBORATED = "corroborated"
    VALIDATED = "validated"
    REJECTED = "rejected"


class RemediationState(str, enum.Enum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    FIX_PROPOSED = "fix_proposed"
    AWAITING_RETEST = "awaiting_retest"
    FIXED = "fixed"
    ACCEPTED_RISK = "accepted_risk"
    REOPENED = "reopened"


class CoverageState(str, enum.Enum):
    TESTED = "tested"
    PARTIALLY_TESTED = "partially_tested"
    NOT_TESTED = "not_tested"
    NOT_APPLICABLE = "not_applicable"
    BLOCKED = "blocked"
    ERROR = "error"


@dataclass
class ToolManifest:
    """Identity, metadata, and capability profile for a security engine."""

    tool_id: str
    name: str
    version: str
    category: ToolCategory
    description: str
    binary_name: str
    supported_targets: list[str]  # e.g. ["repository", "lockfile", "container", "url"]
    license: str
    offline_supported: bool = True
    vendor: str = "open-source"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["category"] = self.category.value
        return d


@dataclass
class Project:
    """Project workspace container holding assets, scope, and assessments."""

    id: str
    name: str
    owner: str = "developer"
    repository_path: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    archive_state: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Scope:
    """Deterministic authorized scope defining permitted targets and profiles."""

    id: str
    project_id: str
    allowed_targets: list[str] = field(default_factory=list)
    allowed_profiles: list[str] = field(default_factory=list)
    exclusions: list[str] = field(default_factory=list)
    expiry: str = "2099-01-01T00:00:00Z"
    policy_version: str = "v1"
    authorized_by: str = "operator"

    def is_expired(self) -> bool:
        try:
            exp = datetime.fromisoformat(self.expiry.replace("Z", "+00:00"))
            return datetime.now(timezone.utc) > exp
        except Exception:
            return False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FindingLocation:
    """Normalized affected resource location."""

    file_path: str = ""
    line_start: int | None = None
    line_end: int | None = None
    column: int | None = None
    url: str = ""
    component: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_string(self) -> str:
        if self.file_path:
            pos = f":{self.line_start}" if self.line_start is not None else ""
            return f"{self.file_path}{pos}"
        if self.url:
            return self.url
        if self.component:
            return self.component
        return "global"


@dataclass
class EvidenceRecord:
    """Cryptographically verifiable evidence artifact tied to a finding."""

    id: str
    finding_id: str
    tool_run_id: str
    artifact_ref: str
    digest: str  # SHA-256
    redacted: bool = True
    observed_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    raw_snippet: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CanonicalFinding:
    """Unified security finding schema across all integrated engines."""

    id: str
    project_id: str
    asset_id: str
    job_id: str
    tool_id: str
    tool_version: str
    fingerprint: str  # Deterministic hash for deduplication
    title: str
    description: str
    category: ToolCategory
    location: FindingLocation
    rule_id: str = ""
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.HIGH
    validation_state: ValidationState = ValidationState.CANDIDATE
    remediation_state: RemediationState = RemediationState.OPEN
    remediation_guidance: str = ""
    cwe: list[str] = field(default_factory=list)
    cve: list[str] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    first_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    last_seen: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    retest_history: list[dict[str, Any]] = field(default_factory=list)
    source_metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["category"] = self.category.value
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        d["validation_state"] = self.validation_state.value
        d["remediation_state"] = self.remediation_state.value
        d["location"] = self.location.to_dict()
        return d


@dataclass
class ToolRunRecord:
    """Execution telemetry for a single engine invocation within an assessment job."""

    id: str
    job_id: str
    tool_id: str
    version: str
    status: JobStatus
    exit_code: int | None = None
    raw_output_path: str = ""
    error_msg: str | None = None
    finding_count: int = 0
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d


@dataclass
class AssessmentJob:
    """Batch or individual tool assessment job."""

    id: str
    project_id: str
    scope_id: str
    profile_id: str  # e.g. "sast_only", "full_security", "dependency_check"
    status: JobStatus = JobStatus.QUEUED
    tool_ids: list[str] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at: str | None = None
    error: str | None = None
    summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d
