"""Evidence Engine for ZeroDayX Security Tools.

Handles:
- Automated secret redaction (AWS keys, GitHub tokens, JWTs, private keys, passwords).
- Deterministic finding fingerprinting (for deduplication across runs).
- Evidence artifact hashing (SHA-256) and tamper-evident provenance.
- Validation and candidate lifecycle state management.
"""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from zeroday.security_tools.models import (
    CanonicalFinding,
    Confidence,
    EvidenceRecord,
    FindingLocation,
    RemediationState,
    Severity,
    ToolCategory,
    ValidationState,
)

# Common high-risk secret patterns to scrub from snippets and raw logs
SECRET_PATTERNS = [
    # AWS Access Key ID
    (re.compile(r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}"), "[REDACTED_AWS_KEY]"),
    # AWS Secret Key
    (re.compile(r"(?i)(?:aws_secret_access_key|secret_key|aws_secret)\s*[:=]\s*['\"]?([a-zA-Z0-9/+=]{40})['\"]?"), "[REDACTED_AWS_SECRET]"),
    # GitHub Personal Access Token (classic & fine-grained)
    (re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,255}"), "[REDACTED_GITHUB_TOKEN]"),
    # Generic Private Key Headers
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    # JSON Web Tokens (JWT)
    (re.compile(r"ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,}\.[A-Za-z0-9._-]+"), "[REDACTED_JWT]"),
    # Generic Passwords and Secrets in assignments
    (re.compile(r"(?i)(password|passwd|secret|api_key|token|auth_token)\s*[:=]\s*['\"][^'\"]{6,}['\"]"), r"\1='[REDACTED_SECRET]'"),
    # Basic Auth / Bearer in headers
    (re.compile(r"(?i)bearer\s+[a-zA-Z0-9_\-\.=:_+/]{16,}"), "Bearer [REDACTED_BEARER_TOKEN]"),
]


class EvidenceEngine:
    """Processes, redacts, fingerprints, and manages evidence for security findings."""

    def __init__(self, evidence_dir: Path | str | None = None) -> None:
        self.evidence_dir = Path(evidence_dir) if evidence_dir else None
        if self.evidence_dir:
            self.evidence_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def redact_secrets(text: str) -> tuple[str, bool]:
        """Scrub known credentials and tokens from text.

        Returns (redacted_text, was_redacted).
        """
        if not text:
            return "", False

        cleaned = text
        redacted = False
        for pattern, replacement in SECRET_PATTERNS:
            new_text = pattern.sub(replacement, cleaned)
            if new_text != cleaned:
                redacted = True
                cleaned = new_text
        return cleaned, redacted

    @staticmethod
    def compute_fingerprint(
        tool_id: str,
        category: str | ToolCategory,
        rule_id: str,
        file_path: str = "",
        line_start: int | None = None,
        target_url: str = "",
    ) -> str:
        """Generate deterministic SHA-256 fingerprint for finding deduplication."""
        cat_str = category.value if isinstance(category, ToolCategory) else str(category)
        norm_tool = (tool_id or "").strip().lower()
        norm_cat = (cat_str or "").strip().lower()
        norm_rule = (rule_id or "").strip().lower()
        norm_path = (file_path or "").strip().replace("\\", "/").lower()
        norm_line = str(line_start or 0)
        norm_url = (target_url or "").strip().lower()

        raw_key = f"{norm_tool}:{norm_cat}:{norm_rule}:{norm_path}:{norm_line}:{norm_url}"
        return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()

    def create_evidence_record(
        self,
        *,
        finding_id: str,
        tool_run_id: str,
        raw_snippet: str,
        artifact_ref: str = "",
    ) -> EvidenceRecord:
        """Create a cryptographic evidence record with automated secret redaction."""
        cleaned_snippet, was_redacted = self.redact_secrets(raw_snippet)
        digest = hashlib.sha256(cleaned_snippet.encode("utf-8")).hexdigest()
        record_id = f"ev-{uuid.uuid4().hex[:12]}"

        # If evidence dir is configured, write the evidence artifact
        ref = artifact_ref
        if not ref and self.evidence_dir:
            artifact_file = self.evidence_dir / f"{record_id}.txt"
            artifact_file.write_text(cleaned_snippet, encoding="utf-8")
            ref = str(artifact_file)

        return EvidenceRecord(
            id=record_id,
            finding_id=finding_id,
            tool_run_id=tool_run_id,
            artifact_ref=ref,
            digest=digest,
            redacted=was_redacted,
            observed_at=datetime.now(timezone.utc).isoformat(),
            raw_snippet=cleaned_snippet,
        )

    @staticmethod
    def normalize_finding(
        *,
        project_id: str,
        job_id: str,
        tool_id: str,
        tool_version: str,
        rule_id: str,
        title: str,
        description: str,
        category: ToolCategory,
        severity: Severity,
        location: FindingLocation,
        confidence: Confidence = Confidence.HIGH,
        validation_state: ValidationState = ValidationState.CANDIDATE,
        remediation_state: RemediationState = RemediationState.OPEN,
        remediation_guidance: str = "",
        cwe: list[str] | None = None,
        cve: list[str] | None = None,
        source_metadata: dict[str, Any] | None = None,
    ) -> CanonicalFinding:
        """Construct a clean, canonical finding with calculated fingerprint."""
        fingerprint = EvidenceEngine.compute_fingerprint(
            tool_id=tool_id,
            category=category,
            rule_id=rule_id,
            file_path=location.file_path,
            line_start=location.line_start,
            target_url=location.url,
        )
        finding_id = f"fnd-{uuid.uuid4().hex[:12]}"

        return CanonicalFinding(
            id=finding_id,
            project_id=project_id,
            asset_id=location.to_string(),
            job_id=job_id,
            tool_id=tool_id,
            tool_version=tool_version,
            fingerprint=fingerprint,
            title=title,
            description=description,
            category=category,
            location=location,
            rule_id=rule_id,
            severity=severity,
            confidence=confidence,
            validation_state=validation_state,
            remediation_state=remediation_state,
            remediation_guidance=remediation_guidance,
            cwe=cwe or [],
            cve=cve or [],
            first_seen=datetime.now(timezone.utc).isoformat(),
            last_seen=datetime.now(timezone.utc).isoformat(),
            source_metadata=source_metadata or {},
        )
