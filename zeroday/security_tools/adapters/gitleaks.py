"""Gitleaks secret detection tool adapter."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from zeroday.security_tools.base import BaseSecurityToolAdapter
from zeroday.security_tools.evidence_engine import EvidenceEngine
from zeroday.security_tools.models import (
    CanonicalFinding,
    Confidence,
    FindingLocation,
    Severity,
    ToolCategory,
    ToolManifest,
    ValidationState,
)

logger = logging.getLogger(__name__)


class GitleaksAdapter(BaseSecurityToolAdapter):
    """Adapter for Gitleaks secret and token detection engine."""

    def __init__(self, fixture_path: Path | str | None = None) -> None:
        default_fixture = Path(__file__).resolve().parent.parent.parent.parent / "tests" / "fixtures" / "security_tools" / "gitleaks.json"
        super().__init__(fixture_path=fixture_path or default_fixture)

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool_id="gitleaks",
            name="Gitleaks",
            version="8.18.2",
            category=ToolCategory.SECRETS,
            description="Fast secret scanner for detecting hardcoded passwords, API keys, and credentials in git repositories and files.",
            binary_name="gitleaks",
            supported_targets=["repository", "directory", "file"],
            license="MIT",
            offline_supported=True,
            vendor="Zachary Rice",
        )

    def build_command(self, target: str, options: dict[str, Any] | None = None) -> list[str]:
        opts = options or {}
        # Gitleaks directory scan command
        cmd = ["gitleaks", "dir", "--source", str(target), "--report-format", "json", "--report-path", "-"]
        if opts.get("no_git", True):
            cmd.append("--no-git")
        return cmd

    def parse_output(
        self,
        raw_output: str,
        exit_code: int,
        project_id: str,
        job_id: str,
    ) -> list[CanonicalFinding]:
        findings: list[CanonicalFinding] = []
        if not raw_output or not raw_output.strip():
            return findings

        try:
            data = json.loads(raw_output)
            if not isinstance(data, list):
                data = [data]
        except json.JSONDecodeError as exc:
            logger.warning("Failed to parse Gitleaks JSON: %s", exc)
            return findings

        for item in data:
            rule_id = item.get("RuleID", "hardcoded-secret")
            desc = item.get("Description", "Exposed credential detected.")
            file_path = item.get("File", "")
            start_line = item.get("StartLine")
            end_line = item.get("EndLine")
            match_str = item.get("Match", "")

            # Scrub secrets from match string
            cleaned_match, _ = EvidenceEngine.redact_secrets(match_str)

            location = FindingLocation(
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
            )

            finding = EvidenceEngine.normalize_finding(
                project_id=project_id,
                job_id=job_id,
                tool_id="gitleaks",
                tool_version=self.manifest.version,
                rule_id=rule_id,
                title=f"Hardcoded Secret ({rule_id}) in {file_path}",
                description=desc,
                category=ToolCategory.SECRETS,
                severity=Severity.CRITICAL,
                confidence=Confidence.CONFIRMED,
                location=location,
                validation_state=ValidationState.VALIDATED,
                remediation_guidance="Revoke the exposed key immediately, rotate credentials, and scrub commit history with git-filter-repo.",
                cwe=["CWE-798: Use of Hard-coded Credentials"],
                source_metadata={
                    "commit": item.get("Commit", ""),
                    "author": item.get("Author", ""),
                    "match_redacted": cleaned_match,
                },
            )
            findings.append(finding)

        return findings
