"""Semgrep SAST tool adapter."""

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


class SemgrepAdapter(BaseSecurityToolAdapter):
    """Adapter for Semgrep static source-code analysis engine."""

    def __init__(self, fixture_path: Path | str | None = None) -> None:
        default_fixture = Path(__file__).resolve().parent.parent.parent.parent / "tests" / "fixtures" / "security_tools" / "semgrep.json"
        super().__init__(fixture_path=fixture_path or default_fixture)

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool_id="semgrep",
            name="Semgrep",
            version="1.60.0",
            category=ToolCategory.SAST,
            description="Fast, open-source static analysis engine for finding bugs, security flaws, and enforcing code standards.",
            binary_name="semgrep",
            supported_targets=["repository", "directory", "file"],
            license="LGPL-2.1",
            offline_supported=True,
            vendor="Semgrep, Inc.",
        )

    def build_command(self, target: str, options: dict[str, Any] | None = None) -> list[str]:
        opts = options or {}
        config = opts.get("config", "auto")
        # Strict argument list - shell=False
        cmd = ["semgrep", "scan", "--json", "--quiet", "--config", str(config)]
        if opts.get("verbose"):
            cmd.append("--verbose")
        cmd.append(str(target))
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
        except json.JSONDecodeError as exc:
            logger.warning("Failed to parse Semgrep JSON output: %s", exc)
            return findings

        results = data.get("results", [])
        for item in results:
            check_id = item.get("check_id", "semgrep-finding")
            path = item.get("path", "")
            start = item.get("start", {})
            start_line = start.get("line")
            start_col = start.get("col")
            end = item.get("end", {})
            end_line = end.get("line")

            extra = item.get("extra", {})
            message = extra.get("message", "Semgrep security finding detected.")
            lines = extra.get("lines", "")
            meta = extra.get("metadata", {})
            cwe_list = meta.get("cwe", [])
            raw_sev = (extra.get("severity") or "WARNING").upper()

            # Map Semgrep severity
            if raw_sev in ("ERROR", "CRITICAL"):
                sev = Severity.HIGH
            elif raw_sev == "WARNING":
                sev = Severity.MEDIUM
            else:
                sev = Severity.LOW

            location = FindingLocation(
                file_path=path,
                line_start=start_line,
                line_end=end_line,
                column=start_col,
            )

            # Scrub snippet of secrets
            cleaned_lines, _ = EvidenceEngine.redact_secrets(lines)

            finding = EvidenceEngine.normalize_finding(
                project_id=project_id,
                job_id=job_id,
                tool_id="semgrep",
                tool_version=self.manifest.version,
                rule_id=check_id,
                title=f"{check_id}: {path}:{start_line or 0}",
                description=message,
                category=ToolCategory.SAST,
                severity=sev,
                location=location,
                confidence=Confidence.HIGH,
                validation_state=ValidationState.CANDIDATE,
                remediation_guidance="Review the referenced lines and replace unsanitized inputs with safe APIs or parameterized calls.",
                cwe=cwe_list if isinstance(cwe_list, list) else [str(cwe_list)],
                source_metadata={
                    "lines": cleaned_lines,
                    "engine": "semgrep",
                },
            )
            findings.append(finding)

        return findings
