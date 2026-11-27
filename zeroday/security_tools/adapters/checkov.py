"""Checkov Infrastructure-as-Code (IaC) tool adapter."""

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


class CheckovAdapter(BaseSecurityToolAdapter):
    """Adapter for Bridgecrew Checkov Infrastructure-as-Code security scanner."""

    def __init__(self, fixture_path: Path | str | None = None) -> None:
        default_fixture = Path(__file__).resolve().parent.parent.parent.parent / "tests" / "fixtures" / "security_tools" / "checkov.json"
        super().__init__(fixture_path=fixture_path or default_fixture)

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool_id="checkov",
            name="Checkov",
            version="3.2.0",
            category=ToolCategory.IAC,
            description="Static code analysis tool for infrastructure-as-code (Terraform, CloudFormation, Kubernetes, Dockerfile).",
            binary_name="checkov",
            supported_targets=["directory", "file", "repository"],
            license="Apache-2.0",
            offline_supported=True,
            vendor="Bridgecrew / Palo Alto Networks",
        )

    def build_command(self, target: str, options: dict[str, Any] | None = None) -> list[str]:
        return ["checkov", "-d", str(target), "--output", "json", "--quiet"]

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
            # Checkov returns a list if multiple frameworks scanned
            if isinstance(data, list):
                all_results = data
            else:
                all_results = [data]
        except json.JSONDecodeError as exc:
            logger.warning("Failed to parse Checkov JSON: %s", exc)
            return findings

        for report in all_results:
            results = report.get("results", {})
            for check in results.get("failed_checks", []):
                check_id = check.get("check_id", "CKV_UNKNOWN")
                check_name = check.get("check_name", "IaC misconfiguration")
                file_path = check.get("file_path", "")
                line_range = check.get("file_line_range", [0, 0])
                resource = check.get("resource", "")
                guidance = check.get("guidance", "Review resource definition and align with security baseline.")
                raw_sev = (check.get("severity") or "MEDIUM").upper()

                if "CRITICAL" in raw_sev:
                    sev = Severity.CRITICAL
                elif "HIGH" in raw_sev:
                    sev = Severity.HIGH
                elif "MEDIUM" in raw_sev:
                    sev = Severity.MEDIUM
                else:
                    sev = Severity.LOW

                location = FindingLocation(
                    file_path=file_path,
                    line_start=line_range[0] if line_range else None,
                    line_end=line_range[1] if len(line_range) > 1 else None,
                    component=resource,
                )

                finding = EvidenceEngine.normalize_finding(
                    project_id=project_id,
                    job_id=job_id,
                    tool_id="checkov",
                    tool_version=self.manifest.version,
                    rule_id=check_id,
                    title=f"[{check_id}] {check_name}",
                    description=f"Resource '{resource}' failed check: {check_name}",
                    category=ToolCategory.IAC,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    location=location,
                    validation_state=ValidationState.VALIDATED,
                    remediation_guidance=guidance,
                    cwe=["CWE-16: Configuration"],
                    source_metadata={
                        "resource": resource,
                        "bc_check_id": check.get("bc_check_id", ""),
                    },
                )
                findings.append(finding)

        return findings
