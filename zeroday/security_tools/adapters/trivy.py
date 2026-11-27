"""Trivy container and dependency security tool adapter."""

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


class TrivyAdapter(BaseSecurityToolAdapter):
    """Adapter for Aqua Security Trivy container and filesystem scanner."""

    def __init__(self, fixture_path: Path | str | None = None) -> None:
        default_fixture = Path(__file__).resolve().parent.parent.parent.parent / "tests" / "fixtures" / "security_tools" / "trivy.json"
        super().__init__(fixture_path=fixture_path or default_fixture)

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool_id="trivy",
            name="Trivy",
            version="0.50.1",
            category=ToolCategory.CONTAINER,
            description="Comprehensive security scanner for container images, file systems, Git repositories, and Kubernetes.",
            binary_name="trivy",
            supported_targets=["container", "directory", "repository", "image"],
            license="Apache-2.0",
            offline_supported=True,
            vendor="Aqua Security",
        )

    def build_command(self, target: str, options: dict[str, Any] | None = None) -> list[str]:
        opts = options or {}
        scan_type = opts.get("type", "fs")
        return ["trivy", scan_type, "--format", "json", "--quiet", str(target)]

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
            logger.warning("Failed to parse Trivy JSON: %s", exc)
            return findings

        for result in data.get("Results", []):
            target_name = result.get("Target", "container-root")
            for vuln in result.get("Vulnerabilities", []):
                vuln_id = vuln.get("VulnerabilityID", "CVE-UNKNOWN")
                pkg_name = vuln.get("PkgName", "package")
                installed_ver = vuln.get("InstalledVersion", "")
                fixed_ver = vuln.get("FixedVersion", "N/A")
                title = vuln.get("Title") or f"Vulnerability in {pkg_name}"
                desc = vuln.get("Description") or title
                raw_sev = (vuln.get("Severity") or "MEDIUM").upper()

                if "CRITICAL" in raw_sev:
                    sev = Severity.CRITICAL
                elif "HIGH" in raw_sev:
                    sev = Severity.HIGH
                elif "MEDIUM" in raw_sev:
                    sev = Severity.MEDIUM
                else:
                    sev = Severity.LOW

                location = FindingLocation(
                    file_path=target_name,
                    component=f"{pkg_name}@{installed_ver}",
                )

                finding = EvidenceEngine.normalize_finding(
                    project_id=project_id,
                    job_id=job_id,
                    tool_id="trivy",
                    tool_version=self.manifest.version,
                    rule_id=vuln_id,
                    title=f"[{vuln_id}] {title}",
                    description=desc,
                    category=ToolCategory.CONTAINER,
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    location=location,
                    validation_state=ValidationState.VALIDATED,
                    remediation_guidance=f"Update {pkg_name} to version {fixed_ver} or rebuild base container image.",
                    cve=[vuln_id] if vuln_id.startswith("CVE-") else [],
                    source_metadata={
                        "installed_version": installed_ver,
                        "fixed_version": fixed_ver,
                        "class": result.get("Class", ""),
                    },
                )
                findings.append(finding)

        return findings
