"""OSV-Scanner dependency SCA tool adapter."""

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


class OSVScannerAdapter(BaseSecurityToolAdapter):
    """Adapter for Google OSV-Scanner dependency vulnerability analysis."""

    def __init__(self, fixture_path: Path | str | None = None) -> None:
        default_fixture = Path(__file__).resolve().parent.parent.parent.parent / "tests" / "fixtures" / "security_tools" / "osv_scanner.json"
        super().__init__(fixture_path=fixture_path or default_fixture)

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool_id="osv_scanner",
            name="OSV-Scanner",
            version="1.6.2",
            category=ToolCategory.SCA,
            description="Vulnerability scanner for dependencies using the Open Source Vulnerabilities (OSV) database.",
            binary_name="osv-scanner",
            supported_targets=["lockfile", "repository", "directory"],
            license="Apache-2.0",
            offline_supported=True,
            vendor="Google Open Source Security",
        )

    def build_command(self, target: str, options: dict[str, Any] | None = None) -> list[str]:
        return ["osv-scanner", "--format", "json", "-r", str(target)]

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
            logger.warning("Failed to parse OSV-Scanner JSON: %s", exc)
            return findings

        for res in data.get("results", []):
            source_path = res.get("source", {}).get("path", "dependencies")
            for pkg_entry in res.get("packages", []):
                pkg = pkg_entry.get("package", {})
                pkg_name = pkg.get("name", "unknown")
                pkg_version = pkg.get("version", "unknown")

                for vuln in pkg_entry.get("vulnerabilities", []):
                    vuln_id = vuln.get("id", "VULN-UNKNOWN")
                    aliases = vuln.get("aliases", [])
                    cve_list = [a for a in aliases if a.startswith("CVE-")]
                    summary = vuln.get("summary") or vuln.get("details", "Dependency vulnerability detected.")
                    raw_sev = vuln.get("database_specific", {}).get("severity", "MEDIUM").upper()

                    if "CRITICAL" in raw_sev:
                        sev = Severity.CRITICAL
                    elif "HIGH" in raw_sev:
                        sev = Severity.HIGH
                    elif "MEDIUM" in raw_sev:
                        sev = Severity.MEDIUM
                    else:
                        sev = Severity.LOW

                    location = FindingLocation(
                        file_path=source_path,
                        component=f"{pkg_name}@{pkg_version}",
                    )

                    finding = EvidenceEngine.normalize_finding(
                        project_id=project_id,
                        job_id=job_id,
                        tool_id="osv_scanner",
                        tool_version=self.manifest.version,
                        rule_id=vuln_id,
                        title=f"{pkg_name}@{pkg_version}: {vuln_id}",
                        description=summary,
                        category=ToolCategory.SCA,
                        severity=sev,
                        confidence=Confidence.HIGH,
                        location=location,
                        validation_state=ValidationState.VALIDATED,
                        remediation_guidance=f"Upgrade package '{pkg_name}' to the latest patched version in {source_path}.",
                        cve=cve_list,
                        cwe=["CWE-1395: Dependency on Vulnerable Third-Party Component"],
                        source_metadata={
                            "package": pkg_name,
                            "version": pkg_version,
                            "vuln_id": vuln_id,
                            "aliases": aliases,
                        },
                    )
                    findings.append(finding)

        return findings
