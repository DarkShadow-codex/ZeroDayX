"""OWASP ZAP web application DAST tool adapter."""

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


class ZAPAdapter(BaseSecurityToolAdapter):
    """Adapter for OWASP ZAP (Zed Attack Proxy) web application vulnerability scanner."""

    def __init__(self, fixture_path: Path | str | None = None) -> None:
        default_fixture = Path(__file__).resolve().parent.parent.parent.parent / "tests" / "fixtures" / "security_tools" / "zap.json"
        super().__init__(fixture_path=fixture_path or default_fixture)

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool_id="zap",
            name="OWASP ZAP",
            version="2.14.0",
            category=ToolCategory.API,
            description="OWASP Zed Attack Proxy for dynamic application security testing of web applications and APIs.",
            binary_name="zap.sh",
            supported_targets=["url", "api_spec"],
            license="Apache-2.0",
            offline_supported=True,
            vendor="OWASP Foundation",
        )

    def build_command(self, target: str, options: dict[str, Any] | None = None) -> list[str]:
        # zap-baseline.py or zap-cli command
        return ["zap-baseline.py", "-t", str(target), "-J", "report.json"]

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
            logger.warning("Failed to parse ZAP JSON: %s", exc)
            return findings

        sites = data.get("site", [])
        if isinstance(sites, dict):
            sites = [sites]

        for site in sites:
            alerts = site.get("alerts", [])
            for alert in alerts:
                plugin_id = alert.get("pluginid", "zap-alert")
                name = alert.get("name") or alert.get("alert", "ZAP Alert")
                desc = alert.get("desc", "Dynamic web security finding detected.")
                solution = alert.get("solution", "Review web application configuration.")
                riskcode = str(alert.get("riskcode", "1"))
                cwe_id = alert.get("cweid")

                if riskcode == "3":
                    sev = Severity.HIGH
                elif riskcode == "2":
                    sev = Severity.MEDIUM
                elif riskcode == "1":
                    sev = Severity.LOW
                else:
                    sev = Severity.INFO

                instances = alert.get("instances", [])
                target_uri = instances[0].get("uri", "") if instances else site.get("@name", "")

                location = FindingLocation(
                    url=target_uri,
                )

                finding = EvidenceEngine.normalize_finding(
                    project_id=project_id,
                    job_id=job_id,
                    tool_id="zap",
                    tool_version=self.manifest.version,
                    rule_id=plugin_id,
                    title=f"[ZAP-{plugin_id}] {name}",
                    description=desc,
                    category=ToolCategory.API,
                    severity=sev,
                    confidence=Confidence.HIGH,
                    location=location,
                    validation_state=ValidationState.VALIDATED,
                    remediation_guidance=solution,
                    cwe=[f"CWE-{cwe_id}"] if cwe_id else [],
                    source_metadata={
                        "riskdesc": alert.get("riskdesc", ""),
                        "instances_count": len(instances),
                    },
                )
                findings.append(finding)

        return findings
