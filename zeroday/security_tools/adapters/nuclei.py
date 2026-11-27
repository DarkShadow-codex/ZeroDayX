"""Nuclei dynamic vulnerability scanner adapter."""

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


class NucleiAdapter(BaseSecurityToolAdapter):
    """Adapter for ProjectDiscovery Nuclei template-based web vulnerability scanner."""

    def __init__(self, fixture_path: Path | str | None = None) -> None:
        default_fixture = Path(__file__).resolve().parent.parent.parent.parent / "tests" / "fixtures" / "security_tools" / "nuclei.json"
        super().__init__(fixture_path=fixture_path or default_fixture)

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            tool_id="nuclei",
            name="Nuclei",
            version="3.2.0",
            category=ToolCategory.DAST,
            description="Fast and customizable vulnerability scanner based on simple YAML templates.",
            binary_name="nuclei",
            supported_targets=["url", "host", "network"],
            license="MIT",
            offline_supported=True,
            vendor="ProjectDiscovery",
        )

    def build_command(self, target: str, options: dict[str, Any] | None = None) -> list[str]:
        opts = options or {}
        # Safe bounded execution: limit concurrency and requests
        cmd = ["nuclei", "-u", str(target), "-jsonl", "-silent", "-c", "5", "-rate-limit", "20"]
        if opts.get("tags"):
            cmd.extend(["-tags", str(opts["tags"])])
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

        # Support whole JSON document, JSON array, or line-delimited JSON (JSONL)
        raw_items: list[dict[str, Any]] = []
        try:
            parsed = json.loads(raw_output)
            if isinstance(parsed, list):
                raw_items.extend(parsed)
            elif isinstance(parsed, dict):
                raw_items.append(parsed)
        except json.JSONDecodeError:
            # Fall back to line-by-line JSONL
            for line in raw_output.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, list):
                        raw_items.extend(obj)
                    elif isinstance(obj, dict):
                        raw_items.append(obj)
                except json.JSONDecodeError:
                    continue

        for item in raw_items:
                template_id = item.get("template-id") or item.get("templateID", "nuclei-finding")
                info = item.get("info", {})
                name = info.get("name", template_id)
                desc = info.get("description", "Vulnerability detected by Nuclei template.")
                raw_sev = (info.get("severity") or "info").lower()
                matched_at = item.get("matched-at") or item.get("matched", "")
                host = item.get("host", "")

                if raw_sev == "critical":
                    sev = Severity.CRITICAL
                elif raw_sev == "high":
                    sev = Severity.HIGH
                elif raw_sev == "medium":
                    sev = Severity.MEDIUM
                elif raw_sev == "low":
                    sev = Severity.LOW
                else:
                    sev = Severity.INFO

                classification = info.get("classification", {})
                cve_list = classification.get("cve-id") or []
                cwe_list = classification.get("cwe-id") or []

                location = FindingLocation(
                    url=matched_at or host,
                )

                finding = EvidenceEngine.normalize_finding(
                    project_id=project_id,
                    job_id=job_id,
                    tool_id="nuclei",
                    tool_version=self.manifest.version,
                    rule_id=template_id,
                    title=f"[{template_id}] {name}",
                    description=desc,
                    category=ToolCategory.DAST,
                    severity=sev,
                    confidence=Confidence.CONFIRMED,
                    location=location,
                    validation_state=ValidationState.VALIDATED,
                    remediation_guidance=f"Apply patches or restrict access to endpoint: {matched_at}",
                    cve=cve_list if isinstance(cve_list, list) else [str(cve_list)],
                    cwe=cwe_list if isinstance(cwe_list, list) else [str(cwe_list)],
                    source_metadata={
                        "matched_at": matched_at,
                        "curl_command": item.get("curl-command", ""),
                    },
                )
                findings.append(finding)

        return findings
