"""Report generators for API Authorization findings (JSON, SARIF 2.1.0, Markdown)."""

from __future__ import annotations

import json
from typing import Any

from zeroday.api_auth.models import VerifiedFinding


class APIAuthReporter:
    """Exports verified authorization findings to standard reporting formats."""

    @staticmethod
    def to_json(findings: list[VerifiedFinding]) -> str:
        data = [f.to_dict() for f in findings]
        return json.dumps(data, indent=2)

    @staticmethod
    def to_sarif(findings: list[VerifiedFinding]) -> str:
        """Render findings in OASIS SARIF 2.1.0 format."""
        results = []
        rules = []
        rule_ids = set()

        for f in findings:
            rule_id = f"ZD-AUTH-{f.test_type}"
            if rule_id not in rule_ids:
                rule_ids.add(rule_id)
                rules.append({
                    "id": rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f"Broken access control detected on endpoint {f.endpoint}"},
                    "defaultConfiguration": {"level": "error" if f.severity in ("HIGH", "CRITICAL") else "warning"},
                })

            results.append({
                "ruleId": rule_id,
                "message": {"text": f"{f.reason}. Reproduction: {f.reproduction_curl}"},
                "level": "error" if f.severity in ("HIGH", "CRITICAL") else "warning",
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.endpoint},
                    }
                }],
                "properties": {
                    "finding_id": f.finding_id,
                    "state": f.state,
                    "method": f.method,
                    "reproduction_curl": f.reproduction_curl,
                }
            })

        sarif_doc = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "ZeroDayX API Authorization Engine",
                        "version": "1.0.0",
                        "rules": rules,
                    }
                },
                "results": results,
            }]
        }
        return json.dumps(sarif_doc, indent=2)

    @staticmethod
    def to_markdown(findings: list[VerifiedFinding]) -> str:
        lines = [
            "# ZeroDayX API Authorization Security Assessment Report",
            "",
            f"**Total Findings:** {len(findings)}",
            "",
            "## Executive Summary",
            "The API Authorization Engine tested endpoints against BOLA (IDOR), privilege escalation, and unauthenticated access boundaries.",
            "",
            "## Confirmed Findings",
            "",
        ]

        for i, f in enumerate(findings, 1):
            lines.extend([
                f"### {i}. [{f.severity}] {f.title}",
                f"- **Endpoint:** `{f.method} {f.endpoint}`",
                f"- **State:** `{f.state}`",
                f"- **Test Type:** `{f.test_type}`",
                f"- **Tester Identity:** `{f.tester}`",
                f"- **Victim Identity:** `{f.victim or 'N/A'}`",
                f"- **Status Code:** `{f.status_code}`",
                "",
                "**Reason:**",
                f"> {f.reason}",
                "",
                "**Reproduction Command:**",
                "```bash",
                f"{f.reproduction_curl}",
                "```",
                "",
                "---",
                "",
            ])

        return "\n".join(lines)

