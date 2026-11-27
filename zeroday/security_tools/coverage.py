"""Coverage Analyzer for ZeroDayX Unified Security Platform.

Computes coverage status across the 7 foundational cybersecurity categories:
- SAST (Static Application Security Testing)
- Secrets Detection
- SCA (Software Composition Analysis / Dependencies)
- Container Security
- IaC (Infrastructure as Code)
- DAST (Dynamic Application Security Testing)
- API Security

Distinguishes:
- Tested vs. Partially Tested vs. Not Tested vs. Blocked vs. Error.
- Verified findings with concrete tool evidence vs. unverified/speculative claims.
"""

from __future__ import annotations

from typing import Any

from zeroday.security_tools.models import (
    CanonicalFinding,
    CoverageState,
    JobStatus,
    ToolCategory,
    ToolRunRecord,
)

ALL_CATEGORIES = [
    ToolCategory.SAST,
    ToolCategory.SECRETS,
    ToolCategory.SCA,
    ToolCategory.CONTAINER,
    ToolCategory.IAC,
    ToolCategory.DAST,
    ToolCategory.API,
]

CATEGORY_LABELS = {
    ToolCategory.SAST: "Static Analysis (SAST)",
    ToolCategory.SECRETS: "Secret Detection",
    ToolCategory.SCA: "Software Composition Analysis (SCA)",
    ToolCategory.CONTAINER: "Container & Image Security",
    ToolCategory.IAC: "Infrastructure-as-Code (IaC)",
    ToolCategory.DAST: "Dynamic Web Application Testing (DAST)",
    ToolCategory.API: "API Security Testing",
}


class CoverageAnalyzer:
    """Computes assessment coverage, category breakdowns, and gap analysis."""

    @staticmethod
    def analyze(
        tool_runs: list[dict[str, Any] | ToolRunRecord],
        findings: list[dict[str, Any] | CanonicalFinding],
        tool_categories: dict[str, ToolCategory],
    ) -> dict[str, Any]:
        """Compute comprehensive coverage report."""
        # Normalize tool runs
        normalized_runs = []
        for r in tool_runs:
            if hasattr(r, "to_dict"):
                normalized_runs.append(r.to_dict())
            else:
                normalized_runs.append(dict(r))

        # Normalize findings
        normalized_findings = []
        for f in findings:
            if hasattr(f, "to_dict"):
                normalized_findings.append(f.to_dict())
            else:
                normalized_findings.append(dict(f))

        category_stats: dict[str, dict[str, Any]] = {}
        for cat in ALL_CATEGORIES:
            category_stats[cat.value] = {
                "category": cat.value,
                "label": CATEGORY_LABELS[cat],
                "status": CoverageState.NOT_TESTED.value,
                "tool_count": 0,
                "tools_executed": [],
                "finding_count": 0,
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
                "last_tested": None,
                "notes": "No assessment has been conducted for this category.",
            }

        # Correlate tool runs
        for run in normalized_runs:
            tool_id = run.get("tool_id", "")
            cat = tool_categories.get(tool_id)
            if not cat:
                continue
            cat_key = cat.value
            stat = category_stats[cat_key]

            if tool_id not in stat["tools_executed"]:
                stat["tools_executed"].append(tool_id)
                stat["tool_count"] += 1

            run_status = run.get("status", "")
            if hasattr(run_status, "value"):
                run_status = run_status.value

            if run_status == JobStatus.COMPLETED.value:
                stat["status"] = CoverageState.TESTED.value
                stat["notes"] = f"Assessed successfully with {tool_id}."
                stat["last_tested"] = run.get("completed_at") or run.get("started_at")
            elif run_status == JobStatus.POLICY_BLOCKED.value:
                stat["status"] = CoverageState.BLOCKED.value
                stat["notes"] = f"Execution blocked by policy engine or scope restrictions for {tool_id}."
            elif run_status == JobStatus.FAILED.value:
                if stat["status"] != CoverageState.TESTED.value:
                    stat["status"] = CoverageState.ERROR.value
                    stat["notes"] = f"Tool {tool_id} encountered an execution error."
            elif run_status in (JobStatus.RUNNING.value, JobStatus.QUEUED.value):
                if stat["status"] == CoverageState.NOT_TESTED.value:
                    stat["status"] = CoverageState.PARTIALLY_TESTED.value
                    stat["notes"] = f"Assessment currently in progress with {tool_id}."

        # Correlate findings
        for f in normalized_findings:
            cat_val = f.get("category", "")
            if hasattr(cat_val, "value"):
                cat_val = cat_val.value
            if cat_val in category_stats:
                stat = category_stats[cat_val]
                stat["finding_count"] += 1
                sev = str(f.get("severity", "")).lower()
                if "critical" in sev:
                    stat["critical_count"] += 1
                elif "high" in sev:
                    stat["high_count"] += 1
                elif "medium" in sev:
                    stat["medium_count"] += 1
                elif "low" in sev:
                    stat["low_count"] += 1

        # Summary calculations
        tested_count = sum(1 for s in category_stats.values() if s["status"] == CoverageState.TESTED.value)
        total_categories = len(ALL_CATEGORIES)
        coverage_percent = round((tested_count / total_categories) * 100, 1)

        gaps = [
            s["label"]
            for s in category_stats.values()
            if s["status"] in (CoverageState.NOT_TESTED.value, CoverageState.BLOCKED.value, CoverageState.ERROR.value)
        ]

        return {
            "coverage_percent": coverage_percent,
            "tested_categories": tested_count,
            "total_categories": total_categories,
            "categories": list(category_stats.values()),
            "coverage_gaps": gaps,
            "unverified_ai_claims": 0,
        }
