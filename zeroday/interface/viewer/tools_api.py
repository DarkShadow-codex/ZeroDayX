"""Security Tools REST API controller for the ZeroDayX Viewer."""

from __future__ import annotations

import json
import logging
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from zeroday.security_tools.coverage import CoverageAnalyzer
from zeroday.security_tools.evidence_engine import EvidenceEngine
from zeroday.security_tools.models import (
    AssessmentJob,
    EvidenceRecord,
    JobStatus,
    Project,
    Scope,
    ValidationState,
)
from zeroday.security_tools.registry import SecurityToolRegistry
from zeroday.security_tools.worker import IsolatedToolWorker
from zeroday.storage.sqlite_store import SQLiteStore

logger = logging.getLogger(__name__)

# Global registry and database instances for viewer
_DEFAULT_DB_PATH = Path.cwd() / "zeroday_runs" / "security_tools.db"
_store: SQLiteStore | None = None
_registry: SecurityToolRegistry | None = None
_active_cancel_tokens: dict[str, threading.Event] = {}
_lock = threading.Lock()


def get_store(db_path: Path | str | None = None) -> SQLiteStore:
    global _store
    with _lock:
        if _store is None:
            p = Path(db_path or _DEFAULT_DB_PATH)
            p.parent.mkdir(parents=True, exist_ok=True)
            _store = SQLiteStore(p)
            # Ensure at least one default project exists
            _seed_default_project(_store)
        return _store


def get_registry() -> SecurityToolRegistry:
    global _registry
    with _lock:
        if _registry is None:
            _registry = SecurityToolRegistry()
        return _registry


def _seed_default_project(store: SQLiteStore) -> None:
    """Seed a default project and scope if database is empty."""
    projects = store.list_projects()
    if not projects:
        default_proj = Project(
            id="proj-default",
            name="Default Workspace",
            owner="developer",
            repository_path=".",
        )
        store.save_project(default_proj)

        default_scope = Scope(
            id="scope-default",
            project_id="proj-default",
            allowed_targets=["https://app.example.com", "api.example.com"],
            allowed_profiles=["sast", "secrets", "sca", "container", "iac", "dast", "api"],
        )
        store.save_scope(default_scope)


def handle_tools_get(path: str, query: dict[str, list[str]], store: SQLiteStore, registry: SecurityToolRegistry) -> tuple[int, dict[str, Any]] | None:
    """Route and dispatch GET requests for /api/tools/* endpoints."""
    if path == "/api/tools":
        return 200, {"tools": registry.list_manifests()}

    if path == "/api/tools/projects":
        return 200, {"projects": store.list_projects()}

    if path == "/api/tools/scopes":
        project_id = query.get("project_id", [None])[0]
        return 200, {"scopes": store.list_scopes(project_id)}

    if path == "/api/tools/jobs":
        project_id = query.get("project_id", [None])[0]
        return 200, {"jobs": store.list_assessment_jobs(project_id)}

    if path == "/api/tools/jobs/details":
        job_id = query.get("job_id", [""])[0]
        if not job_id:
            return 400, {"error": "Missing job_id parameter"}
        job = store.get_assessment_job(job_id)
        if not job:
            return 404, {"error": "Job not found"}
        runs = store.list_tool_runs(job_id)
        findings = store.list_canonical_findings(job_id=job_id)
        return 200, {"job": job, "runs": runs, "findings": findings}

    if path == "/api/tools/findings":
        project_id = query.get("project_id", [None])[0]
        job_id = query.get("job_id", [None])[0]
        tool_id = query.get("tool_id", [None])[0]
        severity = query.get("severity", [None])[0]
        validation_state = query.get("validation_state", [None])[0]
        findings = store.list_canonical_findings(
            project_id=project_id,
            job_id=job_id,
            tool_id=tool_id,
            severity=severity,
            validation_state=validation_state,
        )
        return 200, {"findings": findings, "count": len(findings)}

    if path == "/api/tools/evidence":
        finding_id = query.get("finding_id", [None])[0]
        records = store.list_evidence_records(finding_id)
        return 200, {"evidence": records}

    if path == "/api/tools/coverage":
        project_id = query.get("project_id", [None])[0]
        # Gather all runs and findings
        all_runs = store.list_tool_runs()
        findings = store.list_canonical_findings(project_id=project_id)
        report = CoverageAnalyzer.analyze(all_runs, findings, registry.get_category_map())
        return 200, report

    if path == "/api/tools/export":
        fmt = query.get("format", ["json"])[0].lower()
        project_id = query.get("project_id", [None])[0]
        findings = store.list_canonical_findings(project_id=project_id)

        if fmt == "markdown":
            md = _generate_markdown_report(findings, project_id)
            return 200, {"markdown": md, "format": "markdown"}
        elif fmt == "sarif":
            sarif = _generate_sarif_report(findings)
            return 200, sarif
        else:
            return 200, {"findings": findings, "count": len(findings), "format": "json"}

    return None


def handle_tools_post(path: str, body: dict[str, Any], store: SQLiteStore, registry: SecurityToolRegistry) -> tuple[int, dict[str, Any]] | None:
    """Route and dispatch POST requests for /api/tools/* endpoints."""
    if path == "/api/tools/projects":
        proj_id = body.get("id") or f"proj-{uuid.uuid4().hex[:8]}"
        name = body.get("name") or "New Project"
        repo_path = body.get("repository_path", "")
        owner = body.get("owner", "developer")

        project = Project(
            id=proj_id,
            name=name,
            owner=owner,
            repository_path=repo_path,
        )
        store.save_project(project)

        # Create default authorized scope
        scope = Scope(
            id=f"scope-{proj_id}",
            project_id=proj_id,
            allowed_targets=body.get("allowed_targets", ["https://app.example.com"]),
            allowed_profiles=body.get("allowed_profiles", ["sast", "secrets", "sca", "container", "iac", "dast", "api"]),
        )
        store.save_scope(scope)

        return 201, {"project": project.to_dict(), "scope": scope.to_dict()}

    if path == "/api/tools/scopes":
        scope_id = body.get("id") or f"scope-{uuid.uuid4().hex[:8]}"
        project_id = body.get("project_id")
        if not project_id:
            return 400, {"error": "Missing project_id"}

        scope = Scope(
            id=scope_id,
            project_id=project_id,
            allowed_targets=body.get("allowed_targets", []),
            allowed_profiles=body.get("allowed_profiles", []),
            exclusions=body.get("exclusions", []),
            authorized_by=body.get("authorized_by", "operator"),
        )
        store.save_scope(scope)
        return 201, {"scope": scope.to_dict()}

    if path == "/api/tools/jobs/run":
        return _run_assessment_job(body, store, registry)

    if path == "/api/tools/jobs/cancel":
        job_id = body.get("job_id")
        if not job_id:
            return 400, {"error": "Missing job_id"}
        with _lock:
            token = _active_cancel_tokens.get(job_id)
            if token:
                token.set()
        store.update_assessment_job(job_id, status=JobStatus.CANCELLED)
        return 200, {"status": "cancelled", "job_id": job_id}

    if path == "/api/tools/findings/validation":
        finding_id = body.get("finding_id")
        val_state = body.get("validation_state")
        note = body.get("note", "")
        if not finding_id or not val_state:
            return 400, {"error": "Missing finding_id or validation_state"}
        store.update_canonical_finding_validation(finding_id, val_state, note=note)
        return 200, {"status": "updated", "finding_id": finding_id, "validation_state": val_state}

    if path == "/api/tools/findings/remediation":
        finding_id = body.get("finding_id")
        rem_state = body.get("remediation_state")
        guidance = body.get("guidance")
        if not finding_id or not rem_state:
            return 400, {"error": "Missing finding_id or remediation_state"}
        store.update_canonical_finding_remediation(finding_id, rem_state, guidance=guidance)
        return 200, {"status": "updated", "finding_id": finding_id, "remediation_state": rem_state}

    return None


def _run_assessment_job(
    body: dict[str, Any],
    store: SQLiteStore,
    registry: SecurityToolRegistry,
) -> tuple[int, dict[str, Any]]:
    """Execute requested security tools in an isolated, tracked job."""
    project_id = body.get("project_id", "proj-default")
    tool_ids = body.get("tool_ids", ["semgrep"])
    target = body.get("target") or "."
    profile_id = body.get("profile_id", "standard")
    options = body.get("options", {})

    # Ensure project exists
    project = store.get_project(project_id)
    if not project:
        store.save_project(Project(id=project_id, name="Active Project"))

    # Fetch scope
    scopes = store.list_scopes(project_id)
    scope = Scope(**scopes[0]) if scopes else Scope(id=f"scope-{project_id}", project_id=project_id, allowed_targets=[target])

    job_id = f"job-{uuid.uuid4().hex[:8]}"
    job = AssessmentJob(
        id=job_id,
        project_id=project_id,
        scope_id=scope.id,
        profile_id=profile_id,
        tool_ids=tool_ids,
        status=JobStatus.RUNNING,
    )
    store.save_assessment_job(job)

    cancel_event = threading.Event()
    with _lock:
        _active_cancel_tokens[job_id] = cancel_event

    worker_dir = Path.cwd() / "zeroday_runs" / "jobs" / job_id
    worker = IsolatedToolWorker(work_dir=worker_dir)
    evidence_engine = EvidenceEngine(evidence_dir=worker_dir / "evidence")

    total_findings = 0
    executed_runs = []

    try:
        for tool_id in tool_ids:
            if cancel_event.is_set():
                break

            adapter = registry.get_adapter(tool_id)
            if not adapter:
                logger.warning("Requested tool not registered: %s", tool_id)
                continue

            tool_run, findings = adapter.run(
                target=target,
                project_id=project_id,
                job_id=job_id,
                worker=worker,
                scope=scope,
                options=options,
                cancel_event=cancel_event,
            )

            store.save_tool_run(tool_run)
            executed_runs.append(tool_run.to_dict())

            # Save canonical findings & evidence
            for finding in findings:
                total_findings += 1
                fid = store.save_canonical_finding(finding)

                # Generate cryptographically verified evidence artifact
                snippet = finding.source_metadata.get("lines") or finding.description or "Evidence observed during scan."
                ev_rec = evidence_engine.create_evidence_record(
                    finding_id=fid,
                    tool_run_id=tool_run.id,
                    raw_snippet=snippet,
                )
                store.save_evidence_record(ev_rec)

        # Update final job state
        final_status = JobStatus.CANCELLED if cancel_event.is_set() else JobStatus.COMPLETED
        summary = {
            "total_tools": len(tool_ids),
            "executed_tools": len(executed_runs),
            "total_findings": total_findings,
        }
        store.update_assessment_job(
            job_id,
            status=final_status,
            summary=summary,
        )

        return 200, {
            "job_id": job_id,
            "status": final_status.value,
            "summary": summary,
            "runs": executed_runs,
        }

    finally:
        with _lock:
            _active_cancel_tokens.pop(job_id, None)


def _generate_markdown_report(findings: list[dict[str, Any]], project_id: str | None) -> str:
    """Generate Markdown report from findings."""
    lines = [
        "# ZeroDayX Security Assessment Report",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Project: {project_id or 'All Projects'}",
        f"Total Findings: {len(findings)}",
        "",
        "## Executive Summary",
        "",
    ]
    sev_counts: dict[str, int] = {}
    for f in findings:
        s = f.get("severity", "medium").upper()
        sev_counts[s] = sev_counts.get(s, 0) + 1

    for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        lines.append(f"- **{s}**: {sev_counts.get(s, 0)}")

    lines.extend(["", "## Detailed Findings", ""])
    for idx, f in enumerate(findings, 1):
        lines.append(f"### {idx}. {f.get('title')}")
        lines.append(f"- **Severity**: {f.get('severity', '').upper()}")
        lines.append(f"- **Category**: {f.get('category', '').upper()}")
        lines.append(f"- **Tool**: {f.get('tool_id')}")
        lines.append(f"- **Location**: {f.get('asset_id') or 'N/A'}")
        lines.append(f"- **Validation State**: {f.get('validation_state', '').upper()}")
        lines.append(f"- **Description**: {f.get('description', '')}")
        if f.get("remediation_guidance"):
            lines.append(f"- **Remediation**: {f.get('remediation_guidance')}")
        lines.append("")

    return "\n".join(lines)


def _generate_sarif_report(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Generate OASIS SARIF 2.1.0 JSON payload."""
    results = []
    rules = []
    rule_ids_seen = set()

    for f in findings:
        rule_id = f.get("rule_id") or f.get("tool_id", "rule")
        if rule_id not in rule_ids_seen:
            rule_ids_seen.add(rule_id)
            rules.append({
                "id": rule_id,
                "name": f.get("title", rule_id),
                "shortDescription": {"text": f.get("title", rule_id)},
                "fullDescription": {"text": f.get("description", "")},
            })

        loc = f.get("location", {})
        file_path = loc.get("file_path") or "general"
        line = loc.get("line_start") or 1

        results.append({
            "ruleId": rule_id,
            "message": {"text": f.get("description") or f.get("title")},
            "level": "error" if f.get("severity") in ("critical", "high") else "warning",
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file_path},
                        "region": {"startLine": line},
                    }
                }
            ],
        })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ZeroDayX Unified Security Platform",
                        "informationUri": "https://zeroday.ai",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
