"""Automated tests for Security Tools viewer API endpoints."""

import pytest
from zeroday.interface.viewer.tools_api import (
    handle_tools_get,
    handle_tools_post,
)
from zeroday.security_tools.models import (
    ToolCategory,
    ValidationState,
)
from zeroday.security_tools.registry import SecurityToolRegistry
from zeroday.storage.sqlite_store import SQLiteStore


@pytest.fixture
def store(tmp_path):
    return SQLiteStore(tmp_path / "test_api.db")


@pytest.fixture
def registry():
    return SecurityToolRegistry()


def test_api_tools_catalog(store, registry):
    status, data = handle_tools_get("/api/tools", {}, store, registry)
    assert status == 200
    assert "tools" in data
    assert len(data["tools"]) == 7
    categories = {t["category"] for t in data["tools"]}
    assert "sast" in categories
    assert "secrets" in categories
    assert "sca" in categories


def test_api_projects_and_scopes(store, registry):
    # 1. Create project
    status, p_data = handle_tools_post(
        "/api/tools/projects",
        {
            "id": "proj-frontend",
            "name": "Frontend Application",
            "repository_path": "/workspace/fe",
            "allowed_targets": ["https://frontend.internal"],
        },
        store,
        registry,
    )
    assert status == 201
    assert p_data["project"]["id"] == "proj-frontend"
    assert p_data["scope"]["project_id"] == "proj-frontend"

    # 2. List projects
    status, list_data = handle_tools_get("/api/tools/projects", {}, store, registry)
    assert status == 200
    assert any(p["id"] == "proj-frontend" for p in list_data["projects"])

    # 3. List scopes for project
    status, scopes_data = handle_tools_get(
        "/api/tools/scopes",
        {"project_id": ["proj-frontend"]},
        store,
        registry,
    )
    assert status == 200
    assert len(scopes_data["scopes"]) >= 1


def test_api_run_job_and_retrieve_findings(store, registry):
    # Setup project
    handle_tools_post(
        "/api/tools/projects",
        {
            "id": "proj-target",
            "name": "Target App",
            "allowed_targets": ["https://app.example.com"],
        },
        store,
        registry,
    )

    # Launch Job with Semgrep and Gitleaks
    status, job_res = handle_tools_post(
        "/api/tools/jobs/run",
        {
            "project_id": "proj-target",
            "tool_ids": ["semgrep", "gitleaks"],
            "target": "src/",
        },
        store,
        registry,
    )
    assert status == 200
    assert job_res["status"] == "completed"
    job_id = job_res["job_id"]
    assert job_res["summary"]["total_findings"] == 4  # 2 semgrep + 2 gitleaks

    # Query Findings
    status, fnd_res = handle_tools_get(
        "/api/tools/findings",
        {"project_id": ["proj-target"]},
        store,
        registry,
    )
    assert status == 200
    assert fnd_res["count"] == 4
    first_finding = fnd_res["findings"][0]
    fid = first_finding["id"]

    # Query Evidence for finding
    status, ev_res = handle_tools_get(
        "/api/tools/evidence",
        {"finding_id": [fid]},
        store,
        registry,
    )
    assert status == 200
    assert len(ev_res["evidence"]) >= 1
    assert ev_res["evidence"][0]["digest"]

    # Update Validation State
    status, val_res = handle_tools_post(
        "/api/tools/findings/validation",
        {
            "finding_id": fid,
            "validation_state": "validated",
            "note": "Verified by security lead",
        },
        store,
        registry,
    )
    assert status == 200
    assert val_res["status"] == "updated"

    # Query Coverage
    status, cov_res = handle_tools_get(
        "/api/tools/coverage",
        {"project_id": ["proj-target"]},
        store,
        registry,
    )
    assert status == 200
    assert cov_res["tested_categories"] == 2
    assert cov_res["coverage_percent"] > 0

    # Test SARIF Export
    status, sarif_res = handle_tools_get(
        "/api/tools/export",
        {"format": ["sarif"], "project_id": ["proj-target"]},
        store,
        registry,
    )
    assert status == 200
    assert sarif_res["version"] == "2.1.0"
    assert len(sarif_res["runs"][0]["results"]) == 4

    # Test Markdown Export
    status, md_res = handle_tools_get(
        "/api/tools/export",
        {"format": ["markdown"], "project_id": ["proj-target"]},
        store,
        registry,
    )
    assert status == 200
    assert "ZeroDayX Security Assessment Report" in md_res["markdown"]
