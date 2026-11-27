"""Unit tests for SQLiteStore security tools workspace extension."""

import pytest
from zeroday.security_tools.models import (
    AssessmentJob,
    CanonicalFinding,
    EvidenceRecord,
    FindingLocation,
    JobStatus,
    Project,
    RemediationState,
    Scope,
    Severity,
    ToolCategory,
    ToolRunRecord,
    ValidationState,
)
from zeroday.storage.sqlite_store import SQLiteStore


def test_project_and_scope_crud(tmp_path):
    db_path = tmp_path / "test_sec.db"
    store = SQLiteStore(db_path)

    # 1. Project
    project = Project(
        id="proj-alpha",
        name="Project Alpha",
        owner="security-eng",
        repository_path="/workspace/alpha",
    )
    saved_pid = store.save_project(project)
    assert saved_pid == "proj-alpha"

    p = store.get_project("proj-alpha")
    assert p is not None
    assert p["name"] == "Project Alpha"
    assert p["archive_state"] is False

    # 2. Scope
    scope = Scope(
        id="scope-alpha",
        project_id="proj-alpha",
        allowed_targets=["https://alpha.internal", "alpha.internal"],
        allowed_profiles=["sast", "secrets"],
        exclusions=["https://alpha.internal/admin"],
    )
    saved_sid = store.save_scope(scope)
    assert saved_sid == "scope-alpha"

    s = store.get_scope("scope-alpha")
    assert s is not None
    assert "https://alpha.internal" in s["allowed_targets"]
    assert "sast" in s["allowed_profiles"]


def test_assessment_job_and_tool_run_lifecycle(tmp_path):
    db_path = tmp_path / "test_sec.db"
    store = SQLiteStore(db_path)

    # Create parent project
    store.save_project(Project(id="p1", name="P1"))
    store.save_scope(Scope(id="s1", project_id="p1"))

    # Create Job
    job = AssessmentJob(
        id="job-101",
        project_id="p1",
        scope_id="s1",
        profile_id="sast_only",
        tool_ids=["semgrep", "gitleaks"],
        status=JobStatus.RUNNING,
    )
    store.save_assessment_job(job)

    j = store.get_assessment_job("job-101")
    assert j["status"] == "running"
    assert "semgrep" in j["tool_ids"]

    # Tool Run
    tr = ToolRunRecord(
        id="run-semgrep-1",
        job_id="job-101",
        tool_id="semgrep",
        version="1.60.0",
        status=JobStatus.RUNNING,
    )
    store.save_tool_run(tr)

    store.update_tool_run(
        "run-semgrep-1",
        status=JobStatus.COMPLETED,
        exit_code=0,
        finding_count=2,
    )

    r = store.get_tool_run("run-semgrep-1")
    assert r["status"] == "completed"
    assert r["finding_count"] == 2
    assert r["exit_code"] == 0

    # Complete Job
    store.update_assessment_job("job-101", status=JobStatus.COMPLETED, summary={"findings": 2})
    j_after = store.get_assessment_job("job-101")
    assert j_after["status"] == "completed"
    assert j_after["summary"]["findings"] == 2


def test_canonical_finding_deduplication_and_evidence(tmp_path):
    db_path = tmp_path / "test_sec.db"
    store = SQLiteStore(db_path)

    store.save_project(Project(id="p1", name="P1"))
    store.save_scope(Scope(id="s1", project_id="p1"))
    store.save_assessment_job(AssessmentJob(id="j1", project_id="p1", scope_id="s1", profile_id="test"))

    finding = CanonicalFinding(
        id="f-001",
        project_id="p1",
        asset_id="default",
        job_id="j1",
        tool_id="semgrep",
        tool_version="1.60.0",
        fingerprint="sha256-abc-123",
        title="SQL Injection Vulnerability",
        description="Unsanitized user input in query",
        category=ToolCategory.SAST,
        location=FindingLocation(file_path="app/views.py", line_start=42),
        severity=Severity.HIGH,
        validation_state=ValidationState.CANDIDATE,
        evidence_refs=["ev-01"],
    )

    fid1 = store.save_canonical_finding(finding)
    assert fid1 == "f-001"

    # Save evidence record
    ev = EvidenceRecord(
        id="ev-01",
        finding_id="f-001",
        tool_run_id="run-1",
        artifact_ref="evidence/f-001.txt",
        digest="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        raw_snippet="cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
    )
    store.save_evidence_record(ev)

    ev_list = store.list_evidence_records("f-001")
    assert len(ev_list) == 1
    assert ev_list[0]["digest"] == ev.digest

    # Duplicate submission with same fingerprint
    finding_dup = CanonicalFinding(
        id="f-999",  # Different ID, same fingerprint
        project_id="p1",
        asset_id="default",
        job_id="j1",
        tool_id="semgrep",
        tool_version="1.60.0",
        fingerprint="sha256-abc-123",
        title="SQL Injection Vulnerability",
        description="Unsanitized user input in query",
        category=ToolCategory.SAST,
        location=FindingLocation(file_path="app/views.py", line_start=42),
        severity=Severity.CRITICAL,  # Escalated
        evidence_refs=["ev-02"],
    )
    fid2 = store.save_canonical_finding(finding_dup)
    assert fid2 == "f-001"  # Returns original ID

    # Check updated finding
    f_updated = store.get_canonical_finding("f-001")
    assert f_updated["severity"] == "critical"
    assert "ev-01" in f_updated["evidence_refs"]
    assert "ev-02" in f_updated["evidence_refs"]

    # Test validation transition
    store.update_canonical_finding_validation("f-001", ValidationState.CORROBORATED, note="Verified by Gitleaks correlation")
    f_corroborated = store.get_canonical_finding("f-001")
    assert f_corroborated["validation_state"] == "corroborated"
    assert len(f_corroborated["retest_history"]) == 1
    assert f_corroborated["retest_history"][0]["to_state"] == "corroborated"
