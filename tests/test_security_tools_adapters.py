"""Tests for the 7 security tool adapters and the central registry."""

from pathlib import Path

import pytest
from zeroday.security_tools.models import (
    JobStatus,
    Scope,
    Severity,
    ToolCategory,
)
from zeroday.security_tools.registry import SecurityToolRegistry
from zeroday.security_tools.worker import IsolatedToolWorker


@pytest.fixture
def registry():
    return SecurityToolRegistry()


@pytest.fixture
def worker(tmp_path):
    return IsolatedToolWorker(work_dir=tmp_path)


def test_registry_registration_and_manifests(registry):
    manifests = registry.list_manifests()
    assert len(manifests) == 7
    tool_ids = {m["tool_id"] for m in manifests}
    assert tool_ids == {"semgrep", "gitleaks", "osv_scanner", "trivy", "checkov", "nuclei", "zap"}

    # All tools report available (either system binary or fixture)
    for m in manifests:
        assert m["is_available"] is True


def test_semgrep_adapter_execution(registry, worker):
    adapter = registry.get_adapter("semgrep")
    assert adapter is not None
    assert adapter.manifest.category == ToolCategory.SAST

    # Verify command shape
    cmd = adapter.build_command("/path/to/code", {"config": "p/security"})
    assert cmd[0] == "semgrep"
    assert "scan" in cmd
    assert "/path/to/code" in cmd

    # Run against fixture
    record, findings = adapter.run(
        target="/path/to/code",
        project_id="proj-1",
        job_id="job-1",
        worker=worker,
    )
    assert record.status == JobStatus.COMPLETED
    assert len(findings) == 2
    assert any("SQL Injection" in f.title or "sql-injection" in f.rule_id for f in findings)
    assert any("pickle" in f.title or "pickle" in f.rule_id for f in findings)


def test_gitleaks_adapter_execution(registry, worker):
    adapter = registry.get_adapter("gitleaks")
    assert adapter is not None
    assert adapter.manifest.category == ToolCategory.SECRETS

    record, findings = adapter.run(
        target="/repo",
        project_id="proj-1",
        job_id="job-1",
        worker=worker,
    )
    assert record.status == JobStatus.COMPLETED
    assert len(findings) == 2
    assert all(f.severity == Severity.CRITICAL for f in findings)
    assert all(f.category == ToolCategory.SECRETS for f in findings)


def test_osv_scanner_adapter_execution(registry, worker):
    adapter = registry.get_adapter("osv_scanner")
    assert adapter is not None
    assert adapter.manifest.category == ToolCategory.SCA

    record, findings = adapter.run(
        target="requirements.txt",
        project_id="proj-1",
        job_id="job-1",
        worker=worker,
    )
    assert record.status == JobStatus.COMPLETED
    assert len(findings) == 2
    assert any("CVE-2023-49083" in f.cve for f in findings)
    assert any("cryptography" in f.title for f in findings)


def test_trivy_adapter_execution(registry, worker):
    adapter = registry.get_adapter("trivy")
    assert adapter is not None
    assert adapter.manifest.category == ToolCategory.CONTAINER

    record, findings = adapter.run(
        target="zerodayx-backend:v1.0.0",
        project_id="proj-1",
        job_id="job-1",
        worker=worker,
    )
    assert record.status == JobStatus.COMPLETED
    assert len(findings) == 2
    assert any(f.severity == Severity.CRITICAL for f in findings)
    assert any("CVE-2023-5363" in f.cve for f in findings)


def test_checkov_adapter_execution(registry, worker):
    adapter = registry.get_adapter("checkov")
    assert adapter is not None
    assert adapter.manifest.category == ToolCategory.IAC

    record, findings = adapter.run(
        target="/terraform",
        project_id="proj-1",
        job_id="job-1",
        worker=worker,
    )
    assert record.status == JobStatus.COMPLETED
    assert len(findings) == 2
    assert any("CKV_AWS_18" in f.title for f in findings)
    assert any("CKV_AWS_19" in f.title for f in findings)


def test_nuclei_adapter_scope_and_execution(registry, worker):
    adapter = registry.get_adapter("nuclei")
    assert adapter is not None
    assert adapter.manifest.category == ToolCategory.DAST

    scope = Scope(
        id="s-auth",
        project_id="p-1",
        allowed_targets=["https://app.example.com"],
    )

    # 1. In-scope execution
    record, findings = adapter.run(
        target="https://app.example.com",
        project_id="proj-1",
        job_id="job-1",
        worker=worker,
        scope=scope,
    )
    assert record.status == JobStatus.COMPLETED
    assert len(findings) == 2
    assert any("exposed-admin-panel" in f.rule_id for f in findings)
    assert any("cve-2021-41773" in f.rule_id for f in findings)

    # 2. Out-of-scope execution blocked by policy
    blocked_record, blocked_findings = adapter.run(
        target="https://unauthorized-victim.com",
        project_id="proj-1",
        job_id="job-2",
        worker=worker,
        scope=scope,
    )
    assert blocked_record.status == JobStatus.POLICY_BLOCKED
    assert len(blocked_findings) == 0


def test_zap_adapter_scope_and_execution(registry, worker):
    adapter = registry.get_adapter("zap")
    assert adapter is not None
    assert adapter.manifest.category == ToolCategory.API

    scope = Scope(
        id="s-auth",
        project_id="p-1",
        allowed_targets=["https://app.example.com"],
    )

    # 1. In-scope execution
    record, findings = adapter.run(
        target="https://app.example.com",
        project_id="proj-1",
        job_id="job-1",
        worker=worker,
        scope=scope,
    )
    assert record.status == JobStatus.COMPLETED
    assert len(findings) == 2
    assert any("10038" in f.rule_id for f in findings)
    assert any("SameSite" in f.title for f in findings)

    # 2. Private IP blocked by policy
    blocked_record, blocked_findings = adapter.run(
        target="http://192.168.1.100:8080",
        project_id="proj-1",
        job_id="job-2",
        worker=worker,
        scope=scope,
    )
    assert blocked_record.status == JobStatus.POLICY_BLOCKED
    assert len(blocked_findings) == 0
