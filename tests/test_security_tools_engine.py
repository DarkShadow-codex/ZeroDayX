"""Tests for Evidence Engine, Coverage Analyzer, and Isolated Worker."""

import threading
import time
from pathlib import Path

import pytest
from zeroday.security_tools.coverage import CoverageAnalyzer
from zeroday.security_tools.evidence_engine import EvidenceEngine
from zeroday.security_tools.models import (
    CanonicalFinding,
    CoverageState,
    FindingLocation,
    JobStatus,
    Scope,
    Severity,
    ToolCategory,
    ToolRunRecord,
)
from zeroday.security_tools.worker import IsolatedToolWorker


def test_evidence_secret_redaction():
    engine = EvidenceEngine()
    sample = (
        "Found AWS_KEY=AKIAIOSFODNN7EXAMPLE and secret=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY. "
        "Also token=ghp_1234567890abcdefghijklmnopqrstuvwxyz and bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    )
    cleaned, was_redacted = engine.redact_secrets(sample)
    assert was_redacted is True
    assert "AKIA" not in cleaned
    assert "[REDACTED_AWS_KEY]" in cleaned
    assert "ghp_" not in cleaned
    assert "[REDACTED_GITHUB_TOKEN]" in cleaned
    assert "[REDACTED_JWT]" in cleaned


def test_deterministic_fingerprint():
    fp1 = EvidenceEngine.compute_fingerprint(
        tool_id="semgrep",
        category=ToolCategory.SAST,
        rule_id="python.lang.security.injection.sql",
        file_path="src/db.py",
        line_start=15,
    )
    fp2 = EvidenceEngine.compute_fingerprint(
        tool_id="semgrep",
        category=ToolCategory.SAST,
        rule_id="python.lang.security.injection.sql",
        file_path="src/db.py",
        line_start=15,
    )
    fp3 = EvidenceEngine.compute_fingerprint(
        tool_id="semgrep",
        category=ToolCategory.SAST,
        rule_id="python.lang.security.injection.sql",
        file_path="src/other.py",
        line_start=15,
    )
    assert fp1 == fp2
    assert fp1 != fp3


def test_coverage_analyzer():
    categories = {
        "semgrep": ToolCategory.SAST,
        "gitleaks": ToolCategory.SECRETS,
        "osv_scanner": ToolCategory.SCA,
    }

    tool_runs = [
        ToolRunRecord(
            id="r1",
            job_id="j1",
            tool_id="semgrep",
            version="1.60",
            status=JobStatus.COMPLETED,
            finding_count=1,
        ),
        ToolRunRecord(
            id="r2",
            job_id="j1",
            tool_id="gitleaks",
            version="8.18",
            status=JobStatus.COMPLETED,
            finding_count=2,
        ),
    ]

    findings = [
        CanonicalFinding(
            id="f1",
            project_id="p1",
            asset_id="a1",
            job_id="j1",
            tool_id="semgrep",
            tool_version="1.60",
            fingerprint="fp1",
            title="SAST Finding",
            description="",
            category=ToolCategory.SAST,
            location=FindingLocation(file_path="app.py"),
            severity=Severity.HIGH,
        ),
        CanonicalFinding(
            id="f2",
            project_id="p1",
            asset_id="a1",
            job_id="j1",
            tool_id="gitleaks",
            tool_version="8.18",
            fingerprint="fp2",
            title="Leaked Key",
            description="",
            category=ToolCategory.SECRETS,
            location=FindingLocation(file_path=".env"),
            severity=Severity.CRITICAL,
        ),
    ]

    report = CoverageAnalyzer.analyze(tool_runs, findings, categories)
    assert report["tested_categories"] == 2
    assert report["total_categories"] == 7
    assert report["coverage_percent"] > 0

    sast_stat = next(c for c in report["categories"] if c["category"] == "sast")
    assert sast_stat["status"] == CoverageState.TESTED.value
    assert sast_stat["finding_count"] == 1
    assert sast_stat["high_count"] == 1

    secrets_stat = next(c for c in report["categories"] if c["category"] == "secrets")
    assert secrets_stat["status"] == CoverageState.TESTED.value
    assert secrets_stat["critical_count"] == 1

    dast_stat = next(c for c in report["categories"] if c["category"] == "dast")
    assert dast_stat["status"] == CoverageState.NOT_TESTED.value


def test_isolated_worker_execution(tmp_path):
    worker = IsolatedToolWorker(work_dir=tmp_path, default_timeout_seconds=5)

    # 1. Successful execution using python -c
    res = worker.execute_command(["python", "-c", "print('hello from isolated worker')"])
    assert res.exit_code == 0
    assert "hello from isolated worker" in res.stdout

    # 2. Timeout handling
    res_timeout = worker.execute_command(
        ["python", "-c", "import time; time.sleep(10)"],
        timeout_seconds=1,
    )
    assert res_timeout.timed_out is True
    assert res_timeout.exit_code != 0

    # 3. Cancellation handling
    cancel_evt = threading.Event()
    cancel_evt.set()  # Pre-cancelled
    res_cancel = worker.execute_command(
        ["python", "-c", "print('should not run')"],
        cancel_event=cancel_evt,
    )
    assert res_cancel.cancelled is True


def test_isolated_worker_scope_validation():
    worker = IsolatedToolWorker(work_dir=Path("."))
    scope = Scope(
        id="s1",
        project_id="p1",
        allowed_targets=["https://app.example.com", "api.example.com"],
    )

    # Allowed target
    ok, _ = worker.validate_target_scope("https://app.example.com/login", scope)
    assert ok is True

    # Unauthorized external host
    ok, reason = worker.validate_target_scope("https://evil.attacker.com", scope)
    assert ok is False

    # Blocked private IP
    ok, reason = worker.validate_target_scope("http://192.168.1.5:8080", scope)
    assert ok is False
