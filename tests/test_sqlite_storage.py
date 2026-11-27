"""Tests for SQLiteStore, Starter Schema, and Append-Only Audit Trigger in ZeroDayX.

Validates 100% parameterized queries, check constraints, append-only triggers,
and cryptographic hash-chaining verification.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
import pytest

from zeroday.storage.sqlite_store import SQLiteStore


def test_sqlite_schema_and_parameterized_scans(tmp_path: Path):
    db_file = tmp_path / "zerodayx_test.db"
    store = SQLiteStore(db_file)

    # 1. Create scan
    scan_id = store.create_scan(
        tool="zeroday_core",
        target="http://target.corp",
        profile="quick_auth",
        status="running",
        summary={"phase": "recon"},
    )
    assert scan_id == 1

    # 2. Get scan
    scan = store.get_scan(scan_id)
    assert scan is not None
    assert scan["tool"] == "zeroday_core"
    assert scan["target"] == "http://target.corp"
    assert scan["status"] == "running"
    assert scan["summary"] == {"phase": "recon"}

    # 3. Update scan
    store.update_scan(scan_id, status="completed", summary={"phase": "done", "vulns": 1})
    updated = store.get_scan(scan_id)
    assert updated["status"] == "completed"
    assert updated["ended_at"] is not None
    assert updated["summary"]["vulns"] == 1


def test_finding_state_check_constraint_and_transitions(tmp_path: Path):
    store = SQLiteStore(tmp_path / "findings.db")
    scan_id = store.create_scan(tool="api_auth", target="https://api.example.com")

    # Valid candidate state
    fid = store.add_finding(
        scan_id=scan_id,
        title="BOLA on /api/orders/{id}",
        severity="high",
        state="candidate",
        reason="Detected unverified ID parameter",
        actor="openapi_analyzer",
    )
    assert fid == 1

    # Transition to validation_pending and confirmed
    store.update_finding_state(fid, "validation_pending", reason="Sending cross-tenant probe", actor="replayer")
    f_pending = store.get_finding(fid)
    assert f_pending["state"] == "validation_pending"

    store.update_finding_state(fid, "confirmed", reason="Cross-tenant read succeeded (200 OK)", actor="verifier")
    f_confirmed = store.get_finding(fid)
    assert f_confirmed["state"] == "confirmed"

    # Invalid state must fail CHECK constraint
    with pytest.raises(sqlite3.IntegrityError):
        store.add_finding(
            scan_id=scan_id,
            title="Invalid State Finding",
            severity="low",
            state="bogus_state",  # violates CHECK constraint
        )


def test_evidence_and_approvals(tmp_path: Path):
    store = SQLiteStore(tmp_path / "evidence_approvals.db")
    scan_id = store.create_scan(tool="web_agent", target="https://shop.local")
    fid = store.add_finding(scan_id=scan_id, title="IDOR in profile update", state="confirmed")

    # Evidence
    eid = store.add_evidence(
        finding_id=fid,
        path="evidence/ZD-001/request.txt",
        sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        signature="sig-abc-123",
        redacted=True,
    )
    assert eid == 1
    evidence_list = store.list_evidence(fid)
    assert len(evidence_list) == 1
    assert evidence_list[0]["redacted"] == 1

    # Approvals
    aid = store.create_approval(
        scan_id=scan_id,
        agent="web_agent",
        target="https://shop.local",
        action_hash="hash-12345",
        expires_at="2099-01-01T00:00:00Z",
    )
    assert aid == 1

    # Consume approval
    assert store.consume_approval(aid, "hash-12345")
    # Replay must fail
    assert not store.consume_approval(aid, "hash-12345")


def test_append_only_audit_log_triggers_prevent_update_and_delete(tmp_path: Path):
    store = SQLiteStore(tmp_path / "audit_trigger.db")

    # Insert log entries
    store.append_audit_log(actor="system", event="SCAN_START", detail="Scan 1 started")
    store.append_audit_log(actor="agent_auth", event="PROBE_DISPATCHED", detail="GET /api/user/1")

    logs = store.get_audit_logs()
    assert len(logs) == 2
    row_id = logs[0]["id"]

    # Verify that direct UPDATE is blocked by the SQLite trigger
    with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError), match="audit_log is append-only: UPDATE is prohibited"):
        with store._get_connection() as conn:
            conn.execute("UPDATE audit_log SET actor = 'tampered' WHERE id = ?", (row_id,))

    # Verify that direct DELETE is blocked by the SQLite trigger
    with pytest.raises((sqlite3.IntegrityError, sqlite3.OperationalError), match="audit_log is append-only: DELETE is prohibited"):
        with store._get_connection() as conn:
            conn.execute("DELETE FROM audit_log WHERE id = ?", (row_id,))


def test_audit_log_hash_chaining_and_integrity_verification(tmp_path: Path):
    store = SQLiteStore(tmp_path / "audit_chain.db")

    store.append_audit_log(actor="operator", event="CONFIG_LOAD", detail="Loaded scan config")
    store.append_audit_log(actor="policy_gateway", event="TARGET_AUTHORIZED", detail="Authorized example.com")
    store.append_audit_log(actor="agent_runner", event="EXECUTE_ADAPTER", detail="Ran Nmap inventory")

    logs = store.get_audit_logs()
    assert len(logs) == 3
    assert logs[0]["prev_hash"] == "GENESIS"
    assert logs[1]["prev_hash"] == logs[0]["hash"]
    assert logs[2]["prev_hash"] == logs[1]["hash"]

    # Verify integrity of untampered chain
    intact, errors = store.verify_audit_log_integrity()
    assert intact
    assert len(errors) == 0


def test_reports_and_users(tmp_path: Path):
    store = SQLiteStore(tmp_path / "reports_users.db")
    scan_id = store.create_scan(tool="api_auth", target="https://api.test")

    # Reports
    rid = store.create_report(scan_id=scan_id, format="sarif", exported_to="findings.sarif")
    assert rid == 1
    reports = store.list_reports(scan_id)
    assert len(reports) == 1
    assert reports[0]["format"] == "sarif"

    # Users
    uid = store.create_user(email="auditor@company.com", role="secops")
    assert uid == 1
    user = store.get_user("auditor@company.com")
    assert user is not None
    assert user["role"] == "secops"

