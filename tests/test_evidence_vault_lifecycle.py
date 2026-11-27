"""Tests for EvidenceVault and Candidate Finding Lifecycle in ZeroDayX.

Validates path traversal prevention, secret redaction, cryptographic manifest signing,
tamper detection, and candidate-to-confirmed state machine transitions.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from zeroday.findings.evidence import EvidenceVault
from zeroday.findings.lifecycle import (
    CandidateLifecycleManager,
    InvalidFindingTransitionError,
)
from zeroday.findings.models import CandidateState


def test_evidence_vault_traversal_rejection(tmp_path: Path):
    vault = EvidenceVault(tmp_path)

    # 1. Path traversal in finding_id
    with pytest.raises(ValueError, match="Path traversal"):
        vault.store_evidence(
            "../../etc/passwd",
            scan_id="scan-1",
            agent_id="web",
            request_text="GET / HTTP/1.1",
        )

    with pytest.raises(ValueError, match="Path traversal"):
        vault.store_evidence(
            "..\\windows\\system32",
            scan_id="scan-1",
            agent_id="web",
            request_text="GET / HTTP/1.1",
        )

    # 2. Path traversal in PoC filenames
    with pytest.raises(ValueError, match="Path traversal"):
        vault.store_evidence(
            "ZD-F-001",
            scan_id="scan-1",
            agent_id="web",
            poc_files={"../../exploit.py": "import os; os.system('whoami')"},
        )


def test_evidence_vault_secret_redaction_and_manifest_signing(tmp_path: Path):
    vault = EvidenceVault(tmp_path, signing_key=b"test-secret-key-12345")

    req_raw = "GET /api/user HTTP/1.1\nAuthorization: Bearer super_secret_jwt_token_12345"
    resp_raw = "HTTP/1.1 200 OK\nSet-Cookie: session=secret_session_cookie_abcde"
    cmd_raw = "curl -H 'X-Api-Key: api_key_9876543210' https://target.com"

    hashes = vault.store_evidence(
        "ZD-F-100",
        scan_id="scan-1",
        agent_id="api_tester",
        request_text=req_raw,
        response_text=resp_raw,
        commands_text=cmd_raw,
        poc_files={"poc.py": "api_key = 'sk_live_123456789'"},
    )

    vault_dir = tmp_path / "evidence" / "ZD-F-100"
    assert (vault_dir / "manifest.json").exists()
    assert (vault_dir / "manifest.sig").exists()

    # Verify secrets were redacted on disk
    req_disk = (vault_dir / "request.txt").read_text(encoding="utf-8")
    assert "super_secret_jwt_token_12345" not in req_disk
    assert "REDACTED" in req_disk

    cmd_disk = (vault_dir / "commands.txt").read_text(encoding="utf-8")
    assert "api_key_9876543210" not in cmd_disk
    assert "REDACTED" in cmd_disk

    # Verify intact evidence vault passes verification
    is_valid, errors = vault.verify_vault_integrity("ZD-F-100")
    assert is_valid
    assert len(errors) == 0


def test_evidence_vault_tamper_detection(tmp_path: Path):
    vault = EvidenceVault(tmp_path, signing_key=b"integrity-key-xyz")

    vault.store_evidence(
        "ZD-F-200",
        scan_id="scan-2",
        agent_id="verifier",
        request_text="GET /orders/1 HTTP/1.1",
        response_text='{"order_id": 1, "owner": "alice"}',
    )

    vault_dir = tmp_path / "evidence" / "ZD-F-200"

    # 1. Tamper with evidence file content
    resp_file = vault_dir / "response.txt"
    resp_file.write_text('{"order_id": 1, "owner": "TAMPERED"}', encoding="utf-8")

    is_valid, errors = vault.verify_vault_integrity("ZD-F-200")
    assert not is_valid
    assert any("Hash mismatch for response.txt" in err for err in errors)

    # 2. Tamper with manifest signature
    sig_file = vault_dir / "manifest.sig"
    sig_file.write_text("corrupted_signature_12345", encoding="utf-8")

    is_valid, errors = vault.verify_vault_integrity("ZD-F-200")
    assert not is_valid
    assert any("Manifest signature verification failed" in err for err in errors)


def test_candidate_finding_lifecycle_state_machine():
    manager = CandidateLifecycleManager()
    fid = "ZD-CAND-001"

    # 1. candidate -> observed
    rec1 = manager.transition(
        fid,
        current_state=CandidateState.CANDIDATE,
        target_state=CandidateState.OBSERVED,
        actor="nmap_adapter",
        reason="Open port 8080 and swagger UI detected",
    )
    assert rec1.to_state == CandidateState.OBSERVED
    assert rec1.actor == "nmap_adapter"

    # 2. observed -> validation_pending
    rec2 = manager.transition(
        fid,
        current_state=CandidateState.OBSERVED,
        target_state=CandidateState.VALIDATION_PENDING,
        actor="replayer",
        reason="Dispatched cross-tenant authorization probe",
    )
    assert rec2.to_state == CandidateState.VALIDATION_PENDING

    # 3. validation_pending -> confirmed
    rec3 = manager.transition(
        fid,
        current_state=CandidateState.VALIDATION_PENDING,
        target_state=CandidateState.CONFIRMED,
        actor="verification_engine",
        reason="Tenant B accessed Tenant A record with 200 OK and valid JSON body",
    )
    assert rec3.to_state == CandidateState.CONFIRMED
    assert len(manager.history) == 3

    # 4. Illegal transition: cannot jump candidate -> confirmed directly
    with pytest.raises(InvalidFindingTransitionError, match="Cannot transition finding"):
        manager.transition(
            "ZD-CAND-002",
            current_state=CandidateState.CANDIDATE,
            target_state=CandidateState.CONFIRMED,
            actor="attacker",
            reason="Illegal bypass attempt",
        )

