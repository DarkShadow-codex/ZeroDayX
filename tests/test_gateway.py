"""Tests for Policy Enforcement Gateway and Approval Binding in ZeroDayX.

Validates gateway bypass prevention, kill switch halt, role permissions,
action hash binding, and expired-token rejection.
"""

from __future__ import annotations

import time
import pytest

from zeroday.policy.action_policy import ActionPolicyConfig, ActionPolicyEngine
from zeroday.policy.approvals import ApprovalManager, ApprovalStatus, compute_action_hash
from zeroday.policy.gateway import PolicyEnforcementGateway
from zeroday.policy.kill_switch import KillCondition, KillSwitch
from zeroday.policy.permissions import PermissionValidator
from zeroday.policy.scope import ScopeConfig, ScopeEngine


def test_gateway_authorizes_valid_action():
    scope = ScopeEngine(ScopeConfig(allowed_domains=["example.com"]))
    gateway = PolicyEnforcementGateway(scope_engine=scope)

    decision = gateway.authorize(
        tool="shell",
        target="example.com",
        agent_id="recon",
        action="echo hello",
        args={"cmd": "echo hello"},
    )
    assert decision.allowed
    assert decision.risk_level == "LOW"


def test_gateway_blocks_kill_switch():
    kill_switch = KillSwitch()
    gateway = PolicyEnforcementGateway(kill_switch=kill_switch)

    # Trigger kill switch
    kill_switch.trigger(KillCondition.OPERATOR_OVERRIDE, reason="Manual shutdown")

    decision = gateway.authorize(
        tool="shell",
        target="example.com",
        agent_id="recon",
        action="echo hello",
    )
    assert not decision.allowed
    assert "kill switch" in decision.reason.lower()


def test_gateway_rejects_target_argument_and_command_injection():
    gateway = PolicyEnforcementGateway()

    # Leading dash (argument injection)
    dec1 = gateway.authorize(tool="nmap", target="-sT", agent_id="recon")
    assert not dec1.allowed
    assert "Target validation rejected" in dec1.reason

    # Shell command injection in target
    dec2 = gateway.authorize(tool="nmap", target="target.com; whoami", agent_id="recon")
    assert not dec2.allowed
    assert "Target validation rejected" in dec2.reason


def test_gateway_blocks_out_of_scope_and_private_ips():
    scope = ScopeConfig(
        allowed_domains=["api.example.com"],
        allow_private_ranges=False,
    )
    gateway = PolicyEnforcementGateway(scope_engine=ScopeEngine(scope))

    # Out of scope domain
    dec1 = gateway.authorize(tool="shell", target="evil.com", agent_id="recon")
    assert not dec1.allowed
    assert "Scope boundary denied" in dec1.reason

    # Private IP blocked by default
    dec2 = gateway.authorize(tool="shell", target="169.254.169.254", agent_id="recon")
    assert not dec2.allowed
    assert "Scope boundary denied" in dec2.reason


def test_gateway_enforces_agent_permissions():
    validator = PermissionValidator()
    # 'source' agent cannot execute network/shell tools
    gateway = PolicyEnforcementGateway(permission_validator=validator)

    decision = gateway.authorize(
        tool="browser",
        target="example.com",
        agent_id="source",
    )
    assert not decision.allowed
    assert "Permission denied" in decision.reason


def test_gateway_high_risk_requires_approval_binding():
    scope = ScopeEngine(ScopeConfig(allowed_domains=["example.com"]))
    approvals = ApprovalManager(default_timeout_s=300.0)
    gateway = PolicyEnforcementGateway(scope_engine=scope, approval_manager=approvals)

    dangerous_args = {"cmd": "rm -rf /workspace/data"}

    # 1. Without approval token, high risk action is blocked
    dec_blocked = gateway.authorize(
        tool="shell",
        target="example.com",
        agent_id="recon",
        action="rm -rf /workspace/data",
        args=dangerous_args,
    )
    assert not dec_blocked.allowed
    assert dec_blocked.requires_approval
    assert "requires a valid operator approval token" in dec_blocked.reason

    # 2. Operator creates and approves bound request
    action_hash = compute_action_hash("shell", "example.com", dangerous_args)
    req = approvals.create_request(
        scan_id="scan-001",
        agent_id="recon",
        action="delete_data",
        risk="HIGH",
        target="example.com",
        reason="Clean workspace directory",
        action_hash=action_hash,
    )
    approvals.approve(req.approval_id, resolved_by="lead_auditor")

    # 3. With valid approval token, gateway authorizes
    dec_allowed = gateway.authorize(
        tool="shell",
        target="example.com",
        agent_id="recon",
        action="rm -rf /workspace/data",
        args=dangerous_args,
        approval_token=req.approval_id,
    )
    assert dec_allowed.allowed


def test_gateway_rejects_expired_approval_token():
    scope = ScopeEngine(ScopeConfig(allowed_domains=["example.com"]))
    approvals = ApprovalManager()
    gateway = PolicyEnforcementGateway(scope_engine=scope, approval_manager=approvals)

    dangerous_args = {"cmd": "drop_database"}
    action_hash = compute_action_hash("shell", "example.com", dangerous_args)

    # Create token with instant expiry
    req = approvals.create_request(
        scan_id="scan-001",
        agent_id="recon",
        action="drop_database",
        risk="HIGH",
        target="example.com",
        reason="Testing DB flush",
        action_hash=action_hash,
        expires_in_s=0.01,
    )
    # Approve it
    req.status = ApprovalStatus.APPROVED
    time.sleep(0.05)  # Let it expire

    decision = gateway.authorize(
        tool="shell",
        target="example.com",
        agent_id="recon",
        action="drop_database",
        args=dangerous_args,
        approval_token=req.approval_id,
    )
    assert not decision.allowed
    assert "has expired" in decision.reason


def test_gateway_rejects_replayed_or_mismatched_approval_token():
    scope = ScopeEngine(ScopeConfig(allowed_domains=["example.com"]))
    approvals = ApprovalManager()
    gateway = PolicyEnforcementGateway(scope_engine=scope, approval_manager=approvals)

    args_original = {"cmd": "service nginx restart"}
    action_hash_original = compute_action_hash("shell", "example.com", args_original)

    req = approvals.create_request(
        scan_id="scan-001",
        agent_id="recon",
        action="restart_nginx",
        risk="HIGH",
        target="example.com",
        reason="Nginx reload",
        action_hash=action_hash_original,
    )
    approvals.approve(req.approval_id)

    # 1. Attempt using token for a DIFFERENT action (mismatched action_hash)
    args_altered = {"cmd": "service nginx stop"}
    dec_mismatch = gateway.authorize(
        tool="shell",
        target="example.com",
        agent_id="recon",
        action="stop_nginx",
        args=args_altered,
        approval_token=req.approval_id,
    )
    assert not dec_mismatch.allowed
    assert "binding mismatch" in dec_mismatch.reason

    # 2. Use token for original action -> Should succeed first time
    dec_first = gateway.authorize(
        tool="shell",
        target="example.com",
        agent_id="recon",
        action="restart_nginx",
        args=args_original,
        approval_token=req.approval_id,
    )
    assert dec_first.allowed

    # 3. Attempt to REPLAY token for the same action -> Must fail (single-use token protection)
    dec_replay = gateway.authorize(
        tool="shell",
        target="example.com",
        agent_id="recon",
        action="restart_nginx",
        args=args_original,
        approval_token=req.approval_id,
    )
    assert not dec_replay.allowed
    assert "already been consumed" in dec_replay.reason
