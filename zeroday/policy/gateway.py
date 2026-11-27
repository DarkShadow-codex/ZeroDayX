"""Policy Enforcement Gateway for ZeroDayX.

Acts as the single deterministic gatekeeper through which all tool executions,
network transmissions, and controlled adapters must pass before execution.
Enforces scope, ownership validation, role permissions, rate limits, kill switch,
and cryptographically bound human operator approvals.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from zeroday.policy.action_policy import (
    ActionPolicyConfig,
    ActionPolicyEngine,
    ActionRiskLevel,
)
from zeroday.policy.approvals import (
    ApprovalManager,
    compute_action_hash,
)
from zeroday.policy.kill_switch import (
    GLOBAL_KILL_SWITCH,
    KillSwitch,
)
from zeroday.policy.permissions import (
    PermissionValidator,
)
from zeroday.policy.rate_limit import (
    RateLimiter,
)
from zeroday.policy.scope import (
    ScopeConfig,
    ScopeEngine,
    validate_target,
)


logger = logging.getLogger(__name__)


@dataclass(slots=True)
class GatewayDecision:
    """Outcome of a Policy Enforcement Gateway authorization request."""

    allowed: bool
    reason: str
    target: str
    risk_level: str = "LOW"
    requires_approval: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "target": self.target,
            "risk_level": self.risk_level,
            "requires_approval": self.requires_approval,
            "details": self.details,
        }


class PolicyEnforcementGateway:
    """Central deterministic policy gateway for ZeroDayX."""

    def __init__(
        self,
        *,
        scope_engine: ScopeEngine | None = None,
        kill_switch: KillSwitch | None = None,
        permission_validator: PermissionValidator | None = None,
        action_policy_engine: ActionPolicyEngine | None = None,
        rate_limiter: RateLimiter | None = None,
        approval_manager: ApprovalManager | None = None,
    ) -> None:
        self.scope = scope_engine or ScopeEngine(ScopeConfig())
        self.kill_switch = kill_switch or GLOBAL_KILL_SWITCH
        self.permissions = permission_validator or PermissionValidator()
        self.action_policy = action_policy_engine or ActionPolicyEngine(ActionPolicyConfig(auto_approve_high=False))
        self.rate_limiter = rate_limiter or RateLimiter()
        self.approvals = approval_manager or ApprovalManager()

    def authorize(
        self,
        *,
        tool: str,
        target: str,
        agent_id: str = "root",
        action: str = "execute",
        args: dict[str, Any] | None = None,
        approval_token: str | None = None,
        scan_id: str = "default",
        risk: str | None = None,
    ) -> GatewayDecision:
        """Deterministic fail-closed authorization gate for any tool or adapter execution."""
        # 1. Immediate synchronous Kill Switch check
        if self.kill_switch.is_triggered:
            return GatewayDecision(
                allowed=False,
                reason="Execution blocked: global kill switch is currently ACTIVE",
                target=target,
                risk_level="CRITICAL",
            )

        # 2. Strict target validation (blocks argument injection, command injection)
        try:
            valid_target = validate_target(target)
        except ValueError as exc:
            return GatewayDecision(
                allowed=False,
                reason=f"Target validation rejected: {exc}",
                target=target,
                risk_level="HIGH",
            )

        # 3. Agent Tool Permission Check
        perm_dec = self.permissions.check_tool_permission(agent_id, tool)
        if not perm_dec.allowed:
            return GatewayDecision(
                allowed=False,
                reason=f"Permission denied: {perm_dec.reason}",
                target=valid_target,
                risk_level="HIGH",
            )

        # 4. Scope Engine Boundary Check
        scope_dec = self.scope.is_in_scope(valid_target)
        if not scope_dec.allowed:
            return GatewayDecision(
                allowed=False,
                reason=f"Scope boundary denied: {scope_dec.reason}",
                target=valid_target,
                risk_level="HIGH",
                details={"matched_rule": scope_dec.matched_rule},
            )

        # 5. Rate Limiting Check
        rate_dec = self.scope.check_rate_limit()
        if not rate_dec.allowed:
            return GatewayDecision(
                allowed=False,
                reason=f"Rate limit exceeded: {rate_dec.reason}",
                target=valid_target,
                risk_level="MEDIUM",
            )

        # 6. Risk Classification and Approval Gating
        risk_level = ActionRiskLevel.LOW
        requires_approval = False

        if risk:
            try:
                risk_level = ActionRiskLevel(risk.upper())
                requires_approval = (risk_level == ActionRiskLevel.HIGH)
            except ValueError:
                risk_level = ActionRiskLevel.MEDIUM
        elif tool == "shell":
            cmd = (args or {}).get("cmd") or (args or {}).get("command") or action
            action_dec = self.action_policy.evaluate_shell_command(str(cmd))
            risk_level = action_dec.risk_level
            requires_approval = action_dec.requires_approval or (risk_level == ActionRiskLevel.HIGH)
        elif tool in ("http", "proxy", "web"):
            method = (args or {}).get("method", "GET").upper()
            url = (args or {}).get("url") or valid_target
            action_dec = self.action_policy.evaluate_http_request(method, url)
            risk_level = action_dec.risk_level
            requires_approval = action_dec.requires_approval or (risk_level == ActionRiskLevel.HIGH)
        elif tool in ("nmap", "nuclei"):
            risk_level = ActionRiskLevel.MEDIUM
            requires_approval = False
        else:
            risk_level = ActionRiskLevel.LOW
            requires_approval = False

        # 7. Bound Approval Token Verification
        if requires_approval or risk_level == ActionRiskLevel.HIGH:
            if not approval_token:
                return GatewayDecision(
                    allowed=False,
                    reason=(
                        f"Action '{action}' on target '{valid_target}' is classified as "
                        f"{risk_level.value} risk and requires a valid operator approval token"
                    ),
                    target=valid_target,
                    risk_level=risk_level.value,
                    requires_approval=True,
                )

            action_hash = compute_action_hash(tool, valid_target, args)
            token_valid, msg = self.approvals.verify_and_consume(approval_token, action_hash)
            if not token_valid:
                return GatewayDecision(
                    allowed=False,
                    reason=f"Approval token verification failed: {msg}",
                    target=valid_target,
                    risk_level=risk_level.value,
                    requires_approval=True,
                )

        logger.info(
            "GATEWAY AUTHORIZED: Tool '%s' on '%s' by agent '%s' (Risk: %s)",
            tool,
            valid_target,
            agent_id,
            risk_level.value,
        )
        return GatewayDecision(
            allowed=True,
            reason="Action fully authorized by Policy Enforcement Gateway",
            target=valid_target,
            risk_level=risk_level.value,
            requires_approval=False,
        )
