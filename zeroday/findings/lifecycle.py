"""Finding Lifecycle State Machine for ZeroDayX.

Enforces deterministic candidate-to-confirmed state transitions with actor and reason
tracking, as required by the ZeroDayX Blueprint.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

from zeroday.findings.models import CandidateState, Finding, FindingStatus


logger = logging.getLogger(__name__)


# Classic v2 transitions (backwards compatibility)
VALID_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.POTENTIAL: {FindingStatus.OBSERVED, FindingStatus.UNDER_VALIDATION},
    FindingStatus.OBSERVED: {FindingStatus.UNDER_VALIDATION, FindingStatus.CONFIRMED},
    FindingStatus.UNDER_VALIDATION: {FindingStatus.CONFIRMED, FindingStatus.OBSERVED},
    FindingStatus.CONFIRMED: {FindingStatus.DEDUPLICATED, FindingStatus.RISK_SCORED},
    FindingStatus.DEDUPLICATED: {FindingStatus.RISK_SCORED},
    FindingStatus.RISK_SCORED: {FindingStatus.REPORTED},
    FindingStatus.REPORTED: {FindingStatus.REMEDIATION, FindingStatus.RETEST},
    FindingStatus.REMEDIATION: {FindingStatus.RETEST},
    FindingStatus.RETEST: {FindingStatus.RESOLVED, FindingStatus.REOPENED},
    FindingStatus.RESOLVED: {FindingStatus.REOPENED},
    FindingStatus.REOPENED: {FindingStatus.UNDER_VALIDATION, FindingStatus.CONFIRMED},
}

# ZeroDayX Blueprint candidate-to-confirmed transitions
VALID_CANDIDATE_TRANSITIONS: dict[CandidateState, set[CandidateState]] = {
    CandidateState.CANDIDATE: {CandidateState.OBSERVED, CandidateState.REJECTED},
    CandidateState.OBSERVED: {CandidateState.VALIDATION_PENDING, CandidateState.REJECTED},
    CandidateState.VALIDATION_PENDING: {
        CandidateState.CONFIRMED,
        CandidateState.INCONCLUSIVE,
        CandidateState.REJECTED,
    },
    CandidateState.INCONCLUSIVE: {CandidateState.VALIDATION_PENDING, CandidateState.REJECTED},
    CandidateState.CONFIRMED: {CandidateState.REJECTED},
    CandidateState.REJECTED: {CandidateState.VALIDATION_PENDING},
}


class InvalidFindingTransitionError(Exception):
    """Raised when an illegal finding lifecycle transition is attempted."""


@dataclass
class CandidateTransitionRecord:
    finding_id: str
    from_state: CandidateState
    to_state: CandidateState
    actor: str
    reason: str
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "from_state": self.from_state.value,
            "to_state": self.to_state.value,
            "actor": self.actor,
            "reason": self.reason,
            "timestamp": self.timestamp,
        }


class CandidateLifecycleManager:
    """Manages ZeroDayX candidate-to-confirmed state machine with audit history."""

    def __init__(self) -> None:
        self.history: list[CandidateTransitionRecord] = []

    def transition(
        self,
        finding_id: str,
        current_state: CandidateState,
        target_state: CandidateState,
        *,
        actor: str,
        reason: str,
    ) -> CandidateTransitionRecord:
        allowed = VALID_CANDIDATE_TRANSITIONS.get(current_state, set())
        if target_state not in allowed:
            allowed_vals = [s.value for s in allowed]
            msg = (
                f"Cannot transition finding '{finding_id}' from {current_state.value} "
                f"to {target_state.value}. Allowed: {allowed_vals}"
            )
            logger.error(msg)
            raise InvalidFindingTransitionError(msg)

        record = CandidateTransitionRecord(
            finding_id=finding_id,
            from_state=current_state,
            to_state=target_state,
            actor=actor,
            reason=reason,
        )
        self.history.append(record)
        logger.info(
            "Candidate Finding %s transitioned %s -> %s by actor '%s' (%s)",
            finding_id,
            current_state.value,
            target_state.value,
            actor,
            reason,
        )
        return record


class FindingLifecycleManager:
    """Enforces deterministic lifecycle transitions for vulnerability findings."""

    @staticmethod
    def transition(
        finding: Finding,
        target_status: FindingStatus,
        *,
        reason: str = "",
    ) -> None:
        current = finding.status
        allowed = VALID_TRANSITIONS.get(current, set())

        if target_status not in allowed:
            allowed_vals = [s.value for s in allowed]
            msg = (
                f"Cannot transition finding '{finding.finding_id}' from {current.value} "
                f"to {target_status.value}. Allowed: {allowed_vals}"
            )
            logger.error(msg)
            raise InvalidFindingTransitionError(msg)

        finding.status = target_status
        finding.updated_at = time.time()
        logger.info(
            "Finding %s transitioned %s -> %s (%s)",
            finding.finding_id,
            current.value,
            target_status.value,
            reason or "no rationale provided",
        )
