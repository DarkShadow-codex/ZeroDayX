"""Safe Verification Engine for API Authorization Testing in ZeroDayX.

Evaluates cross-tenant resource access deterministically:
A response either leaks data (confirmed finding) or it does not (safe).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from typing import Any

from zeroday.api_auth.models import (
    AccessControlOutcome,
    MatrixTestItem,
    VerifiedFinding,
)
from zeroday.policy.gateway import PolicyEnforcementGateway


logger = logging.getLogger(__name__)

# Type for HTTP transport dispatcher: (method, url, headers, body) -> (status_code, body_text)
HTTPDispatcher = Callable[[str, str, dict[str, str], Any], tuple[int, str]]


class SafeVerificationEngine:
    """Dispatches matrix tests and verifies authorization boundaries."""

    def __init__(
        self,
        gateway: PolicyEnforcementGateway | None = None,
        dispatcher: HTTPDispatcher | None = None,
    ) -> None:
        self.gateway = gateway or PolicyEnforcementGateway()
        self.dispatcher = dispatcher

    def execute_test(self, item: MatrixTestItem) -> tuple[AccessControlOutcome, VerifiedFinding | None]:
        """Execute a single authorization test case and return verification outcome."""
        # 1. Authorize action with Policy Enforcement Gateway
        # Extract host from target_url
        from urllib.parse import urlsplit
        host = urlsplit(item.target_url).hostname or "localhost"

        dec = self.gateway.authorize(
            tool="http",
            target=host,
            agent_id="api_auth_verifier",
            action=f"{item.operation.method} {item.target_url}",
            args={"method": item.operation.method, "url": item.target_url},
        )

        if not dec.allowed:
            logger.warning("Gateway rejected test execution: %s", dec.reason)
            return AccessControlOutcome.ERROR, None

        # 2. Dispatch request via dispatcher
        if not self.dispatcher:
            raise RuntimeError("No HTTP dispatcher provided for test execution")

        status_code, response_text = self.dispatcher(
            item.operation.method,
            item.target_url,
            item.headers,
            item.body,
        )

        # 3. Format request evidence
        headers_formatted = "\n".join(f"{k}: {v}" for k, v in item.headers.items())
        request_evidence = (
            f"{item.operation.method} {item.target_url} HTTP/1.1\n"
            f"{headers_formatted}\n\n"
            f"{json.dumps(item.body) if item.body else ''}"
        )

        # 4. Format curl command for reproduction
        h_curl = " ".join(f"-H '{k}: {v}'" for k, v in item.headers.items())
        reproduction_curl = f"curl -X {item.operation.method} {h_curl} '{item.target_url}'"

        # 5. Deterministic Access Control Evaluation (Page 2: Verifiable wedge)
        if 200 <= status_code < 300:
            # Check if victim data leaked in response
            is_leak = False
            reason = ""

            if item.test_type == "BOLA_IDOR" and item.victim_identity:
                # Check if victim's user ID or resource ID is returned in the response
                victim = item.victim_identity
                victim_identifiers = [victim.user_id] + list(victim.owned_resources.values())
                matching_ids = [vid for vid in victim_identifiers if vid and vid in response_text]

                if matching_ids:
                    is_leak = True
                    reason = (
                        f"Tenant '{item.tester_identity.name}' accessed private resource of "
                        f"victim '{victim.name}'. Leaked identifiers: {matching_ids}"
                    )
                else:
                    # Successful 200 OK on another tenant's specific URL is also suspicious/confirmed
                    is_leak = True
                    reason = f"Cross-tenant access succeeded with status {status_code}"

            elif item.test_type == "PRIVILEGE_ESCALATION":
                is_leak = True
                reason = (
                    f"Non-admin user '{item.tester_identity.name}' successfully invoked privileged "
                    f"admin endpoint '{item.operation.path}' (status: {status_code})"
                )

            elif item.test_type == "UNAUTHENTICATED_ACCESS":
                is_leak = True
                reason = f"Unauthenticated request accessed protected endpoint '{item.operation.path}'"

            if is_leak:
                finding = VerifiedFinding(
                    finding_id=f"ZD-AUTH-{item.operation.operation_id}",
                    title=f"{item.test_type.replace('_', ' ')} on {item.operation.path}",
                    severity="HIGH" if item.test_type == "BOLA_IDOR" else "CRITICAL",
                    state="confirmed",
                    endpoint=item.operation.path,
                    method=item.operation.method,
                    test_type=item.test_type,
                    tester=item.tester_identity.name,
                    victim=item.victim_identity.name if item.victim_identity else None,
                    reason=reason,
                    reproduction_curl=reproduction_curl,
                    request_evidence=request_evidence,
                    response_evidence=response_text,
                    status_code=status_code,
                )
                logger.warning("CONFIRMED VULNERABILITY FOUND: %s", finding.title)
                return AccessControlOutcome.CONFIRMED_VULNERABILITY, finding

            return AccessControlOutcome.SAFE, None

        elif status_code in (401, 403, 404):
            return AccessControlOutcome.SAFE, None

        elif status_code >= 500:
            finding = VerifiedFinding(
                finding_id=f"ZD-ERR-{item.operation.operation_id}",
                title=f"Server Error {status_code} on {item.operation.path}",
                severity="LOW",
                state="inconclusive",
                endpoint=item.operation.path,
                method=item.operation.method,
                test_type=item.test_type,
                tester=item.tester_identity.name,
                victim=item.victim_identity.name if item.victim_identity else None,
                reason=f"Server returned 5xx error {status_code} during cross-tenant testing",
                reproduction_curl=reproduction_curl,
                request_evidence=request_evidence,
                response_evidence=response_text,
                status_code=status_code,
            )
            return AccessControlOutcome.INCONCLUSIVE, finding

        return AccessControlOutcome.SAFE, None

