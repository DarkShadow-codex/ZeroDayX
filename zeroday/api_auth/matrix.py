"""Authorization Test Matrix Generator for ZeroDayX."""

from __future__ import annotations

import logging
import re
from typing import Any

from zeroday.api_auth.models import AccountIdentity, APIOperation, MatrixTestItem


logger = logging.getLogger(__name__)

PARAM_RE = re.compile(r"\{([^}]+)\}")


class AuthorizationMatrix:
    """Generates the Cartesian test matrix for API access control testing."""

    @classmethod
    def generate(
        cls,
        operations: list[APIOperation],
        identities: list[AccountIdentity],
        base_url: str = "http://localhost:8080",
    ) -> list[MatrixTestItem]:
        matrix: list[MatrixTestItem] = []
        base = base_url.rstrip("/")

        # Separate identities by role
        regular_users = [i for i in identities if i.role == "user"]
        admins = [i for i in identities if i.role == "admin"]
        unauth = next((i for i in identities if i.role in ("unauthenticated", "guest")), None)

        for op in operations:
            path_params = PARAM_RE.findall(op.path)

            # 1. BOLA / IDOR Matrix Tests (Cross-tenant testing between regular users)
            if path_params and len(regular_users) >= 2:
                user_a, user_b = regular_users[0], regular_users[1]
                # Test User A attempting to access User B's resources
                url_a_accesses_b = op.path
                victim_resource_found = False

                for p in path_params:
                    # Look up in user_b's owned resources or fallback to user_b's user_id
                    val = user_b.owned_resources.get(p) or user_b.owned_resources.get("id") or user_b.user_id or "9999"
                    url_a_accesses_b = url_a_accesses_b.replace(f"{{{p}}}", str(val))
                    victim_resource_found = True

                if victim_resource_found:
                    matrix.append(
                        MatrixTestItem(
                            operation=op,
                            tester_identity=user_a,
                            victim_identity=user_b,
                            test_type="BOLA_IDOR",
                            target_url=f"{base}{url_a_accesses_b}",
                            headers=dict(user_a.headers),
                        )
                    )

            # 2. Vertical Privilege Escalation Tests (Regular user accessing admin endpoints)
            if "/admin" in op.path.lower() or "admin" in op.operation_id.lower():
                for reg_user in regular_users:
                    resolved_path = op.path
                    for p in path_params:
                        resolved_path = resolved_path.replace(f"{{{p}}}", "1")
                    matrix.append(
                        MatrixTestItem(
                            operation=op,
                            tester_identity=reg_user,
                            victim_identity=admins[0] if admins else None,
                            test_type="PRIVILEGE_ESCALATION",
                            target_url=f"{base}{resolved_path}",
                            headers=dict(reg_user.headers),
                        )
                    )

            # 3. Unauthenticated Access Tests
            if op.requires_auth and unauth:
                resolved_path = op.path
                for p in path_params:
                    resolved_path = resolved_path.replace(f"{{{p}}}", "1")
                matrix.append(
                    MatrixTestItem(
                        operation=op,
                        tester_identity=unauth,
                        victim_identity=None,
                        test_type="UNAUTHENTICATED_ACCESS",
                        target_url=f"{base}{resolved_path}",
                        headers=dict(unauth.headers),
                    )
                )

        logger.info("Generated %d authorization test cases across %d operations", len(matrix), len(operations))
        return matrix

