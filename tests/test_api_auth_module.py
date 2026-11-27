"""Tests for API Authorization Testing Wedge (v1 MVP) in ZeroDayX.

Evaluates OpenAPI import, authorization matrix generation, cross-tenant verification,
reproducible finding confirmation on a crAPI-style mock lab, and SARIF/JSON reporting.
"""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from zeroday.api_auth.matrix import AuthorizationMatrix
from zeroday.api_auth.models import (
    AccessControlOutcome,
    AccountIdentity,
    VerifiedFinding,
)
from zeroday.api_auth.openapi_importer import OpenAPIImporter
from zeroday.api_auth.reporter import APIAuthReporter
from zeroday.api_auth.verifier import SafeVerificationEngine
from zeroday.policy.gateway import PolicyEnforcementGateway
from zeroday.policy.scope import ScopeConfig, ScopeEngine


CRAPI_MOCK_SPEC = {
    "openapi": "3.0.0",
    "info": {
        "title": "crAPI (completely ridiculous API) Benchmark Spec",
        "version": "1.0.0",
    },
    "paths": {
        "/workshop/api/shop/orders/{orderId}": {
            "get": {
                "operationId": "getOrderDetails",
                "summary": "Fetch order details by orderId",
                "security": [{"bearerAuth": []}],
                "parameters": [
                    {
                        "name": "orderId",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
            }
        },
        "/identity/api/admin/users": {
            "get": {
                "operationId": "listAllUsersAdmin",
                "summary": "Administrative user management endpoint",
                "security": [{"bearerAuth": []}],
            }
        },
        "/workshop/api/shop/public/status": {
            "get": {
                "operationId": "getShopStatus",
                "summary": "Public status check",
                "security": [],
            }
        },
    },
}


def test_openapi_importer_and_matrix_generation():
    operations = OpenAPIImporter.load(CRAPI_MOCK_SPEC)
    assert len(operations) == 3

    # Define identities
    tenant_a = AccountIdentity(
        name="alice",
        role="user",
        headers={"Authorization": "Bearer token_alice_123"},
        user_id="user-101",
        owned_resources={"orderId": "order-alice-999"},
    )
    tenant_b = AccountIdentity(
        name="bob",
        role="user",
        headers={"Authorization": "Bearer token_bob_456"},
        user_id="user-202",
        owned_resources={"orderId": "order-bob-888"},
    )
    admin = AccountIdentity(
        name="charlie",
        role="admin",
        headers={"Authorization": "Bearer token_admin_789"},
        user_id="user-admin-001",
    )
    unauth = AccountIdentity(name="guest", role="unauthenticated")

    identities = [tenant_a, tenant_b, admin, unauth]
    matrix = AuthorizationMatrix.generate(operations, identities, base_url="http://crapi.local")

    assert len(matrix) >= 2
    bola_test = next(t for t in matrix if t.test_type == "BOLA_IDOR")
    assert bola_test.tester_identity.name == "alice"
    assert bola_test.victim_identity.name == "bob"
    # Alice attempts to access Bob's order:
    assert "order-bob-888" in bola_test.target_url
    assert "token_alice_123" in bola_test.headers["Authorization"]


def test_crapi_bola_and_privilege_escalation_verification():
    scope = ScopeEngine(ScopeConfig(allowed_domains=["crapi.local"]))
    gateway = PolicyEnforcementGateway(scope_engine=scope)

    # Simulated crAPI server dispatcher
    def mock_crapi_dispatcher(method: str, url: str, headers: dict[str, str], body: any) -> tuple[int, str]:
        auth = headers.get("Authorization", "")
        # BOLA Vulnerability on /workshop/api/shop/orders/{orderId}
        if "/workshop/api/shop/orders/" in url:
            order_id = url.rsplit("/", 1)[-1]
            if not auth:
                return 401, '{"error": "Unauthorized"}'
            # Vulnerable: server returns Bob's order even when called with Alice's token
            if order_id == "order-bob-888":
                return 200, json.dumps({
                    "order_id": "order-bob-888",
                    "owner": "bob",
                    "user_id": "user-202",
                    "items": ["Supercharger Kit", "Racing Tires"],
                    "amount": 2500,
                })
            return 200, json.dumps({"order_id": order_id, "owner": "alice"})

        # Privilege Escalation Vulnerability on /identity/api/admin/users
        if "/identity/api/admin/users" in url:
            if not auth:
                return 401, '{"error": "Unauthorized"}'
            # Vulnerable: regular user token accepted on admin endpoint
            return 200, json.dumps({"users": [{"email": "admin@crapi.local"}, {"email": "ceo@crapi.local"}]})

        # Public endpoint
        if "/workshop/api/shop/public/status" in url:
            return 200, json.dumps({"status": "operational"})

        return 404, '{"error": "Not Found"}'

    engine = SafeVerificationEngine(gateway=gateway, dispatcher=mock_crapi_dispatcher)
    operations = OpenAPIImporter.load(CRAPI_MOCK_SPEC)

    tenant_a = AccountIdentity(
        name="alice",
        role="user",
        headers={"Authorization": "Bearer token_alice"},
        user_id="user-101",
    )
    tenant_b = AccountIdentity(
        name="bob",
        role="user",
        headers={"Authorization": "Bearer token_bob"},
        user_id="user-202",
        owned_resources={"orderId": "order-bob-888"},
    )
    admin = AccountIdentity(name="admin", role="admin", headers={"Authorization": "Bearer token_admin"})

    matrix = AuthorizationMatrix.generate(operations, [tenant_a, tenant_b, admin], base_url="http://crapi.local")

    confirmed_findings: list[VerifiedFinding] = []
    for test_item in matrix:
        outcome, finding = engine.execute_test(test_item)
        if outcome == AccessControlOutcome.CONFIRMED_VULNERABILITY and finding:
            confirmed_findings.append(finding)

    # Must confirm findings for BOLA and Privilege Escalation
    assert len(confirmed_findings) >= 2
    types = [f.test_type for f in confirmed_findings]
    assert "BOLA_IDOR" in types
    assert "PRIVILEGE_ESCALATION" in types

    bola_finding = next(f for f in confirmed_findings if f.test_type == "BOLA_IDOR")
    assert bola_finding.state == "confirmed"
    assert "user-202" in bola_finding.reason or "order-bob-888" in bola_finding.reason
    assert "curl" in bola_finding.reproduction_curl

    # Verify report exports
    json_rep = APIAuthReporter.to_json(confirmed_findings)
    assert "ZD-AUTH-getOrderDetails" in json_rep

    sarif_rep = APIAuthReporter.to_sarif(confirmed_findings)
    assert "2.1.0" in sarif_rep
    assert "ZeroDayX API Authorization Engine" in sarif_rep

    md_rep = APIAuthReporter.to_markdown(confirmed_findings)
    assert "# ZeroDayX API Authorization Security Assessment Report" in md_rep

