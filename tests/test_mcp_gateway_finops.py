"""Unit and FastAPI integration tests for stateless MCP gateway and FinOps governor."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.policy.mcp_gateway_finops import (
    FinOpsBudgetPolicy,
    MultiAgentFinOpsGovernor,
    StatelessMCPGatewayGuard,
)

_KEY = b"aegis-test-secret-key-0123456789"


def test_gateway_issue_verify_and_revoke() -> None:
    guard = StatelessMCPGatewayGuard(_KEY, max_ttl_seconds=300.0)
    token_str, tok = guard.issue_token(
        tenant_id="tenant-a",
        agent_id="planner-1",
        acting_principal="ops-lead",
        allowed_tools={"erp.read_order", "erp.propose_po"},
        allowed_scopes={"read", "propose"},
        ttl_seconds=120.0,
        max_payload_bytes=1024,
        max_uses=2,
        now=1000.0,
    )
    assert tok.delegation_depth == 0

    ok1 = guard.verify_call(
        token_str,
        tool_name="erp.read_order",
        scope="read",
        payload_bytes=256,
        tenant_id="tenant-a",
        now=1010.0,
    )
    assert ok1.allowed is True
    assert ok1.reason_code == "PERMIT"
    assert ok1.uses_remaining == 1
    assert len(ok1.audit_digest) == 64

    # Second call succeeds and exhausts max_uses.
    ok2 = guard.verify_call(
        token_str,
        tool_name="erp.propose_po",
        scope="propose",
        payload_bytes=512,
        tenant_id="tenant-a",
        now=1020.0,
    )
    assert ok2.allowed is True
    assert ok2.uses_remaining == 0

    # Third call is blocked due to exhausted use count.
    exhausted = guard.verify_call(
        token_str,
        tool_name="erp.read_order",
        scope="read",
        payload_bytes=128,
        tenant_id="tenant-a",
        now=1030.0,
    )
    assert exhausted.allowed is False
    assert exhausted.reason_code == "USES_EXHAUSTED"

    # Explicit revocation blocks a fresh token immediately.
    token_str2, tok2 = guard.issue_token(
        tenant_id="tenant-a",
        agent_id="planner-2",
        acting_principal="ops-lead",
        allowed_tools={"erp.read_order"},
        allowed_scopes={"read"},
        ttl_seconds=60.0,
        now=1000.0,
    )
    guard.revoke(tok2.jti)
    revoked = guard.verify_call(
        token_str2,
        tool_name="erp.read_order",
        scope="read",
        payload_bytes=64,
        tenant_id="tenant-a",
        now=1005.0,
    )
    assert revoked.allowed is False
    assert revoked.reason_code == "REVOKED_JTI"


def test_gateway_rejects_wildcards_tampering_expiry_and_isolation() -> None:
    guard = StatelessMCPGatewayGuard(_KEY, max_ttl_seconds=180.0, clock_skew_seconds=2.0)

    with pytest.raises(ValueError, match="Wildcard"):
        guard.issue_token(
            tenant_id="t1",
            agent_id="a1",
            acting_principal="u1",
            allowed_tools={"erp.*"},
            allowed_scopes={"read"},
        )

    with pytest.raises(ValueError, match="ttl_seconds"):
        guard.issue_token(
            tenant_id="t1",
            agent_id="a1",
            acting_principal="u1",
            allowed_tools={"erp.read"},
            allowed_scopes={"read"},
            ttl_seconds=999.0,
        )

    tok_str, _ = guard.issue_token(
        tenant_id="t1",
        agent_id="a1",
        acting_principal="u1",
        allowed_tools={"erp.read"},
        allowed_scopes={"read"},
        ttl_seconds=60.0,
        max_payload_bytes=200,
        now=2000.0,
    )

    tampered = tok_str[:-2] + ("AA" if not tok_str.endswith("AA") else "BB")
    assert (
        guard.verify_call(
            tampered,
            tool_name="erp.read",
            scope="read",
            payload_bytes=10,
            tenant_id="t1",
            now=2005.0,
        ).reason_code
        == "BAD_SIGNATURE"
    )
    assert (
        guard.verify_call(
            "not-a-valid-token",
            tool_name="erp.read",
            scope="read",
            payload_bytes=10,
            tenant_id="t1",
            now=2005.0,
        ).reason_code
        == "MALFORMED_TOKEN"
    )
    assert (
        guard.verify_call(
            tok_str,
            tool_name="erp.read",
            scope="read",
            payload_bytes=10,
            tenant_id="t2",
            now=2005.0,
        ).reason_code
        == "WRONG_TENANT"
    )
    assert (
        guard.verify_call(
            tok_str,
            tool_name="erp.read",
            scope="read",
            payload_bytes=10,
            tenant_id="t1",
            now=1990.0,
        ).reason_code
        == "NOT_YET_VALID"
    )
    assert (
        guard.verify_call(
            tok_str,
            tool_name="erp.read",
            scope="read",
            payload_bytes=10,
            tenant_id="t1",
            now=2060.0,
        ).reason_code
        == "EXPIRED"
    )
    assert (
        guard.verify_call(
            tok_str,
            tool_name="erp.delete",
            scope="read",
            payload_bytes=10,
            tenant_id="t1",
            now=2005.0,
        ).reason_code
        == "TOOL_NOT_ALLOWED"
    )
    assert (
        guard.verify_call(
            tok_str,
            tool_name="erp.read",
            scope="write",
            payload_bytes=10,
            tenant_id="t1",
            now=2005.0,
        ).reason_code
        == "SCOPE_NOT_ALLOWED"
    )
    assert (
        guard.verify_call(
            tok_str,
            tool_name="erp.read",
            scope="read",
            payload_bytes=500,
            tenant_id="t1",
            now=2005.0,
        ).reason_code
        == "PAYLOAD_TOO_LARGE"
    )


def test_gateway_attenuation_enforces_strict_subset() -> None:
    guard = StatelessMCPGatewayGuard(_KEY, max_ttl_seconds=300.0, max_delegation_depth=1)
    parent_str, parent = guard.issue_token(
        tenant_id="tenant-z",
        agent_id="orchestrator",
        acting_principal="alice",
        allowed_tools={"erp.read", "erp.propose"},
        allowed_scopes={"read", "propose"},
        ttl_seconds=120.0,
        max_payload_bytes=2048,
        max_uses=5,
        now=3000.0,
    )

    child_str, child = guard.attenuate_token(
        parent_str,
        sub_agent_id="worker-readonly",
        tenant_id="tenant-z",
        allowed_tools={"erp.read"},
        allowed_scopes={"read"},
        ttl_seconds=60.0,
        max_payload_bytes=512,
        max_uses=2,
        now=3010.0,
    )
    assert child.parent_jti == parent.jti
    assert child.delegation_depth == 1
    assert (
        guard.verify_call(
            child_str,
            tool_name="erp.read",
            scope="read",
            payload_bytes=256,
            tenant_id="tenant-z",
            now=3020.0,
        ).allowed
        is True
    )

    # Cannot escalate tool, scope, TTL, payload, uses, or delegation depth.
    with pytest.raises(ValueError, match="extra tools"):
        guard.attenuate_token(
            parent_str,
            sub_agent_id="bad",
            tenant_id="tenant-z",
            allowed_tools={"erp.read", "erp.wire"},
            allowed_scopes={"read"},
            ttl_seconds=30.0,
            max_payload_bytes=128,
            max_uses=1,
            now=3010.0,
        )
    with pytest.raises(ValueError, match="extra scopes"):
        guard.attenuate_token(
            parent_str,
            sub_agent_id="bad",
            tenant_id="tenant-z",
            allowed_tools={"erp.read"},
            allowed_scopes={"write"},
            ttl_seconds=30.0,
            max_payload_bytes=128,
            max_uses=1,
            now=3010.0,
        )
    with pytest.raises(ValueError, match="delegated TTL"):
        guard.attenuate_token(
            parent_str,
            sub_agent_id="bad",
            tenant_id="tenant-z",
            allowed_tools={"erp.read"},
            allowed_scopes={"read"},
            ttl_seconds=200.0,
            max_payload_bytes=128,
            max_uses=1,
            now=3010.0,
        )
    with pytest.raises(ValueError, match="delegation depth"):
        guard.attenuate_token(
            child_str,
            sub_agent_id="grandchild",
            tenant_id="tenant-z",
            allowed_tools={"erp.read"},
            allowed_scopes={"read"},
            ttl_seconds=10.0,
            max_payload_bytes=64,
            max_uses=1,
            now=3020.0,
        )


def test_finops_governor_fanout_retries_tiering_and_reconciliation() -> None:
    gov = MultiAgentFinOpsGovernor()
    gov.register_workflow(
        FinOpsBudgetPolicy(
            workflow_id="wf-101",
            max_total_tokens=10000,
            max_total_cost_usd=1.00,
            max_tool_calls=3,
            max_spawn_depth=1,
            max_children_per_parent=2,
            max_retries_per_step=1,
            frontier_cost_ratio_cap=0.50,
            soft_downgrade_ratio=0.25,
        )
    )

    assert (
        gov.admit_step(
            "missing",
            agent_id="root",
            step_key="s0",
            model_tier="compact",
            est_input_tokens=100,
            est_output_tokens=50,
            est_cost_usd=0.01,
        ).reason_code
        == "UNKNOWN_WORKFLOW"
    )

    d1 = gov.admit_step(
        "wf-101",
        agent_id="root",
        step_key="plan",
        model_tier="compact",
        est_input_tokens=1000,
        est_output_tokens=500,
        est_cost_usd=0.10,
        is_tool_call=True,
    )
    assert d1.allowed is True
    assert d1.reason_code == "ADMIT"
    gov.reconcile_step(
        "wf-101",
        step_key="plan",
        model_tier="compact",
        actual_tokens=1500,
        actual_cost_usd=0.10,
        is_tool_call=True,
    )

    # Frontier spend pushing share over 0.50 with utilization >= 0.25 routes to compact.
    d_route = gov.admit_step(
        "wf-101",
        agent_id="child-1",
        parent_agent_id="root",
        step_key="draft",
        model_tier="frontier",
        est_input_tokens=1000,
        est_output_tokens=500,
        est_cost_usd=0.40,
    )
    assert d_route.allowed is True
    assert d_route.reason_code == "ROUTE_TO_COMPACT_TIER"
    assert d_route.recommended_tier == "compact"

    d_hard_frontier = gov.admit_step(
        "wf-101",
        agent_id="child-1",
        parent_agent_id="root",
        step_key="draft",
        model_tier="frontier",
        est_input_tokens=1000,
        est_output_tokens=500,
        est_cost_usd=0.40,
        auto_downgrade_frontier=False,
    )
    assert d_hard_frontier.allowed is False
    assert d_hard_frontier.reason_code == "FRONTIER_RATIO_CAP_EXCEEDED"

    # Spawn depth cap blocks grandchild under child-1.
    d_depth = gov.admit_step(
        "wf-101",
        agent_id="grandchild-1",
        parent_agent_id="child-1",
        step_key="deep",
        model_tier="compact",
        est_input_tokens=100,
        est_output_tokens=100,
        est_cost_usd=0.01,
    )
    assert d_depth.allowed is False
    assert d_depth.reason_code == "SPAWN_DEPTH_EXCEEDED"

    # Admit child-2, then block child-3 via fan-out cap.
    assert (
        gov.admit_step(
            "wf-101",
            agent_id="child-2",
            parent_agent_id="root",
            step_key="verify",
            model_tier="standard",
            est_input_tokens=500,
            est_output_tokens=300,
            est_cost_usd=0.08,
        ).allowed
        is True
    )
    assert (
        gov.admit_step(
            "wf-101",
            agent_id="child-3",
            parent_agent_id="root",
            step_key="extra",
            model_tier="compact",
            est_input_tokens=100,
            est_output_tokens=100,
            est_cost_usd=0.01,
        ).reason_code
        == "FANOUT_CAP_EXCEEDED"
    )

    # Retry breaker blocks second retry on the same step_key.
    gov.reconcile_step(
        "wf-101",
        step_key="verify",
        model_tier="standard",
        actual_tokens=800,
        actual_cost_usd=0.08,
        is_retry=True,
        is_tool_call=True,
        task_completed=True,
    )
    assert (
        gov.admit_step(
            "wf-101",
            agent_id="child-2",
            parent_agent_id="root",
            step_key="verify",
            model_tier="compact",
            est_input_tokens=200,
            est_output_tokens=100,
            est_cost_usd=0.02,
            is_retry=True,
        ).reason_code
        == "RETRY_LIMIT_EXCEEDED"
    )

    # Cost and token ceiling enforcement.
    assert (
        gov.admit_step(
            "wf-101",
            agent_id="root",
            step_key="huge",
            model_tier="compact",
            est_input_tokens=9000,
            est_output_tokens=500,
            est_cost_usd=0.10,
        ).reason_code
        == "TOKEN_BUDGET_EXCEEDED"
    )
    assert (
        gov.admit_step(
            "wf-101",
            agent_id="root",
            step_key="pricey",
            model_tier="compact",
            est_input_tokens=100,
            est_output_tokens=100,
            est_cost_usd=0.95,
        ).reason_code
        == "COST_BUDGET_EXCEEDED"
    )

    ledger = gov.snapshot("wf-101")
    assert ledger.total_tokens == 2300
    assert ledger.total_cost_usd == pytest.approx(0.18)
    assert ledger.completed_tasks == 1
    assert ledger.cost_per_completed_task_usd == pytest.approx(0.18)
    assert ledger.retry_waste_ratio == pytest.approx(0.08 / 0.18, rel=1e-3)
    assert ledger.downgraded_steps == 1
    assert ledger.blocked_steps == 6


def test_api_mcp_gateway_finops_endpoint() -> None:
    app = create_app()
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/guard/mcp-gateway-finops",
            json={
                "tenant_id": "acme-prod",
                "agent_id": "planner-1",
                "acting_principal": "analyst-7",
                "allowed_tools": ["erp.read_order", "erp.propose_po"],
                "allowed_scopes": ["read", "propose"],
                "requested_tool": "erp.read_order",
                "requested_scope": "read",
                "payload_bytes": 512,
                "ttl_seconds": 120.0,
                "workflow_id": "wf-api-1",
                "max_total_tokens": 5000,
                "max_total_cost_usd": 0.50,
                "model_tier": "frontier",
                "est_input_tokens": 1200,
                "est_output_tokens": 600,
                "est_cost_usd": 0.35,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["gateway"]["allowed"] is True
        assert body["gateway"]["reason_code"] == "PERMIT"
        assert body["finops"]["allowed"] is True
        assert body["finops"]["reason_code"] == "ROUTE_TO_COMPACT_TIER"
        assert body["finops"]["recommended_tier"] == "compact"
