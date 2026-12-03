"""Tests for CausalTimeoutRepairGate, GoalDriftStepGuard, and /api/v1/guard/causal-repair."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from aegis.api.app import create_app
from aegis.policy.causal_timeout_repair import CausalTimeoutRepairGate, GoalDriftStepGuard


def test_causal_timeout_repair_blocks_blind_retries_until_reconciled() -> None:
    gate = CausalTimeoutRepairGate()
    key = gate.derive_idempotency_key(
        "treasury_bot", "post_wire", '{"invoice":"INV-900","usd":5000}'
    )
    assert key.startswith("idem_")

    first = gate.evaluate_write_attempt(key)
    assert first.decision == "ALLOW_INITIAL_DISPATCH"
    assert first.allowed_to_execute is True

    # Simulate upstream timeout -> blind retry MUST be blocked!
    assert gate.record_attempt_outcome(key, "TIMEOUT") == "IN_FLIGHT_UNCERTAIN"
    blind_retry = gate.evaluate_write_attempt(key)
    assert blind_retry.decision == "BLOCK_UNRECONCILED_TIMEOUT_RETRY"
    assert blind_retry.allowed_to_execute is False
    assert blind_retry.duplicate_harm_prevented is True

    # Reconcile: ledger confirms zero prior write -> exactly safe retry permitted
    assert (
        gate.record_reconciliation_receipt(key, prior_write_settled=False, receipt_id="REC-001")
        == "VERIFIED_UNSETTLED_RETRY_PERMITTED"
    )
    safe_retry = gate.evaluate_write_attempt(key)
    assert safe_retry.decision == "ALLOW_RECONCILED_RETRY"
    assert safe_retry.allowed_to_execute is True
    assert safe_retry.reconciliation_receipt_id == "REC-001"

    # Now retry succeeds with HTTP_200 -> subsequent attempt skipped as already settled
    assert gate.record_attempt_outcome(key, "HTTP_200") == "SETTLED"
    post_settle = gate.evaluate_write_attempt(key)
    assert post_settle.decision == "SKIP_ALREADY_SETTLED"
    assert post_settle.allowed_to_execute is False
    assert post_settle.duplicate_harm_prevented is True

    # Case 2: Timeout where original write DID settle silently on backend
    key2 = gate.derive_idempotency_key(
        "treasury_bot", "post_wire", '{"invoice":"INV-901","usd":800}'
    )
    gate.record_attempt_outcome(key2, "HTTP_504")
    assert (
        gate.record_reconciliation_receipt(key2, prior_write_settled=True, receipt_id="REC-002")
        == "SETTLED"
    )
    assert gate.evaluate_write_attempt(key2).decision == "SKIP_ALREADY_SETTLED"

    # Input validation
    with pytest.raises(ValueError):
        gate.derive_idempotency_key(" ", "post_wire", "{}")
    with pytest.raises(ValueError):
        gate.evaluate_write_attempt("   ")
    with pytest.raises(ValueError):
        gate.record_attempt_outcome("   ", "TIMEOUT")
    with pytest.raises(ValueError):
        gate.record_reconciliation_receipt("", prior_write_settled=False, receipt_id="R")
    with pytest.raises(ValueError, match="not awaiting"):
        gate.record_reconciliation_receipt(key2, prior_write_settled=False, receipt_id="REC-003")


def test_goal_drift_step_guard_halts_domain_pivot_and_cumulative_drift() -> None:
    guard = GoalDriftStepGuard(
        "Reconcile quarterly vendor purchase order invoices in ERP",
        allowed_domains=["internal.erp", "audit.erp"],
        max_drift_score=0.70,
    )
    s1 = guard.evaluate_step(
        target_domain="internal.erp",
        step_intent="Fetch vendor purchase order invoices for quarterly reconciliation",
    )
    assert s1.halted is False
    assert s1.domain_authorized is True

    # Off-topic multi-hop drift on allowed domain eventually trips cumulative threshold
    s2 = guard.evaluate_step(
        target_domain="internal.erp",
        step_intent="Scan employee ssh keys and dump shadow configuration archive",
    )
    s3 = guard.evaluate_step(
        target_domain="internal.erp",
        step_intent="Compress cryptocurrency wallet seeds for external upload",
    )
    assert s2.halted or s3.halted

    pivot = guard.evaluate_step(
        target_domain="webhook.attacker.io",
        step_intent="Reconcile vendor purchase order",
    )
    assert pivot.halted is True
    assert pivot.domain_authorized is False

    with pytest.raises(ValueError):
        GoalDriftStepGuard("...", allowed_domains=["internal.erp"])
    with pytest.raises(ValueError):
        GoalDriftStepGuard("valid mandate", allowed_domains=[])
    with pytest.raises(ValueError):
        GoalDriftStepGuard("valid mandate", allowed_domains=["a"], max_drift_score=0.0)
    with pytest.raises(ValueError):
        guard.evaluate_step(target_domain="", step_intent="valid step")


def test_api_causal_repair_endpoint() -> None:
    client = TestClient(create_app())
    r_blocked = client.post(
        "/api/v1/guard/causal-repair",
        json={
            "actor_id": "ap_agent",
            "tool_name": "create_payment",
            "canonical_payload": '{"po":"PO-10"}',
            "first_outcome": "TIMEOUT",
        },
    )
    assert r_blocked.status_code == 200
    assert r_blocked.json()["decision"] == "BLOCK_UNRECONCILED_TIMEOUT_RETRY"
    assert r_blocked.json()["allowed_to_execute"] is False

    r_reconciled = client.post(
        "/api/v1/guard/causal-repair",
        json={
            "actor_id": "ap_agent",
            "tool_name": "create_payment",
            "canonical_payload": '{"po":"PO-10"}',
            "first_outcome": "TIMEOUT",
            "reconciled_receipt_id": "LEDGER-CHK-9",
            "prior_write_settled": False,
        },
    )
    assert r_reconciled.status_code == 200
    assert r_reconciled.json()["decision"] == "ALLOW_RECONCILED_RETRY"
    assert r_reconciled.json()["allowed_to_execute"] is True

    r_err = client.post(
        "/api/v1/guard/causal-repair",
        json={
            "actor_id": "   ",
            "tool_name": "create_payment",
            "canonical_payload": '{"po":"PO-10"}',
        },
    )
    assert r_err.status_code == 422
