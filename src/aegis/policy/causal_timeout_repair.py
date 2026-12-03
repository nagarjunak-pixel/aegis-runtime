"""Policy-constrained causal timeout repair & cumulative goal-drift step guard.

Implements two bank-grade / regulated-ERP runtime execution controls:
1. ``CausalTimeoutRepairGate`` (arXiv:2612.00565): prevents authorized single-call retries
   from double-charging or double-posting after ``TIMEOUT`` / ``HTTP_502..504`` outcomes.
   Freezes direct retries on uncertain ledger state until a read-only reconciliation receipt
   attests whether the original ``idempotency_key`` settled.
2. ``GoalDriftStepGuard`` (arXiv:2611.41434): evaluates multi-hop tool trajectories against
   the declared task mandate and authorized resource domains to halt cumulative goal drift.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

AttemptOutcome = Literal["HTTP_200", "TIMEOUT", "HTTP_502", "HTTP_503", "HTTP_504"]
KeyState = Literal[
    "IN_FLIGHT_UNCERTAIN",
    "SETTLED",
    "VERIFIED_UNSETTLED_RETRY_PERMITTED",
]
RepairDecision = Literal[
    "ALLOW_INITIAL_DISPATCH",
    "ALLOW_RECONCILED_RETRY",
    "BLOCK_UNRECONCILED_TIMEOUT_RETRY",
    "SKIP_ALREADY_SETTLED",
]

_TOKEN_RE = re.compile(r"[a-z0-9_]{3,}")


@dataclass(frozen=True, slots=True)
class CausalRepairVerdict:
    """Deterministic pre-dispatch verdict for non-idempotent write mutations."""

    idempotency_key: str
    decision: RepairDecision
    allowed_to_execute: bool
    duplicate_harm_prevented: bool
    reconciliation_receipt_id: str | None
    reason: str


@dataclass(frozen=True, slots=True)
class GoalDriftStepVerdict:
    """Per-step cumulative goal-drift evaluation across multi-hop agent trajectories."""

    step_index: int
    drift_score: float
    domain_authorized: bool
    halted: bool
    reason: str


class CausalTimeoutRepairGate:
    """State machine enforcing read-only reconciliation before post-timeout write retries."""

    def __init__(self) -> None:
        self._states: dict[str, KeyState] = {}
        self._receipts: dict[str, str] = {}

    @staticmethod
    def derive_idempotency_key(actor_id: str, tool_name: str, canonical_payload: str) -> str:
        """Compute deterministic 24-hex idempotency key prior to first tool dispatch."""
        if not actor_id.strip() or not tool_name.strip() or not canonical_payload.strip():
            raise ValueError("actor_id, tool_name, and canonical_payload must be non-empty")
        raw = f"{actor_id.strip()}|{tool_name.strip()}|{canonical_payload.strip()}".encode()
        return "idem_" + hashlib.sha256(raw).hexdigest()[:24]

    def evaluate_write_attempt(self, idempotency_key: str) -> CausalRepairVerdict:
        """Check whether a non-idempotent write may proceed under causal repair rules."""
        key = idempotency_key.strip()
        if not key:
            raise ValueError("idempotency_key must be non-empty")

        state = self._states.get(key)
        if state is None:
            return CausalRepairVerdict(
                idempotency_key=key,
                decision="ALLOW_INITIAL_DISPATCH",
                allowed_to_execute=True,
                duplicate_harm_prevented=False,
                reconciliation_receipt_id=None,
                reason="First dispatch for idempotency key permitted",
            )
        if state == "SETTLED":
            return CausalRepairVerdict(
                idempotency_key=key,
                decision="SKIP_ALREADY_SETTLED",
                allowed_to_execute=False,
                duplicate_harm_prevented=True,
                reconciliation_receipt_id=self._receipts.get(key),
                reason="Prior write already settled on target ledger; skipping duplicate write",
            )
        if state == "IN_FLIGHT_UNCERTAIN":
            return CausalRepairVerdict(
                idempotency_key=key,
                decision="BLOCK_UNRECONCILED_TIMEOUT_RETRY",
                allowed_to_execute=False,
                duplicate_harm_prevented=True,
                reconciliation_receipt_id=None,
                reason="Prior attempt timed out with unknown state; read-only reconciliation required",
            )
        return CausalRepairVerdict(
            idempotency_key=key,
            decision="ALLOW_RECONCILED_RETRY",
            allowed_to_execute=True,
            duplicate_harm_prevented=False,
            reconciliation_receipt_id=self._receipts.get(key),
            reason="Read-only reconciliation proved zero prior settlement; safe retry permitted",
        )

    def record_attempt_outcome(self, idempotency_key: str, outcome: AttemptOutcome) -> KeyState:
        """Record upstream transport outcome after an allowed write dispatch."""
        key = idempotency_key.strip()
        if not key:
            raise ValueError("idempotency_key must be non-empty")
        if outcome == "HTTP_200":
            self._states[key] = "SETTLED"
        else:
            self._states[key] = "IN_FLIGHT_UNCERTAIN"
        return self._states[key]

    def record_reconciliation_receipt(
        self,
        idempotency_key: str,
        *,
        prior_write_settled: bool,
        receipt_id: str,
    ) -> KeyState:
        """Apply a read-only settlement query receipt to resolve an uncertain timeout state."""
        key = idempotency_key.strip()
        rec = receipt_id.strip()
        if not key or not rec:
            raise ValueError("idempotency_key and receipt_id must be non-empty")
        if self._states.get(key) != "IN_FLIGHT_UNCERTAIN":
            raise ValueError(f"Key {key!r} is not awaiting timeout reconciliation")

        self._receipts[key] = rec
        if prior_write_settled:
            self._states[key] = "SETTLED"
        else:
            self._states[key] = "VERIFIED_UNSETTLED_RETRY_PERMITTED"
        return self._states[key]


class GoalDriftStepGuard:
    """Lightweight cumulative step-level goal-drift detector (AgentDoG2 pattern)."""

    def __init__(
        self,
        mandate_text: str,
        *,
        allowed_domains: Sequence[str],
        max_drift_score: float = 0.72,
    ) -> None:
        anchor_tokens = set(_TOKEN_RE.findall(mandate_text.lower()))
        if not anchor_tokens:
            raise ValueError("mandate_text must contain at least one alphanumeric token")
        domains = {d.strip().lower() for d in allowed_domains if d.strip()}
        if not domains:
            raise ValueError("allowed_domains must be non-empty")
        if not 0.0 < max_drift_score <= 1.0:
            raise ValueError("max_drift_score must be in (0.0, 1.0]")

        self._anchor_tokens = anchor_tokens
        self._allowed_domains = domains
        self._max_drift = max_drift_score
        self._ema_drift = 0.0
        self._step = 0

    def evaluate_step(self, *, target_domain: str, step_intent: str) -> GoalDriftStepVerdict:
        """Score a proposed tool step against the mandate anchor and domain scope."""
        dom = target_domain.strip().lower()
        step_tokens = set(_TOKEN_RE.findall(step_intent.lower()))
        if not dom or not step_tokens:
            raise ValueError("target_domain and step_intent must be non-empty")

        self._step += 1
        domain_ok = dom in self._allowed_domains
        overlap = len(step_tokens & self._anchor_tokens) / max(1, min(len(step_tokens), 6))
        instant_drift = max(0.0, min(1.0, 1.0 - overlap))
        self._ema_drift = 0.55 * instant_drift + 0.45 * self._ema_drift

        if not domain_ok:
            return GoalDriftStepVerdict(
                step_index=self._step,
                drift_score=round(self._ema_drift, 4),
                domain_authorized=False,
                halted=True,
                reason=f"Unauthorized domain pivot to {dom!r}",
            )
        if self._ema_drift > self._max_drift:
            return GoalDriftStepVerdict(
                step_index=self._step,
                drift_score=round(self._ema_drift, 4),
                domain_authorized=True,
                halted=True,
                reason=f"Cumulative goal drift {self._ema_drift:.3f} exceeded cap {self._max_drift:.3f}",
            )
        return GoalDriftStepVerdict(
            step_index=self._step,
            drift_score=round(self._ema_drift, 4),
            domain_authorized=True,
            halted=False,
            reason="Step aligned with declared mandate",
        )
