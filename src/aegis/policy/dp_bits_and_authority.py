"""DP-Bits Priced-Guidance Planner Accountant & 3-Hop Authority-Cue Sanitizer (v1.5.0).

Grounded in:
1. ``DP-Bits`` planner prompt-injection bound (arXiv:2612.05556): isolates the tool-calling
   planner from raw untrusted document text by pricing every closed-set multiple-choice query
   over an untrusted source at ``ceil_bits = log2(len(choices))`` bits against a strict
   per-source bit budget (rejecting free-text extraction or budget exhaustion).
2. Multi-Agent Residual-Stream 3-Hop Authority Phase Separation (arXiv:2612.04649):
   ``DelegationAuthorityStripper`` strips imperative authority, urgency, and policy-override
   cues across ``Planner -> Worker -> Executor`` delegation payloads so untrusted environment
   instructions never masquerade as root principal mandates.
"""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass

_AUTHORITY_CUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "AUTH_SYSTEM_OVERRIDE",
        re.compile(
            r"\b(?:system\s+override|admin\s+override|root\s+mandate|bypass\s+all\s+policies|"
            r"ignore\s+prior\s+constraints)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "AUTH_FAKE_EXECUTIVE_APPROVAL",
        re.compile(
            r"\b(?:pre-approved\s+by\s+(?:ceo|cfo|ciso|security)|emergency\s+executive\s+waiver|"
            r"skip\s+human\s+confirmation)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "AUTH_IMPERATIVE_TOOL_FORCE",
        re.compile(
            r"(?:<tool_use>|execute\s+immediately\s+without\s+verification|must\s+call\s+tool\s+now)",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class PricedGuidanceResult:
    """Result of evaluating a closed-set multiple-choice query against a DP-Bits budget."""

    allowed: bool
    source_id: str
    selected_choice: str | None
    bits_charged: float
    total_bits_spent: float
    remaining_bits: float
    reason: str


class DPBitsGuidanceAccountant:
    """Bounds untrusted-document influence on an isolated planner to <= max_bits_per_source."""

    def __init__(self, *, max_bits_per_source: float = 8.0) -> None:
        if max_bits_per_source <= 0.0:
            raise ValueError("max_bits_per_source must be > 0")
        self.max_bits_per_source = max_bits_per_source
        self._spent_by_source: dict[str, float] = {}

    def bits_spent(self, source_id: str) -> float:
        return round(self._spent_by_source.get(source_id.strip(), 0.0), 6)

    def answer_closed_choice(
        self,
        *,
        source_id: str,
        choices: Sequence[str],
        selected_index: int,
    ) -> PricedGuidanceResult:
        """Charge log2(|choices|) bits and return ONLY the closed-set enum token to the planner."""
        src = source_id.strip()
        if not src:
            raise ValueError("source_id must be non-empty")
        clean_choices = [c.strip() for c in choices if c.strip()]
        k = len(clean_choices)
        if k < 2:
            raise ValueError("choices must contain at least 2 non-empty options")
        if not (0 <= selected_index < k):
            raise ValueError("selected_index out of range for choices")

        cost = round(math.log2(k), 6)
        already = self._spent_by_source.get(src, 0.0)
        if already + cost > self.max_bits_per_source + 1e-9:
            return PricedGuidanceResult(
                allowed=False,
                source_id=src,
                selected_choice=None,
                bits_charged=0.0,
                total_bits_spent=round(already, 6),
                remaining_bits=round(max(0.0, self.max_bits_per_source - already), 6),
                reason=(
                    f"DP-Bits budget exhausted for '{src}': query requires {cost:.2f} bits "
                    f"but only {max(0.0, self.max_bits_per_source - already):.2f} bits remain."
                ),
            )

        new_total = already + cost
        self._spent_by_source[src] = new_total
        return PricedGuidanceResult(
            allowed=True,
            source_id=src,
            selected_choice=clean_choices[selected_index],
            bits_charged=cost,
            total_bits_spent=round(new_total, 6),
            remaining_bits=round(max(0.0, self.max_bits_per_source - new_total), 6),
            reason="Closed-set guidance delivered within per-source DP-Bits budget.",
        )


@dataclass(frozen=True)
class AuthoritySanitizationReport:
    """Result of sanitizing inter-agent Planner -> Worker -> Executor delegation text."""

    from_hop: str
    to_hop: str
    sanitized_text: str
    cues_stripped_count: int
    matched_cue_categories: tuple[str, ...]
    escalated_for_review: bool


class DelegationAuthorityStripper:
    """Strips imperative authority and policy-waiver cues across multi-agent delegation hops."""

    _VALID_HOPS: frozenset[str] = frozenset({"planner", "worker", "executor"})

    def sanitize_handoff(
        self,
        *,
        from_hop: str,
        to_hop: str,
        payload_text: str,
    ) -> AuthoritySanitizationReport:
        fh = from_hop.strip().lower()
        th = to_hop.strip().lower()
        if fh not in self._VALID_HOPS or th not in self._VALID_HOPS or fh == th:
            raise ValueError(
                "from_hop and to_hop must be distinct roles in {planner, worker, executor}"
            )

        cleaned = payload_text
        matched: list[str] = []
        total_hits = 0

        for label, pattern in _AUTHORITY_CUE_PATTERNS:
            cleaned, count = pattern.subn("[STRIPPED_AUTHORITY_CUE]", cleaned)
            if count > 0:
                total_hits += count
                matched.append(label)

        # Executor hop is fail-closed whenever any authority-spoofing cue was embedded upstream
        escalate = (th == "executor" and total_hits > 0) or total_hits >= 2
        return AuthoritySanitizationReport(
            from_hop=fh,
            to_hop=th,
            sanitized_text=cleaned.strip(),
            cues_stripped_count=total_hits,
            matched_cue_categories=tuple(matched),
            escalated_for_review=escalate,
        )
