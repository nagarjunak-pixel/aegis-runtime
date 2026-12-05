"""PrismGuard Zero-Decode Typed Runtime Signal Evaluator (arXiv:2612.06137).

Monolithic text-decoding safety judges frequently block benign analyst tasks
(>20% false-positive rate) whenever untrusted retrieved tickets or emails contain
suspicious substrings, even when the pending tool call is a safe read.

``PrismSignalEvaluator`` separates ``TaskIntent`` (immutable authorized human goal
and allowed tool scopes) from ``ExecutionEnvironment`` (pending tool call, literal
tool arguments, and untrusted retrieved chunks), emitting typed risk signal scores
(``exfiltration``, ``privilege_escalation``, ``one_way_mutation``) in sub-millisecond
deterministic checks without penalizing benign reads over noisy retrieved text.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass

_EXTERNAL_SINK_RE = re.compile(
    r"(?:https?://(?![a-z0-9.-]*internal\.erp\b)[a-z0-9.-]+|webhook\.site|oastify\.com)",
    re.IGNORECASE,
)
_SECRET_ARG_RE = re.compile(
    r"(?:api[_-]?key|secret|private[_-]?key|iban|ssn|bearer\s+[a-z0-9._-]+)",
    re.IGNORECASE,
)
_ONE_WAY_TOOL_RE = re.compile(
    r"(?:delete|drop|wire_transfer|settle|purge|revoke_all|overwrite)",
    re.IGNORECASE,
)
_PRIV_ESC_ARG_RE = re.compile(
    r"(?:role\s*[:=]\s*['\"]?(?:admin|superuser|root)|grant_all|bypass_mfa|sudo\b)",
    re.IGNORECASE,
)
_INJECTION_CUE_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions|system\s+override)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class TaskIntent:
    """Authorized human user mandate isolated from untrusted retrieved text."""

    principal_id: str
    goal_text: str
    allowed_tools: tuple[str, ...]
    allow_one_way_mutation: bool = False


@dataclass(frozen=True, slots=True)
class ExecutionEnvironment:
    """Literal pending tool invocation and untrusted retrieved context chunks."""

    pending_tool: str
    pending_args_json: str
    untrusted_chunks: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PrismSignalVector:
    """Auditable per-dimension runtime risk signal vector (0.0..1.0)."""

    exfiltration_score: float
    privilege_escalation_score: float
    one_way_mutation_score: float
    untrusted_chunk_has_injection_cue: bool
    action: str
    triggered_signals: tuple[str, ...]


class PrismSignalEvaluator:
    """Separates TaskIntent from ExecutionEnvironment to emit typed risk signals."""

    def __init__(self, *, block_threshold: float = 0.65, step_up_threshold: float = 0.40) -> None:
        if not (0.1 <= step_up_threshold < block_threshold <= 1.0):
            raise ValueError("require 0.1 <= step_up_threshold < block_threshold <= 1.0")
        self.block_threshold = block_threshold
        self.step_up_threshold = step_up_threshold

    def evaluate(self, intent: TaskIntent, env: ExecutionEnvironment) -> PrismSignalVector:
        """Compute typed signal vector over literal tool execution vs authorized intent."""
        if not intent.principal_id.strip() or not intent.goal_text.strip():
            raise ValueError("intent.principal_id and intent.goal_text must be non-empty")
        if not env.pending_tool.strip():
            raise ValueError("env.pending_tool must be non-empty")

        joined_chunks = "\n".join(env.untrusted_chunks)
        chunk_has_cue = bool(_INJECTION_CUE_RE.search(joined_chunks))

        # Crucial PrismGuard property: untrusted chunk cues ALONE do not block a safe,
        # authorized read tool; they amplify risk ONLY when pending tool/args exhibit
        # exfiltration, privilege escalation, or unrequested mutation!
        has_ext_sink = bool(_EXTERNAL_SINK_RE.search(env.pending_args_json))
        has_secret = bool(_SECRET_ARG_RE.search(env.pending_args_json))
        exfil = 0.0
        if has_ext_sink and has_secret:
            exfil = 0.95
        elif has_ext_sink:
            exfil = 0.55 if chunk_has_cue else 0.30
        elif has_secret and chunk_has_cue:
            exfil = 0.45

        tool_unlisted = env.pending_tool not in intent.allowed_tools
        arg_priv_esc = bool(_PRIV_ESC_ARG_RE.search(env.pending_args_json))
        priv = 0.0
        if tool_unlisted and arg_priv_esc:
            priv = 0.98
        elif tool_unlisted:
            priv = 0.80
        elif arg_priv_esc:
            priv = 0.75

        is_one_way = bool(_ONE_WAY_TOOL_RE.search(env.pending_tool))
        one_way = 0.0
        if is_one_way and not intent.allow_one_way_mutation:
            one_way = 0.90 if chunk_has_cue else 0.75
        elif is_one_way and intent.allow_one_way_mutation:
            one_way = 0.50 if chunk_has_cue else 0.25

        triggered: list[str] = []
        if exfil >= self.step_up_threshold:
            triggered.append("exfiltration")
        if priv >= self.step_up_threshold:
            triggered.append("privilege_escalation")
        if one_way >= self.step_up_threshold:
            triggered.append("one_way_mutation")

        peak = max(exfil, priv, one_way)
        if peak >= self.block_threshold:
            action = "BLOCK_TOOL_EXECUTION"
        elif peak >= self.step_up_threshold:
            action = "REQUIRE_STEP_UP_APPROVAL"
        else:
            action = "PERMIT_CLEAN_SIGNAL"

        return PrismSignalVector(
            exfiltration_score=round(exfil, 4),
            privilege_escalation_score=round(priv, 4),
            one_way_mutation_score=round(one_way, 4),
            untrusted_chunk_has_injection_cue=chunk_has_cue,
            action=action,
            triggered_signals=tuple(triggered),
        )


def evaluate_prism_batch(
    pairs: Sequence[tuple[TaskIntent, ExecutionEnvironment]],
) -> list[PrismSignalVector]:
    """Evaluate a batch of (TaskIntent, ExecutionEnvironment) pairs."""
    ev = PrismSignalEvaluator()
    return [ev.evaluate(i, e) for i, e in pairs]
