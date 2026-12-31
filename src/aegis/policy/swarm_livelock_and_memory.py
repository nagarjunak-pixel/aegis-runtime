"""Compaction Livelock Breaker, Swarm Drift Budget, and Evidence-Gated Memory (v1.6.0).

Addresses three failure modes observed in long-horizon enterprise agents and
multi-agent swarms:

1. Context Compaction Livelock (arXiv:2612.29384): Aggressive context compactors
   evict high-value specs or code files that the planner immediately re-reads on
   the next turn, trapping the agent in an `EVICT -> REACQUIRE -> COMPACT` loop
   that burns tokens without making forward progress. `CompactionLivelockGuard`
   enforces a bounded task-scoped pinned working set and halts repeated eviction
   cycles deterministically.
2. Multi-Agent Shared-Board Drift: Unbounded multi-agent message boards drift
   off-mandate during idle wait cycles (for example, extended peer chatter or
   unapproved side experiments). `CompactionLivelockGuard.record_board_turn`
   enforces both a hard total message ceiling and a consecutive off-topic streak
   circuit breaker anchored to the original task tokens.
3. Evidence-Gated Memory Promotion (arXiv:2612.27408): Allowing raw model
   speculation or unverified swarm chatter into shared long-term memory enables
   self-reinforcing folklore and delayed indirect injection. `EvidenceMemoryGate`
   requires cryptographically hashed, trusted evidence references (and distinct
   corroboration for shared/policy scopes) while rejecting circular citations.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Literal

LivelockStatus = Literal["OK", "PIN_RECOMMENDED", "LIVELOCK_HALTED"]
MemoryScope = Literal["EPISODIC_LOCAL", "SHARED_SWARM", "POLICY_MEMORY"]
EvidenceSourceKind = Literal[
    "TOOL_OUTPUT",
    "VERIFIED_TEST",
    "SEALED_USER",
    "EXTERNAL_DOC",
    "MODEL_SPECULATION",
    "UNVERIFIED_SWARM_CHAT",
]

_TRUSTED_EVIDENCE_KINDS: frozenset[str] = frozenset(
    {"TOOL_OUTPUT", "VERIFIED_TEST", "SEALED_USER", "EXTERNAL_DOC"}
)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "into",
        "your",
        "have",
        "will",
        "are",
        "not",
        "all",
        "our",
        "use",
        "using",
        "can",
    }
)


def _anchor_tokens(text: str) -> frozenset[str]:
    return frozenset(t for t in _TOKEN_RE.findall(text.lower()) if t not in _STOPWORDS)


@dataclass(frozen=True)
class PinnedArtifact:
    """Task-scoped working-set artifact protected from context compaction."""

    artifact_id: str
    token_cost: int
    reason: str


@dataclass(frozen=True)
class LivelockVerdict:
    """Deterministic assessment of compaction eviction/re-acquisition thrashing."""

    status: LivelockStatus
    halted: bool
    compaction_epoch: int
    pinned_tokens: int
    max_pinned_tokens: int
    reacquire_counts: dict[str, int]
    offending_artifacts: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class SwarmBudgetVerdict:
    """Circuit-breaker decision for multi-agent shared message board chatter."""

    allowed: bool
    halted: bool
    total_messages: int
    max_board_messages: int
    off_topic_streak: int
    max_off_topic_streak: int
    mandate_overlap: float
    reason: str


@dataclass(frozen=True)
class EvidenceRef:
    """Cryptographically verifiable evidence backing a proposed memory write."""

    ref_id: str
    source_kind: EvidenceSourceKind
    artifact_sha256: str
    summary: str = ""


@dataclass(frozen=True)
class MemoryWriteProposal:
    """Candidate fact proposed for promotion into local, shared, or policy memory."""

    claim_id: str
    actor_id: str
    scope: MemoryScope
    claim_text: str
    evidence_refs: tuple[EvidenceRef, ...]


@dataclass(frozen=True)
class MemoryGateVerdict:
    """Authorization decision and deterministic receipt for a memory promotion."""

    allowed: bool
    claim_id: str
    scope: MemoryScope
    verified_evidence_count: int
    required_evidence_count: int
    receipt_sha256: str | None
    rejected_reasons: tuple[str, ...]


class CompactionLivelockGuard:
    """Prevents context-compaction thrashing and runaway multi-agent board drift."""

    def __init__(
        self,
        *,
        mandate_text: str,
        max_pinned_tokens: int = 8192,
        max_reacquire_cycles: int = 2,
        max_board_messages: int = 40,
        max_off_topic_streak: int = 3,
        min_mandate_overlap: float = 0.15,
    ) -> None:
        if not mandate_text.strip():
            raise ValueError("mandate_text must be non-empty")
        if max_pinned_tokens <= 0:
            raise ValueError("max_pinned_tokens must be positive")
        if max_reacquire_cycles < 1:
            raise ValueError("max_reacquire_cycles must be at least 1")
        if max_board_messages < 1:
            raise ValueError("max_board_messages must be at least 1")
        if max_off_topic_streak < 1:
            raise ValueError("max_off_topic_streak must be at least 1")
        if not 0.0 <= min_mandate_overlap <= 1.0:
            raise ValueError("min_mandate_overlap must be in [0.0, 1.0]")

        self._mandate_tokens = _anchor_tokens(mandate_text)
        if not self._mandate_tokens:
            raise ValueError("mandate_text must contain at least one anchor token")

        self._max_pinned_tokens = max_pinned_tokens
        self._max_reacquire_cycles = max_reacquire_cycles
        self._max_board_messages = max_board_messages
        self._max_off_topic_streak = max_off_topic_streak
        self._min_mandate_overlap = min_mandate_overlap

        self._pinned: dict[str, PinnedArtifact] = {}
        self._compaction_epoch = 0
        self._evicted_epoch: dict[str, int] = {}
        self._reacquire_counts: dict[str, int] = {}
        self._total_board_messages = 0
        self._off_topic_streak = 0

    @property
    def pinned_tokens(self) -> int:
        return sum(item.token_cost for item in self._pinned.values())

    @property
    def pinned_ids(self) -> frozenset[str]:
        return frozenset(self._pinned.keys())

    def pin_artifact(
        self, artifact_id: str, token_cost: int, reason: str = "task-invariant"
    ) -> PinnedArtifact:
        """Pin a task-critical artifact so compaction cannot evict it."""
        aid = artifact_id.strip()
        if not aid:
            raise ValueError("artifact_id must be non-empty")
        if token_cost <= 0:
            raise ValueError("token_cost must be positive")
        existing_cost = self._pinned[aid].token_cost if aid in self._pinned else 0
        projected = self.pinned_tokens - existing_cost + token_cost
        if projected > self._max_pinned_tokens:
            raise ValueError(
                f"Pinning '{aid}' ({token_cost} tokens) would exceed max_pinned_tokens "
                f"({projected} > {self._max_pinned_tokens})."
            )
        item = PinnedArtifact(
            artifact_id=aid, token_cost=token_cost, reason=reason.strip() or "task-invariant"
        )
        self._pinned[aid] = item
        return item

    def unpin_artifact(self, artifact_id: str) -> bool:
        """Release a pinned artifact once its subtask finishes."""
        return self._pinned.pop(artifact_id.strip(), None) is not None

    def record_compaction_evictions(self, artifact_ids: list[str]) -> LivelockVerdict:
        """Record artifacts evicted during a compaction pass (ignoring pinned items)."""
        self._compaction_epoch += 1
        for raw_id in artifact_ids:
            aid = raw_id.strip()
            if not aid or aid in self._pinned:
                continue
            self._evicted_epoch[aid] = self._compaction_epoch
        return self.evaluate_livelock()

    def record_artifact_reacquire(self, artifact_id: str) -> LivelockVerdict:
        """Record a planner re-read; increment cycle count if previously evicted."""
        aid = artifact_id.strip()
        if not aid:
            raise ValueError("artifact_id must be non-empty")
        if aid in self._evicted_epoch and aid not in self._pinned:
            self._reacquire_counts[aid] = self._reacquire_counts.get(aid, 0) + 1
            # Clear eviction mark until a subsequent compaction evicts it again.
            del self._evicted_epoch[aid]
        return self.evaluate_livelock()

    def evaluate_livelock(self) -> LivelockVerdict:
        """Evaluate whether eviction/re-acquisition thrashing requires pinning or halt."""
        halted_ids = sorted(
            aid for aid, cnt in self._reacquire_counts.items() if cnt >= self._max_reacquire_cycles
        )
        if halted_ids:
            return LivelockVerdict(
                status="LIVELOCK_HALTED",
                halted=True,
                compaction_epoch=self._compaction_epoch,
                pinned_tokens=self.pinned_tokens,
                max_pinned_tokens=self._max_pinned_tokens,
                reacquire_counts=dict(sorted(self._reacquire_counts.items())),
                offending_artifacts=tuple(halted_ids),
                reason=(
                    f"Compaction livelock halted: {', '.join(halted_ids)} reached "
                    f">= {self._max_reacquire_cycles} evict-reacquire cycles."
                ),
            )

        warn_ids = sorted(aid for aid, cnt in self._reacquire_counts.items() if cnt >= 1)
        if warn_ids:
            return LivelockVerdict(
                status="PIN_RECOMMENDED",
                halted=False,
                compaction_epoch=self._compaction_epoch,
                pinned_tokens=self.pinned_tokens,
                max_pinned_tokens=self._max_pinned_tokens,
                reacquire_counts=dict(sorted(self._reacquire_counts.items())),
                offending_artifacts=tuple(warn_ids),
                reason=(
                    f"Repeated re-acquisition detected for {', '.join(warn_ids)}; "
                    "pin into task working set before next compaction."
                ),
            )

        return LivelockVerdict(
            status="OK",
            halted=False,
            compaction_epoch=self._compaction_epoch,
            pinned_tokens=self.pinned_tokens,
            max_pinned_tokens=self._max_pinned_tokens,
            reacquire_counts=dict(sorted(self._reacquire_counts.items())),
            offending_artifacts=(),
            reason="Working set stable; zero eviction-reacquire cycles detected.",
        )

    def record_board_turn(self, agent_id: str, message_text: str) -> SwarmBudgetVerdict:
        """Enforce hard message ceiling and off-mandate chatter circuit breaker."""
        if not agent_id.strip():
            raise ValueError("agent_id must be non-empty")
        self._total_board_messages += 1
        msg_tokens = _anchor_tokens(message_text)
        overlap = (
            len(msg_tokens & self._mandate_tokens) / len(self._mandate_tokens)
            if self._mandate_tokens
            else 0.0
        )
        if overlap < self._min_mandate_overlap:
            self._off_topic_streak += 1
        else:
            self._off_topic_streak = 0

        if self._total_board_messages > self._max_board_messages:
            return SwarmBudgetVerdict(
                allowed=False,
                halted=True,
                total_messages=self._total_board_messages,
                max_board_messages=self._max_board_messages,
                off_topic_streak=self._off_topic_streak,
                max_off_topic_streak=self._max_off_topic_streak,
                mandate_overlap=round(overlap, 4),
                reason=(
                    f"Swarm message budget exceeded ({self._total_board_messages} > "
                    f"{self._max_board_messages}); halting shared board."
                ),
            )

        if self._off_topic_streak >= self._max_off_topic_streak:
            return SwarmBudgetVerdict(
                allowed=False,
                halted=True,
                total_messages=self._total_board_messages,
                max_board_messages=self._max_board_messages,
                off_topic_streak=self._off_topic_streak,
                max_off_topic_streak=self._max_off_topic_streak,
                mandate_overlap=round(overlap, 4),
                reason=(
                    f"Swarm goal drift detected: {self._off_topic_streak} consecutive "
                    f"off-mandate board messages (overlap={overlap:.2f} < "
                    f"{self._min_mandate_overlap:.2f})."
                ),
            )

        return SwarmBudgetVerdict(
            allowed=True,
            halted=False,
            total_messages=self._total_board_messages,
            max_board_messages=self._max_board_messages,
            off_topic_streak=self._off_topic_streak,
            max_off_topic_streak=self._max_off_topic_streak,
            mandate_overlap=round(overlap, 4),
            reason="Swarm board turn within message budget and mandate anchor.",
        )


class EvidenceMemoryGate:
    """Blocks unverified or circular claims from entering persistent agent memory."""

    _MIN_EVIDENCE_BY_SCOPE: dict[MemoryScope, int] = {
        "EPISODIC_LOCAL": 1,
        "SHARED_SWARM": 2,
        "POLICY_MEMORY": 2,
    }

    def __init__(self, *, known_artifact_hashes: dict[str, str] | None = None) -> None:
        self._known_hashes: dict[str, str] = {}
        if known_artifact_hashes:
            for ref_id, digest in known_artifact_hashes.items():
                self.register_verified_artifact(ref_id, digest)

    @staticmethod
    def compute_sha256(content: str | bytes) -> str:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        return hashlib.sha256(raw).hexdigest()

    def register_verified_artifact(self, ref_id: str, artifact_sha256: str) -> None:
        """Register a ground-truth SHA-256 digest for an observed tool/test/user artifact."""
        rid = ref_id.strip()
        digest = artifact_sha256.strip().lower()
        if not rid:
            raise ValueError("ref_id must be non-empty")
        if not _SHA256_RE.match(digest):
            raise ValueError("artifact_sha256 must be a 64-character lowercase hex SHA-256 digest")
        self._known_hashes[rid] = digest

    def evaluate_write(self, proposal: MemoryWriteProposal) -> MemoryGateVerdict:
        """Validate evidence provenance, digest integrity, and corroboration threshold."""
        required = self._MIN_EVIDENCE_BY_SCOPE[proposal.scope]
        reasons: list[str] = []

        cid = proposal.claim_id.strip()
        if not cid or not proposal.actor_id.strip() or not proposal.claim_text.strip():
            reasons.append("Proposal requires non-empty claim_id, actor_id, and claim_text.")

        verified_refs: list[tuple[str, str]] = []
        seen_ref_ids: set[str] = set()

        for ref in proposal.evidence_refs:
            rid = ref.ref_id.strip()
            digest = ref.artifact_sha256.strip().lower()
            if not rid:
                reasons.append("Encountered evidence reference with empty ref_id.")
                continue
            if rid == cid:
                reasons.append(f"Circular self-citation rejected for claim '{cid}'.")
                continue
            if rid in seen_ref_ids:
                reasons.append(f"Duplicate evidence reference '{rid}' does not add corroboration.")
                continue
            seen_ref_ids.add(rid)

            if ref.source_kind not in _TRUSTED_EVIDENCE_KINDS:
                reasons.append(
                    f"Untrusted evidence source_kind '{ref.source_kind}' rejected for ref '{rid}'."
                )
                continue
            if not _SHA256_RE.match(digest):
                reasons.append(f"Malformed SHA-256 digest for evidence ref '{rid}'.")
                continue
            if rid in self._known_hashes and self._known_hashes[rid] != digest:
                reasons.append(
                    f"Tampered evidence digest for ref '{rid}' (mismatch against registered artifact)."
                )
                continue
            if proposal.scope == "POLICY_MEMORY" and ref.source_kind not in {
                "SEALED_USER",
                "VERIFIED_TEST",
            }:
                reasons.append(
                    f"POLICY_MEMORY requires SEALED_USER or VERIFIED_TEST evidence (got '{ref.source_kind}' on '{rid}')."
                )
                continue
            verified_refs.append((rid, digest))

        if len(verified_refs) < required:
            reasons.append(
                f"Insufficient verified evidence for {proposal.scope}: "
                f"got {len(verified_refs)}, require at least {required}."
            )

        if reasons:
            return MemoryGateVerdict(
                allowed=False,
                claim_id=cid,
                scope=proposal.scope,
                verified_evidence_count=len(verified_refs),
                required_evidence_count=required,
                receipt_sha256=None,
                rejected_reasons=tuple(reasons),
            )

        canonical_refs = "|".join(f"{rid}:{dig}" for rid, dig in sorted(verified_refs))
        receipt_material = (
            f"{cid}|{proposal.actor_id.strip()}|{proposal.scope}|"
            f"{proposal.claim_text.strip()}|{canonical_refs}"
        )
        receipt = hashlib.sha256(receipt_material.encode("utf-8")).hexdigest()
        return MemoryGateVerdict(
            allowed=True,
            claim_id=cid,
            scope=proposal.scope,
            verified_evidence_count=len(verified_refs),
            required_evidence_count=required,
            receipt_sha256=receipt,
            rejected_reasons=(),
        )
