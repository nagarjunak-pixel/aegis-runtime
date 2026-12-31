"""Stateless MCP Gateway Capability Guard and Multi-Agent FinOps Fan-Out Governor.

Provides two deterministic, pre-execution control layers for enterprise agentic estates:

1. ``StatelessMCPGatewayGuard``: issues and verifies HMAC-SHA256 signed, short-lived,
   wildcard-free capability tokens bound to exact tool names, scopes, tenant, payload
   size, TTL ceiling, and bounded use counts. Supports strict subset-only attenuation
   for delegated sub-agents and deterministic SHA-256 audit digests.
2. ``MultiAgentFinOpsGovernor``: enforces per-workflow token/cost/tool-call ceilings,
   spawn-depth and fan-out caps, retry-storm breakers, and frontier-to-compact model
   tiering policies before inference executes, with actual-cost reconciliation.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Literal

CapabilityScope = Literal["read", "propose", "write", "delete", "admin"]
ModelTier = Literal["compact", "standard", "frontier"]

GatewayReasonCode = Literal[
    "PERMIT",
    "MALFORMED_TOKEN",
    "BAD_SIGNATURE",
    "EXPIRED",
    "NOT_YET_VALID",
    "WRONG_TENANT",
    "REVOKED_JTI",
    "TOOL_NOT_ALLOWED",
    "SCOPE_NOT_ALLOWED",
    "PAYLOAD_TOO_LARGE",
    "USES_EXHAUSTED",
]

FinOpsReasonCode = Literal[
    "ADMIT",
    "ROUTE_TO_COMPACT_TIER",
    "SPAWN_DEPTH_EXCEEDED",
    "FANOUT_CAP_EXCEEDED",
    "RETRY_LIMIT_EXCEEDED",
    "TOKEN_BUDGET_EXCEEDED",
    "COST_BUDGET_EXCEEDED",
    "TOOL_CALL_CAP_EXCEEDED",
    "FRONTIER_RATIO_CAP_EXCEEDED",
    "UNKNOWN_WORKFLOW",
]

_VALID_SCOPES: frozenset[str] = frozenset({"read", "propose", "write", "delete", "admin"})
_WILDCARD_CHARS: frozenset[str] = frozenset({"*", "?", "[", "]"})


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _audit_digest(fields: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json_bytes(fields)).hexdigest()


def _validate_tool_names(tools: set[str] | frozenset[str] | list[str]) -> frozenset[str]:
    if not tools:
        raise ValueError("allowed_tools must contain at least one explicit tool name.")
    cleaned: set[str] = set()
    for tool in tools:
        name = tool.strip()
        if not name or any(ch.isspace() for ch in name):
            raise ValueError(f"Invalid tool name {tool!r}: must be non-empty without whitespace.")
        if any(wc in name for wc in _WILDCARD_CHARS):
            raise ValueError(f"Wildcard tool name {tool!r} is forbidden at the MCP gateway.")
        cleaned.add(name)
    return frozenset(cleaned)


def _validate_scopes(
    scopes: set[CapabilityScope] | frozenset[CapabilityScope] | list[CapabilityScope],
) -> frozenset[CapabilityScope]:
    if not scopes:
        raise ValueError("allowed_scopes must contain at least one capability scope.")
    cleaned: set[CapabilityScope] = set()
    for scope in scopes:
        if scope not in _VALID_SCOPES:
            raise ValueError(f"Unsupported capability scope: {scope!r}")
        cleaned.add(scope)
    return frozenset(cleaned)


@dataclass(frozen=True)
class MCPCapabilityToken:
    """Immutable claims of a short-lived, tenant-bound MCP gateway capability token."""

    jti: str
    tenant_id: str
    agent_id: str
    acting_principal: str
    allowed_tools: frozenset[str]
    allowed_scopes: frozenset[CapabilityScope]
    max_payload_bytes: int
    max_uses: int
    issued_at: float
    expires_at: float
    parent_jti: str | None = None
    delegation_depth: int = 0

    def to_claims(self) -> dict[str, Any]:
        return {
            "jti": self.jti,
            "tenant_id": self.tenant_id,
            "agent_id": self.agent_id,
            "acting_principal": self.acting_principal,
            "allowed_tools": sorted(self.allowed_tools),
            "allowed_scopes": sorted(self.allowed_scopes),
            "max_payload_bytes": self.max_payload_bytes,
            "max_uses": self.max_uses,
            "issued_at": round(self.issued_at, 6),
            "expires_at": round(self.expires_at, 6),
            "parent_jti": self.parent_jti,
            "delegation_depth": self.delegation_depth,
        }

    @classmethod
    def from_claims(cls, claims: dict[str, Any]) -> MCPCapabilityToken:
        required = {
            "jti",
            "tenant_id",
            "agent_id",
            "acting_principal",
            "allowed_tools",
            "allowed_scopes",
            "max_payload_bytes",
            "max_uses",
            "issued_at",
            "expires_at",
        }
        missing = required - set(claims.keys())
        if missing:
            raise ValueError(f"Missing token claims: {sorted(missing)}")
        tools = _validate_tool_names(list(claims["allowed_tools"]))
        scopes = _validate_scopes(list(claims["allowed_scopes"]))
        max_payload = int(claims["max_payload_bytes"])
        max_uses = int(claims["max_uses"])
        issued_at = float(claims["issued_at"])
        expires_at = float(claims["expires_at"])
        delegation_depth = int(claims.get("delegation_depth", 0))
        if max_payload <= 0 or max_uses < 1 or expires_at <= issued_at or delegation_depth < 0:
            raise ValueError("Invalid numeric bounds in capability token claims.")
        return cls(
            jti=str(claims["jti"]),
            tenant_id=str(claims["tenant_id"]),
            agent_id=str(claims["agent_id"]),
            acting_principal=str(claims["acting_principal"]),
            allowed_tools=tools,
            allowed_scopes=scopes,
            max_payload_bytes=max_payload,
            max_uses=max_uses,
            issued_at=issued_at,
            expires_at=expires_at,
            parent_jti=str(claims["parent_jti"]) if claims.get("parent_jti") is not None else None,
            delegation_depth=delegation_depth,
        )


@dataclass(frozen=True)
class GatewayDecision:
    """Deterministic pre-execution verdict emitted by ``StatelessMCPGatewayGuard``."""

    allowed: bool
    reason_code: GatewayReasonCode
    jti: str | None
    agent_id: str | None
    tenant_id: str | None
    remaining_ttl_s: float
    uses_remaining: int
    audit_digest: str
    detail: str


class StatelessMCPGatewayGuard:
    """Issues, attenuates, revokes, and verifies short-lived MCP capability tokens."""

    def __init__(
        self,
        secret_key: bytes,
        *,
        max_ttl_seconds: float = 300.0,
        clock_skew_seconds: float = 5.0,
        max_delegation_depth: int = 3,
    ) -> None:
        if len(secret_key) < 16:
            raise ValueError("secret_key must be at least 16 bytes.")
        if max_ttl_seconds <= 0.0:
            raise ValueError("max_ttl_seconds must be positive.")
        if clock_skew_seconds < 0.0:
            raise ValueError("clock_skew_seconds cannot be negative.")
        if max_delegation_depth < 0:
            raise ValueError("max_delegation_depth cannot be negative.")
        self._secret_key = secret_key
        self._max_ttl_seconds = max_ttl_seconds
        self._clock_skew_seconds = clock_skew_seconds
        self._max_delegation_depth = max_delegation_depth
        self._revoked: set[str] = set()
        self._uses: dict[str, int] = {}

    def _sign(self, payload_b64: str) -> str:
        sig = hmac.new(
            self._secret_key,
            payload_b64.encode("ascii"),
            hashlib.sha256,
        ).digest()
        return _b64url_encode(sig)

    def _encode(self, token: MCPCapabilityToken) -> str:
        payload_b64 = _b64url_encode(_canonical_json_bytes(token.to_claims()))
        return f"{payload_b64}.{self._sign(payload_b64)}"

    def _decode_and_verify_signature(
        self, token_str: str
    ) -> tuple[MCPCapabilityToken | None, GatewayReasonCode | None, str]:
        parts = token_str.split(".")
        if len(parts) != 2 or not parts[0] or not parts[1]:
            return None, "MALFORMED_TOKEN", "Token must contain two dot-separated segments."
        payload_b64, provided_sig = parts
        expected_sig = self._sign(payload_b64)
        if not hmac.compare_digest(provided_sig, expected_sig):
            return None, "BAD_SIGNATURE", "HMAC-SHA256 signature verification failed."
        try:
            claims = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            if not isinstance(claims, dict):
                raise ValueError("Claims payload must be a JSON object.")
            token = MCPCapabilityToken.from_claims(claims)
        except Exception as exc:
            return None, "MALFORMED_TOKEN", f"Invalid capability token payload: {exc}"
        return token, None, "ok"

    def issue_token(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        acting_principal: str,
        allowed_tools: set[str] | frozenset[str] | list[str],
        allowed_scopes: set[CapabilityScope] | frozenset[CapabilityScope] | list[CapabilityScope],
        ttl_seconds: float = 120.0,
        max_payload_bytes: int = 32768,
        max_uses: int = 10,
        now: float | None = None,
        jti: str | None = None,
    ) -> tuple[str, MCPCapabilityToken]:
        """Issue a short-lived, explicitly scoped capability token."""
        if not tenant_id.strip() or not agent_id.strip() or not acting_principal.strip():
            raise ValueError("tenant_id, agent_id, and acting_principal must be non-empty.")
        if ttl_seconds <= 0.0 or ttl_seconds > self._max_ttl_seconds:
            raise ValueError(
                f"ttl_seconds ({ttl_seconds}) must be in (0, {self._max_ttl_seconds}]."
            )
        if max_payload_bytes <= 0:
            raise ValueError("max_payload_bytes must be positive.")
        if max_uses < 1:
            raise ValueError("max_uses must be at least 1.")
        issued_at = time.time() if now is None else now
        token = MCPCapabilityToken(
            jti=jti or f"cap_{secrets.token_hex(12)}",
            tenant_id=tenant_id.strip(),
            agent_id=agent_id.strip(),
            acting_principal=acting_principal.strip(),
            allowed_tools=_validate_tool_names(allowed_tools),
            allowed_scopes=_validate_scopes(allowed_scopes),
            max_payload_bytes=max_payload_bytes,
            max_uses=max_uses,
            issued_at=issued_at,
            expires_at=issued_at + ttl_seconds,
            parent_jti=None,
            delegation_depth=0,
        )
        return self._encode(token), token

    def attenuate_token(
        self,
        parent_token_str: str,
        *,
        sub_agent_id: str,
        tenant_id: str,
        allowed_tools: set[str] | frozenset[str] | list[str],
        allowed_scopes: set[CapabilityScope] | frozenset[CapabilityScope] | list[CapabilityScope],
        ttl_seconds: float,
        max_payload_bytes: int,
        max_uses: int,
        now: float | None = None,
        jti: str | None = None,
    ) -> tuple[str, MCPCapabilityToken]:
        """Delegate a strictly narrower capability token to a sub-agent."""
        check_time = time.time() if now is None else now
        parent, err_code, err_detail = self._decode_and_verify_signature(parent_token_str)
        if parent is None:
            raise ValueError(f"Parent token rejected ({err_code}): {err_detail}")
        if parent.tenant_id != tenant_id:
            raise ValueError("Cross-tenant token attenuation is forbidden.")
        if parent.jti in self._revoked:
            raise ValueError("Cannot attenuate a revoked parent token.")
        if check_time >= parent.expires_at:
            raise ValueError("Cannot attenuate an expired parent token.")
        if parent.delegation_depth >= self._max_delegation_depth:
            raise ValueError("Maximum capability delegation depth reached.")
        if not sub_agent_id.strip():
            raise ValueError("sub_agent_id must be non-empty.")

        sub_tools = _validate_tool_names(allowed_tools)
        sub_scopes = _validate_scopes(allowed_scopes)
        if not sub_tools.issubset(parent.allowed_tools):
            extra = sorted(sub_tools - parent.allowed_tools)
            raise ValueError(f"Privilege escalation blocked: extra tools {extra}.")
        if not sub_scopes.issubset(parent.allowed_scopes):
            extra_s = sorted(sub_scopes - parent.allowed_scopes)
            raise ValueError(f"Privilege escalation blocked: extra scopes {extra_s}.")
        if max_payload_bytes <= 0 or max_payload_bytes > parent.max_payload_bytes:
            raise ValueError("Privilege escalation blocked: max_payload_bytes exceeds parent.")
        if max_uses < 1 or max_uses > parent.max_uses:
            raise ValueError("Privilege escalation blocked: max_uses exceeds parent.")
        if ttl_seconds <= 0.0 or ttl_seconds > self._max_ttl_seconds:
            raise ValueError("ttl_seconds outside gateway ceiling.")
        expires_at = check_time + ttl_seconds
        if expires_at > parent.expires_at + 1e-6:
            raise ValueError("Privilege escalation blocked: delegated TTL exceeds parent expiry.")

        child = MCPCapabilityToken(
            jti=jti or f"cap_{secrets.token_hex(12)}",
            tenant_id=parent.tenant_id,
            agent_id=sub_agent_id.strip(),
            acting_principal=parent.acting_principal,
            allowed_tools=sub_tools,
            allowed_scopes=sub_scopes,
            max_payload_bytes=max_payload_bytes,
            max_uses=max_uses,
            issued_at=check_time,
            expires_at=min(expires_at, parent.expires_at),
            parent_jti=parent.jti,
            delegation_depth=parent.delegation_depth + 1,
        )
        return self._encode(child), child

    def revoke(self, jti: str) -> None:
        """Immediately revoke a token ID before expiry."""
        self._revoked.add(jti)

    def verify_call(
        self,
        token_str: str,
        *,
        tool_name: str,
        scope: CapabilityScope,
        payload_bytes: int,
        tenant_id: str,
        now: float | None = None,
        consume_use: bool = True,
    ) -> GatewayDecision:
        """Verify an incoming MCP tool call before execution and emit an audit digest."""
        check_time = time.time() if now is None else now
        token, err_code, err_detail = self._decode_and_verify_signature(token_str)

        def _deny(
            code: GatewayReasonCode,
            detail: str,
            tok: MCPCapabilityToken | None = None,
            rem_ttl: float = 0.0,
            rem_uses: int = 0,
        ) -> GatewayDecision:
            digest = _audit_digest(
                {
                    "allowed": False,
                    "reason": code,
                    "jti": tok.jti if tok else None,
                    "tenant_id": tenant_id,
                    "tool": tool_name,
                    "scope": scope,
                    "payload_bytes": payload_bytes,
                    "ts": round(check_time, 6),
                }
            )
            return GatewayDecision(
                allowed=False,
                reason_code=code,
                jti=tok.jti if tok else None,
                agent_id=tok.agent_id if tok else None,
                tenant_id=tok.tenant_id if tok else None,
                remaining_ttl_s=max(0.0, round(rem_ttl, 3)),
                uses_remaining=max(0, rem_uses),
                audit_digest=digest,
                detail=detail,
            )

        if token is None:
            return _deny(err_code or "MALFORMED_TOKEN", err_detail)

        remaining_ttl = token.expires_at - check_time
        used = self._uses.get(token.jti, 0)
        remaining_uses = token.max_uses - used

        if token.tenant_id != tenant_id:
            return _deny(
                "WRONG_TENANT",
                "Token tenant does not match request tenant.",
                token,
                remaining_ttl,
                remaining_uses,
            )
        if token.jti in self._revoked:
            return _deny(
                "REVOKED_JTI",
                "Capability token has been revoked.",
                token,
                remaining_ttl,
                remaining_uses,
            )
        if token.issued_at > check_time + self._clock_skew_seconds:
            return _deny(
                "NOT_YET_VALID",
                "Token issued_at is ahead of gateway clock skew.",
                token,
                remaining_ttl,
                remaining_uses,
            )
        if remaining_ttl <= 0.0:
            return _deny("EXPIRED", "Capability token has expired.", token, 0.0, remaining_uses)
        if tool_name not in token.allowed_tools:
            return _deny(
                "TOOL_NOT_ALLOWED",
                f"Tool {tool_name!r} is not in token allowlist.",
                token,
                remaining_ttl,
                remaining_uses,
            )
        if scope not in token.allowed_scopes:
            return _deny(
                "SCOPE_NOT_ALLOWED",
                f"Scope {scope!r} is not granted by token.",
                token,
                remaining_ttl,
                remaining_uses,
            )
        if payload_bytes > token.max_payload_bytes:
            return _deny(
                "PAYLOAD_TOO_LARGE",
                "Tool payload exceeds token byte ceiling.",
                token,
                remaining_ttl,
                remaining_uses,
            )
        if remaining_uses <= 0:
            return _deny(
                "USES_EXHAUSTED", "Capability token use count exhausted.", token, remaining_ttl, 0
            )

        if consume_use:
            self._uses[token.jti] = used + 1
            remaining_uses -= 1

        digest = _audit_digest(
            {
                "allowed": True,
                "reason": "PERMIT",
                "jti": token.jti,
                "tenant_id": token.tenant_id,
                "agent_id": token.agent_id,
                "tool": tool_name,
                "scope": scope,
                "payload_bytes": payload_bytes,
                "uses_remaining": remaining_uses,
                "ts": round(check_time, 6),
            }
        )
        return GatewayDecision(
            allowed=True,
            reason_code="PERMIT",
            jti=token.jti,
            agent_id=token.agent_id,
            tenant_id=token.tenant_id,
            remaining_ttl_s=round(remaining_ttl, 3),
            uses_remaining=remaining_uses,
            audit_digest=digest,
            detail="Call permitted under bounded capability token.",
        )


@dataclass(frozen=True)
class FinOpsBudgetPolicy:
    """Budget and fan-out caps governing one autonomous multi-agent workflow."""

    workflow_id: str
    max_total_tokens: int
    max_total_cost_usd: float
    max_tool_calls: int
    max_spawn_depth: int = 3
    max_children_per_parent: int = 4
    max_retries_per_step: int = 2
    frontier_cost_ratio_cap: float = 0.60
    soft_downgrade_ratio: float = 0.25

    def __post_init__(self) -> None:
        if not self.workflow_id.strip():
            raise ValueError("workflow_id must be non-empty.")
        if self.max_total_tokens <= 0 or self.max_total_cost_usd <= 0.0:
            raise ValueError("Token and cost budgets must be positive.")
        if self.max_tool_calls < 0 or self.max_spawn_depth < 0:
            raise ValueError("Tool call and spawn depth caps cannot be negative.")
        if self.max_children_per_parent < 0 or self.max_retries_per_step < 0:
            raise ValueError("Fan-out and retry caps cannot be negative.")
        if not (0.0 <= self.frontier_cost_ratio_cap <= 1.0):
            raise ValueError("frontier_cost_ratio_cap must be in [0.0, 1.0].")
        if not (0.0 <= self.soft_downgrade_ratio <= 1.0):
            raise ValueError("soft_downgrade_ratio must be in [0.0, 1.0].")


@dataclass(frozen=True)
class AdmissionDecision:
    """Pre-execution admission verdict emitted before model inference or tool fan-out."""

    allowed: bool
    reason_code: FinOpsReasonCode
    recommended_tier: ModelTier
    workflow_id: str
    step_key: str
    projected_tokens: int
    projected_cost_usd: float
    remaining_tokens: int
    remaining_cost_usd: float
    frontier_share: float
    detail: str


@dataclass(frozen=True)
class WorkflowCostLedger:
    """Observed unit-economics ledger for a governed multi-agent workflow."""

    workflow_id: str
    total_tokens: int
    total_cost_usd: float
    frontier_cost_usd: float
    compact_cost_usd: float
    standard_cost_usd: float
    retry_cost_usd: float
    tool_calls: int
    completed_tasks: int
    cost_per_completed_task_usd: float
    frontier_share: float
    retry_waste_ratio: float
    admitted_steps: int
    blocked_steps: int
    downgraded_steps: int


@dataclass
class _WorkflowState:
    policy: FinOpsBudgetPolicy
    agent_depth: dict[str, int] = field(default_factory=dict)
    children: dict[str, set[str]] = field(default_factory=dict)
    step_retries: dict[str, int] = field(default_factory=dict)
    total_tokens: int = 0
    total_cost_usd: float = 0.0
    frontier_cost_usd: float = 0.0
    compact_cost_usd: float = 0.0
    standard_cost_usd: float = 0.0
    retry_cost_usd: float = 0.0
    tool_calls: int = 0
    completed_tasks: int = 0
    admitted_steps: int = 0
    blocked_steps: int = 0
    downgraded_steps: int = 0


class MultiAgentFinOpsGovernor:
    """Pre-execution admission control and cost reconciliation for agentic swarms."""

    def __init__(self) -> None:
        self._workflows: dict[str, _WorkflowState] = {}

    def register_workflow(self, policy: FinOpsBudgetPolicy) -> None:
        self._workflows[policy.workflow_id] = _WorkflowState(policy=policy)

    def admit_step(
        self,
        workflow_id: str,
        *,
        agent_id: str,
        parent_agent_id: str | None = None,
        step_key: str,
        model_tier: ModelTier,
        est_input_tokens: int,
        est_output_tokens: int,
        est_cost_usd: float,
        is_retry: bool = False,
        is_tool_call: bool = False,
        auto_downgrade_frontier: bool = True,
    ) -> AdmissionDecision:
        if est_input_tokens < 0 or est_output_tokens < 0 or est_cost_usd < 0.0:
            raise ValueError("Estimated tokens and cost must be non-negative.")
        state = self._workflows.get(workflow_id)
        if state is None:
            return AdmissionDecision(
                allowed=False,
                reason_code="UNKNOWN_WORKFLOW",
                recommended_tier=model_tier,
                workflow_id=workflow_id,
                step_key=step_key,
                projected_tokens=est_input_tokens + est_output_tokens,
                projected_cost_usd=round(est_cost_usd, 6),
                remaining_tokens=0,
                remaining_cost_usd=0.0,
                frontier_share=0.0,
                detail=f"Workflow {workflow_id!r} is not registered.",
            )

        pol = state.policy
        est_tokens = est_input_tokens + est_output_tokens
        proj_tokens = state.total_tokens + est_tokens
        proj_cost = state.total_cost_usd + est_cost_usd
        rem_tokens = max(0, pol.max_total_tokens - state.total_tokens)
        rem_cost = max(0.0, pol.max_total_cost_usd - state.total_cost_usd)
        proj_frontier_cost = state.frontier_cost_usd + (
            est_cost_usd if model_tier == "frontier" else 0.0
        )
        proj_frontier_share = (proj_frontier_cost / proj_cost) if proj_cost > 0.0 else 0.0

        def _block(code: FinOpsReasonCode, detail: str) -> AdmissionDecision:
            state.blocked_steps += 1
            return AdmissionDecision(
                allowed=False,
                reason_code=code,
                recommended_tier=model_tier,
                workflow_id=workflow_id,
                step_key=step_key,
                projected_tokens=proj_tokens,
                projected_cost_usd=round(proj_cost, 6),
                remaining_tokens=rem_tokens,
                remaining_cost_usd=round(rem_cost, 6),
                frontier_share=round(proj_frontier_share, 4),
                detail=detail,
            )

        # Spawn depth and fan-out validation for newly observed agents.
        if agent_id not in state.agent_depth:
            if parent_agent_id is None:
                depth = 0
            else:
                parent_depth = state.agent_depth.get(parent_agent_id, 0)
                depth = parent_depth + 1
                parent_children = state.children.setdefault(parent_agent_id, set())
                if len(parent_children) >= pol.max_children_per_parent:
                    return _block(
                        "FANOUT_CAP_EXCEEDED",
                        f"Parent {parent_agent_id!r} exceeded max_children_per_parent ({pol.max_children_per_parent}).",
                    )
            if depth > pol.max_spawn_depth:
                return _block(
                    "SPAWN_DEPTH_EXCEEDED",
                    f"Agent {agent_id!r} spawn depth {depth} exceeds cap {pol.max_spawn_depth}.",
                )

        if is_retry and state.step_retries.get(step_key, 0) >= pol.max_retries_per_step:
            return _block(
                "RETRY_LIMIT_EXCEEDED",
                f"Step {step_key!r} exceeded max_retries_per_step ({pol.max_retries_per_step}).",
            )
        if is_tool_call and state.tool_calls + 1 > pol.max_tool_calls:
            return _block(
                "TOOL_CALL_CAP_EXCEEDED",
                f"Workflow {workflow_id!r} exceeded max_tool_calls ({pol.max_tool_calls}).",
            )
        if proj_tokens > pol.max_total_tokens:
            return _block(
                "TOKEN_BUDGET_EXCEEDED",
                f"Projected tokens {proj_tokens} exceed budget {pol.max_total_tokens}.",
            )
        if proj_cost > pol.max_total_cost_usd + 1e-9:
            return _block(
                "COST_BUDGET_EXCEEDED",
                f"Projected cost ${proj_cost:.4f} exceeds budget ${pol.max_total_cost_usd:.4f}.",
            )

        # Register agent hierarchy only after hard admission checks pass.
        if agent_id not in state.agent_depth:
            if parent_agent_id is None:
                state.agent_depth[agent_id] = 0
            else:
                state.agent_depth[agent_id] = state.agent_depth.get(parent_agent_id, 0) + 1
                state.children.setdefault(parent_agent_id, set()).add(agent_id)

        utilization = proj_cost / pol.max_total_cost_usd
        if (
            model_tier == "frontier"
            and utilization >= pol.soft_downgrade_ratio
            and proj_frontier_share > pol.frontier_cost_ratio_cap + 1e-9
        ):
            if auto_downgrade_frontier:
                state.downgraded_steps += 1
                state.admitted_steps += 1
                return AdmissionDecision(
                    allowed=True,
                    reason_code="ROUTE_TO_COMPACT_TIER",
                    recommended_tier="compact",
                    workflow_id=workflow_id,
                    step_key=step_key,
                    projected_tokens=proj_tokens,
                    projected_cost_usd=round(proj_cost, 6),
                    remaining_tokens=rem_tokens,
                    remaining_cost_usd=round(rem_cost, 6),
                    frontier_share=round(proj_frontier_share, 4),
                    detail="Frontier spend share exceeds cap; route step to compact tier.",
                )
            return _block(
                "FRONTIER_RATIO_CAP_EXCEEDED",
                f"Projected frontier share {proj_frontier_share:.2f} exceeds cap {pol.frontier_cost_ratio_cap:.2f}.",
            )

        state.admitted_steps += 1
        return AdmissionDecision(
            allowed=True,
            reason_code="ADMIT",
            recommended_tier=model_tier,
            workflow_id=workflow_id,
            step_key=step_key,
            projected_tokens=proj_tokens,
            projected_cost_usd=round(proj_cost, 6),
            remaining_tokens=rem_tokens,
            remaining_cost_usd=round(rem_cost, 6),
            frontier_share=round(proj_frontier_share, 4),
            detail="Step admitted within workflow budget and fan-out caps.",
        )

    def reconcile_step(
        self,
        workflow_id: str,
        *,
        step_key: str,
        model_tier: ModelTier,
        actual_tokens: int,
        actual_cost_usd: float,
        is_retry: bool = False,
        is_tool_call: bool = False,
        task_completed: bool = False,
    ) -> WorkflowCostLedger:
        state = self._workflows.get(workflow_id)
        if state is None:
            raise ValueError(f"Unknown workflow: {workflow_id!r}")
        if actual_tokens < 0 or actual_cost_usd < 0.0:
            raise ValueError("Actual tokens and cost must be non-negative.")
        state.total_tokens += actual_tokens
        state.total_cost_usd += actual_cost_usd
        if model_tier == "frontier":
            state.frontier_cost_usd += actual_cost_usd
        elif model_tier == "compact":
            state.compact_cost_usd += actual_cost_usd
        else:
            state.standard_cost_usd += actual_cost_usd
        if is_retry:
            state.retry_cost_usd += actual_cost_usd
            state.step_retries[step_key] = state.step_retries.get(step_key, 0) + 1
        if is_tool_call:
            state.tool_calls += 1
        if task_completed:
            state.completed_tasks += 1
        return self.snapshot(workflow_id)

    def snapshot(self, workflow_id: str) -> WorkflowCostLedger:
        state = self._workflows.get(workflow_id)
        if state is None:
            raise ValueError(f"Unknown workflow: {workflow_id!r}")
        cost_per_task = (
            state.total_cost_usd / state.completed_tasks
            if state.completed_tasks > 0
            else state.total_cost_usd
        )
        frontier_share = (
            state.frontier_cost_usd / state.total_cost_usd if state.total_cost_usd > 0.0 else 0.0
        )
        retry_waste = (
            state.retry_cost_usd / state.total_cost_usd if state.total_cost_usd > 0.0 else 0.0
        )
        return WorkflowCostLedger(
            workflow_id=workflow_id,
            total_tokens=state.total_tokens,
            total_cost_usd=round(state.total_cost_usd, 6),
            frontier_cost_usd=round(state.frontier_cost_usd, 6),
            compact_cost_usd=round(state.compact_cost_usd, 6),
            standard_cost_usd=round(state.standard_cost_usd, 6),
            retry_cost_usd=round(state.retry_cost_usd, 6),
            tool_calls=state.tool_calls,
            completed_tasks=state.completed_tasks,
            cost_per_completed_task_usd=round(cost_per_task, 6),
            frontier_share=round(frontier_share, 4),
            retry_waste_ratio=round(retry_waste, 4),
            admitted_steps=state.admitted_steps,
            blocked_steps=state.blocked_steps,
            downgraded_steps=state.downgraded_steps,
        )
