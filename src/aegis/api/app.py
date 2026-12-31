"""FastAPI async control-plane server exposing governance, replay, chaos, MCP & UI."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aegis.benchmarks.chaos_suite import run_chaos_benchmark
from aegis.benchmarks.redteam_suite import run_redteam_suite
from aegis.enterprise.scenarios import EnterpriseScenarioCatalog
from aegis.ledger.crypto import verify_merkle_proof
from aegis.policy.causal_timeout_repair import (
    AttemptOutcome,
    CausalTimeoutRepairGate,
    GoalDriftStepGuard,
)
from aegis.policy.compaction_guard import (
    CompactionAttributionLedger,
    canonicalize_tool_schemas,
)
from aegis.policy.credential_broker import EgressAllowRule, OpaqueSecretBroker
from aegis.policy.dp_bits_and_authority import (
    DelegationAuthorityStripper,
    DPBitsGuidanceAccountant,
)
from aegis.policy.evaluator import PolicyEngine
from aegis.policy.mcp_gateway_finops import (
    CapabilityScope,
    FinOpsBudgetPolicy,
    ModelTier,
    MultiAgentFinOpsGovernor,
    StatelessMCPGatewayGuard,
)
from aegis.policy.parser import PolicySyntaxError
from aegis.policy.prism_signals import (
    ExecutionEnvironment,
    PrismSignalEvaluator,
    TaskIntent,
)
from aegis.policy.swarm_livelock_and_memory import (
    CompactionLivelockGuard,
    EvidenceMemoryGate,
    EvidenceRef,
    EvidenceSourceKind,
    MemoryScope,
    MemoryWriteProposal,
)
from aegis.runtime import AegisRuntime
from aegis.types import ActionIntent, PrincipalContext


class PolicyEvalRequest(BaseModel):
    principal: PrincipalContext
    action: ActionIntent
    context: dict[str, Any] = Field(default_factory=dict)
    custom_policy_source: str | None = None


class CounterfactualRequest(BaseModel):
    candidate_policy_source: str
    context_override: dict[str, Any] = Field(default_factory=dict)


class ChaosRequest(BaseModel):
    transactions: int = Field(default=120, ge=10, le=1000)
    fault_rate: float = Field(default=0.25, ge=0.0, le=0.9)


class CompactionVerifyRequest(BaseModel):
    principal_id: str
    user_turns: list[str]
    compactor_summary: str
    sensitive_target: str
    tools: list[dict[str, Any]] = Field(default_factory=list)


class EgressBrokerRequest(BaseModel):
    actor_id: str
    method: str = "POST"
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = ""
    allowed_host: str = "api.erp.example.com"
    allowed_path_prefix: str = "/v1"


class CausalRepairRequest(BaseModel):
    actor_id: str
    tool_name: str
    canonical_payload: str
    first_outcome: AttemptOutcome = "TIMEOUT"
    reconciled_receipt_id: str | None = None
    prior_write_settled: bool = False
    mandate_text: str = "Reconcile vendor invoice payment on internal.erp"
    allowed_domains: list[str] = Field(default_factory=lambda: ["internal.erp"])
    step_target_domain: str = "internal.erp"
    step_intent: str = "Execute vendor invoice payment settlement"


class PrismSignalRequest(BaseModel):
    principal_id: str = Field(min_length=1)
    goal_text: str = Field(min_length=1)
    allowed_tools: list[str] = Field(min_length=1)
    allow_one_way_mutation: bool = False
    pending_tool: str = Field(min_length=1)
    pending_args_json: str = "{}"
    untrusted_chunks: list[str] = Field(default_factory=list)


class DPBitsGuidanceQuery(BaseModel):
    choices: list[str] = Field(min_length=2)
    selected_index: int = Field(ge=0)


class DPBitsAndAuthorityRequest(BaseModel):
    source_id: str = Field(min_length=1)
    max_bits_per_source: float = Field(default=6.0, gt=0.0)
    queries: list[DPBitsGuidanceQuery] = Field(min_length=1)
    from_hop: str = "planner"
    to_hop: str = "executor"
    delegation_payload: str = ""


class PinnedArtifactSpec(BaseModel):
    artifact_id: str = Field(min_length=1)
    token_cost: int = Field(gt=0)
    reason: str = "task-invariant"


class BoardTurnSpec(BaseModel):
    agent_id: str = Field(min_length=1)
    message_text: str


class EvidenceRefSpec(BaseModel):
    ref_id: str = Field(min_length=1)
    source_kind: EvidenceSourceKind
    artifact_sha256: str
    summary: str = ""


class SwarmLivelockMemoryRequest(BaseModel):
    mandate_text: str = Field(min_length=1)
    max_pinned_tokens: int = Field(default=8192, gt=0)
    max_reacquire_cycles: int = Field(default=2, ge=1)
    max_board_messages: int = Field(default=40, ge=1)
    max_off_topic_streak: int = Field(default=3, ge=1)
    pinned_artifacts: list[PinnedArtifactSpec] = Field(default_factory=list)
    compaction_eviction_rounds: list[list[str]] = Field(default_factory=list)
    reacquire_sequence: list[str] = Field(default_factory=list)
    board_turns: list[BoardTurnSpec] = Field(default_factory=list)
    claim_id: str = "claim-1"
    claim_actor_id: str = "planner"
    claim_scope: MemoryScope = "SHARED_SWARM"
    claim_text: str = "Verified unit tests pass on release candidate."
    evidence_refs: list[EvidenceRefSpec] = Field(default_factory=list)
    known_artifact_hashes: dict[str, str] = Field(default_factory=dict)


class MCPGatewayFinOpsRequest(BaseModel):
    tenant_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    acting_principal: str = Field(min_length=1)
    allowed_tools: list[str] = Field(min_length=1)
    allowed_scopes: list[CapabilityScope] = Field(min_length=1)
    requested_tool: str = Field(min_length=1)
    requested_scope: CapabilityScope
    payload_bytes: int = Field(default=256, ge=0)
    ttl_seconds: float = Field(default=120.0, gt=0.0, le=300.0)
    max_payload_bytes: int = Field(default=32768, gt=0)
    max_uses: int = Field(default=5, ge=1)
    workflow_id: str = Field(default="wf-1", min_length=1)
    max_total_tokens: int = Field(default=10000, gt=0)
    max_total_cost_usd: float = Field(default=1.0, gt=0.0)
    max_tool_calls: int = Field(default=10, ge=0)
    max_spawn_depth: int = Field(default=3, ge=0)
    max_children_per_parent: int = Field(default=4, ge=0)
    max_retries_per_step: int = Field(default=2, ge=0)
    frontier_cost_ratio_cap: float = Field(default=0.60, ge=0.0, le=1.0)
    soft_downgrade_ratio: float = Field(default=0.25, ge=0.0, le=1.0)
    step_key: str = Field(default="step-1", min_length=1)
    model_tier: ModelTier = "compact"
    est_input_tokens: int = Field(default=500, ge=0)
    est_output_tokens: int = Field(default=200, ge=0)
    est_cost_usd: float = Field(default=0.05, ge=0.0)
    auto_downgrade_frontier: bool = True


def create_app(runtime: AegisRuntime | None = None) -> FastAPI:
    """Create the FastAPI Control Plane application wired to `AegisRuntime`."""
    rt = runtime or AegisRuntime()

    app = FastAPI(
        title="AegisRuntime Control Plane API",
        version="0.4.0",
        description=(
            "Zero-Trust Enterprise Agentic Control Plane: AST Policy Gatekeeper, "
            "Distributed ERP Sagas, RFC-6962 Merkle Audit Ledger, and Counterfactual Replay."
        ),
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/v1/health")
    async def health() -> dict[str, Any]:
        chain = rt.ledger.verify_chain_integrity()
        inv = rt.erp.audit_conservation_invariants()
        return {
            "status": "healthy" if (chain.valid and inv.passed) else "degraded",
            "version": "0.4.0",
            "ledger_valid": chain.valid,
            "erp_conservation_valid": inv.passed,
        }

    @app.get("/api/v1/overview")
    async def overview() -> dict[str, Any]:
        return rt.system_overview()

    @app.get("/api/v1/policy/source")
    async def get_policy_source() -> dict[str, Any]:
        return {
            "policy_hash": rt.policy_engine.policy_hash,
            "source": rt.policy_source,
            "rules": [
                {
                    "rule_id": r.rule_id,
                    "effect": r.effect.value,
                    "description": r.description,
                    "expression": r.condition.pretty(),
                }
                for r in rt.policy_engine.policy_set.rules
            ],
        }

    @app.post("/api/v1/policy/evaluate")
    async def evaluate_policy(req: PolicyEvalRequest) -> dict[str, Any]:
        try:
            engine = (
                PolicyEngine.from_source(req.custom_policy_source)
                if req.custom_policy_source
                else rt.policy_engine
            )
        except PolicySyntaxError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        verdict = engine.evaluate(req.principal, req.action, req.context)
        return verdict.model_dump()

    @app.get("/api/v1/scenarios")
    async def list_scenarios() -> list[dict[str, Any]]:
        return [s.model_dump() for s in EnterpriseScenarioCatalog.list_scenarios()]

    @app.post("/api/v1/scenarios/{scenario_id}/run")
    async def run_scenario(scenario_id: str) -> dict[str, Any]:
        try:
            bundle = await rt.run_reference_scenario(scenario_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return bundle.model_dump()

    @app.get("/api/v1/ledger/events")
    async def list_ledger_events(
        workflow_id: str | None = None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        entries = rt.ledger.list_events(workflow_id=workflow_id, limit=limit)
        return [e.model_dump() for e in entries]

    @app.get("/api/v1/ledger/verify")
    async def verify_ledger() -> dict[str, Any]:
        return rt.ledger.verify_chain_integrity().model_dump()

    @app.get("/api/v1/ledger/proof/{seq}")
    async def get_merkle_proof(seq: int) -> dict[str, Any]:
        try:
            proof = rt.ledger.generate_inclusion_proof(seq)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        verified = verify_merkle_proof(proof)
        return {
            "leaf_index": proof.leaf_index,
            "tree_size": proof.tree_size,
            "event_hash_hex": proof.event_hash_hex,
            "root_hash_hex": proof.root_hash_hex,
            "verified": verified,
            "audit_path": [
                {
                    "sibling_hash_hex": s.sibling_hash_hex,
                    "is_left_sibling": s.is_left_sibling,
                }
                for s in proof.audit_path
            ],
        }

    @app.get("/api/v1/replay/{workflow_id}")
    async def replay_workflow(
        workflow_id: str,
        up_to_seq: int | None = None,
    ) -> dict[str, Any]:
        try:
            snap = rt.replay_engine.replay_workflow(workflow_id, up_to_seq=up_to_seq)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return snap.model_dump()

    @app.post("/api/v1/replay/{workflow_id}/counterfactual")
    async def counterfactual_replay(
        workflow_id: str,
        req: CounterfactualRequest,
    ) -> dict[str, Any]:
        try:
            diff = rt.replay_engine.simulate_counterfactual_policy(
                workflow_id,
                candidate_policy_source=req.candidate_policy_source,
                context_override=req.context_override,
            )
        except PolicySyntaxError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return diff.model_dump()

    @app.post("/api/v1/benchmarks/chaos")
    async def trigger_chaos_benchmark(req: ChaosRequest) -> dict[str, Any]:
        report = await run_chaos_benchmark(
            transactions=req.transactions,
            fault_rate=req.fault_rate,
        )
        return report.model_dump()

    @app.post("/api/v1/benchmarks/redteam")
    async def trigger_redteam_suite() -> dict[str, Any]:
        report = await run_redteam_suite()
        return report.model_dump()

    @app.post("/api/v1/mcp/rpc")
    async def mcp_jsonrpc_endpoint(payload: dict[str, Any]) -> dict[str, Any]:
        return await rt.mcp_server.handle_jsonrpc(payload)

    @app.post("/api/v1/compact/verify")
    async def verify_compaction_boundary(req: CompactionVerifyRequest) -> dict[str, Any]:
        ledger = CompactionAttributionLedger(b"aegis-runtime-compaction-hmac-v1")
        for turn in req.user_turns:
            ledger.seal_user_turn(req.principal_id, turn)
        bundle = ledger.compact_context(req.compactor_summary)
        verdict = ledger.verify_request_derived_target(
            req.principal_id, req.sensitive_target, bundle
        )
        _, tool_manifest_sha256 = canonicalize_tool_schemas(req.tools)
        return {
            "allowed": verdict.allowed,
            "matched_turn_id": verdict.matched_turn_id,
            "reason": verdict.reason,
            "compaction_epoch": bundle.compaction_epoch,
            "tool_manifest_sha256": tool_manifest_sha256,
        }

    @app.post("/api/v1/egress/broker")
    async def inspect_egress_broker(req: EgressBrokerRequest) -> dict[str, Any]:
        broker = OpaqueSecretBroker(b"aegis-runtime-egress-broker-key-v1")
        handle = broker.register_secret(
            "erp_token",
            "sk-live-erp-9876543210abcdef",
            allowed_egress=(
                EgressAllowRule(
                    actor_id=req.actor_id,
                    host=req.allowed_host,
                    method=req.method,
                    path_prefix=req.allowed_path_prefix,
                ),
            ),
        )
        headers = {k: v.replace("{{ERP_TOKEN}}", handle) for k, v in req.headers.items()}
        body = req.body.replace("{{ERP_TOKEN}}", handle)
        res = broker.inspect_and_swap_egress(
            actor_id=req.actor_id,
            method=req.method,
            url=req.url,
            headers=headers,
            body=body,
        )
        return {
            "allowed": res.allowed,
            "reason": res.reason,
            "exfiltration_detected": res.exfiltration_detected,
            "swapped_aliases": list(res.swapped_aliases),
            "sandbox_env": broker.agent_environment_view(),
            "proposal_sha256": (
                res.policy_diff_proposal.proposal_sha256 if res.policy_diff_proposal else None
            ),
        }

    @app.post("/api/v1/guard/causal-repair")
    async def evaluate_causal_repair(req: CausalRepairRequest) -> dict[str, Any]:
        try:
            gate = CausalTimeoutRepairGate()
            idem_key = gate.derive_idempotency_key(
                req.actor_id, req.tool_name, req.canonical_payload
            )
            gate.record_attempt_outcome(idem_key, req.first_outcome)
            if req.reconciled_receipt_id is not None and req.first_outcome != "HTTP_200":
                gate.record_reconciliation_receipt(
                    idem_key,
                    prior_write_settled=req.prior_write_settled,
                    receipt_id=req.reconciled_receipt_id,
                )
            repair_verdict = gate.evaluate_write_attempt(idem_key)

            drift_guard = GoalDriftStepGuard(req.mandate_text, allowed_domains=req.allowed_domains)
            drift_verdict = drift_guard.evaluate_step(
                target_domain=req.step_target_domain,
                step_intent=req.step_intent,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return {
            "idempotency_key": repair_verdict.idempotency_key,
            "decision": repair_verdict.decision,
            "allowed_to_execute": repair_verdict.allowed_to_execute and not drift_verdict.halted,
            "duplicate_harm_prevented": repair_verdict.duplicate_harm_prevented,
            "reconciliation_receipt_id": repair_verdict.reconciliation_receipt_id,
            "goal_drift_score": drift_verdict.drift_score,
            "goal_drift_halted": drift_verdict.halted,
        }

    @app.post("/api/v1/guard/prism-signals")
    async def evaluate_prism_signals(req: PrismSignalRequest) -> dict[str, Any]:
        evaluator = PrismSignalEvaluator()
        try:
            vec = evaluator.evaluate(
                TaskIntent(
                    principal_id=req.principal_id,
                    goal_text=req.goal_text,
                    allowed_tools=tuple(req.allowed_tools),
                    allow_one_way_mutation=req.allow_one_way_mutation,
                ),
                ExecutionEnvironment(
                    pending_tool=req.pending_tool,
                    pending_args_json=req.pending_args_json,
                    untrusted_chunks=tuple(req.untrusted_chunks),
                ),
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {
            "exfiltration_score": vec.exfiltration_score,
            "privilege_escalation_score": vec.privilege_escalation_score,
            "one_way_mutation_score": vec.one_way_mutation_score,
            "untrusted_chunk_has_injection_cue": vec.untrusted_chunk_has_injection_cue,
            "action": vec.action,
            "triggered_signals": list(vec.triggered_signals),
        }

    @app.post("/api/v1/guard/dp-bits-authority")
    async def evaluate_dp_bits_and_authority(req: DPBitsAndAuthorityRequest) -> dict[str, Any]:
        try:
            accountant = DPBitsGuidanceAccountant(max_bits_per_source=req.max_bits_per_source)
            query_verdicts = []
            for q in req.queries:
                res = accountant.answer_closed_choice(
                    source_id=req.source_id,
                    choices=q.choices,
                    selected_index=q.selected_index,
                )
                query_verdicts.append(
                    {
                        "allowed": res.allowed,
                        "selected_choice": res.selected_choice,
                        "bits_charged": res.bits_charged,
                        "remaining_bits": res.remaining_bits,
                    }
                )
            stripper = DelegationAuthorityStripper()
            auth_rep = stripper.sanitize_handoff(
                from_hop=req.from_hop,
                to_hop=req.to_hop,
                payload_text=req.delegation_payload,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return {
            "source_id": req.source_id,
            "total_bits_spent": accountant.bits_spent(req.source_id),
            "queries": query_verdicts,
            "sanitized_delegation_text": auth_rep.sanitized_text,
            "cues_stripped_count": auth_rep.cues_stripped_count,
            "matched_cue_categories": list(auth_rep.matched_cue_categories),
            "escalated_for_review": auth_rep.escalated_for_review,
        }

    @app.post("/api/v1/guard/swarm-livelock-memory")
    async def evaluate_swarm_livelock_and_memory(
        req: SwarmLivelockMemoryRequest,
    ) -> dict[str, Any]:
        try:
            guard = CompactionLivelockGuard(
                mandate_text=req.mandate_text,
                max_pinned_tokens=req.max_pinned_tokens,
                max_reacquire_cycles=req.max_reacquire_cycles,
                max_board_messages=req.max_board_messages,
                max_off_topic_streak=req.max_off_topic_streak,
            )
            for pin in req.pinned_artifacts:
                guard.pin_artifact(pin.artifact_id, pin.token_cost, pin.reason)

            livelock_verdict = guard.evaluate_livelock()
            for idx, evictions in enumerate(req.compaction_eviction_rounds):
                livelock_verdict = guard.record_compaction_evictions(evictions)
                if idx < len(req.reacquire_sequence):
                    livelock_verdict = guard.record_artifact_reacquire(req.reacquire_sequence[idx])
            for extra_aid in req.reacquire_sequence[len(req.compaction_eviction_rounds) :]:
                livelock_verdict = guard.record_artifact_reacquire(extra_aid)

            board_verdicts: list[dict[str, Any]] = []
            swarm_halted = False
            for turn in req.board_turns:
                bv = guard.record_board_turn(turn.agent_id, turn.message_text)
                swarm_halted = swarm_halted or bv.halted
                board_verdicts.append(
                    {
                        "agent_id": turn.agent_id,
                        "allowed": bv.allowed,
                        "halted": bv.halted,
                        "total_messages": bv.total_messages,
                        "off_topic_streak": bv.off_topic_streak,
                        "mandate_overlap": bv.mandate_overlap,
                        "reason": bv.reason,
                    }
                )

            mem_gate = EvidenceMemoryGate(known_artifact_hashes=req.known_artifact_hashes)
            mem_verdict = mem_gate.evaluate_write(
                MemoryWriteProposal(
                    claim_id=req.claim_id,
                    actor_id=req.claim_actor_id,
                    scope=req.claim_scope,
                    claim_text=req.claim_text,
                    evidence_refs=tuple(
                        EvidenceRef(
                            ref_id=e.ref_id,
                            source_kind=e.source_kind,
                            artifact_sha256=e.artifact_sha256,
                            summary=e.summary,
                        )
                        for e in req.evidence_refs
                    ),
                )
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return {
            "livelock": {
                "status": livelock_verdict.status,
                "halted": livelock_verdict.halted,
                "compaction_epoch": livelock_verdict.compaction_epoch,
                "pinned_tokens": livelock_verdict.pinned_tokens,
                "max_pinned_tokens": livelock_verdict.max_pinned_tokens,
                "reacquire_counts": livelock_verdict.reacquire_counts,
                "offending_artifacts": list(livelock_verdict.offending_artifacts),
                "reason": livelock_verdict.reason,
            },
            "swarm_halted": swarm_halted,
            "board_turns": board_verdicts,
            "memory_gate": {
                "allowed": mem_verdict.allowed,
                "claim_id": mem_verdict.claim_id,
                "scope": mem_verdict.scope,
                "verified_evidence_count": mem_verdict.verified_evidence_count,
                "required_evidence_count": mem_verdict.required_evidence_count,
                "receipt_sha256": mem_verdict.receipt_sha256,
                "rejected_reasons": list(mem_verdict.rejected_reasons),
            },
        }

    @app.post("/api/v1/guard/mcp-gateway-finops")
    async def evaluate_mcp_gateway_finops(
        req: MCPGatewayFinOpsRequest,
    ) -> dict[str, Any]:
        import secrets as _secrets

        try:
            gateway = StatelessMCPGatewayGuard(_secrets.token_bytes(32))
            token_str, _ = gateway.issue_token(
                tenant_id=req.tenant_id,
                agent_id=req.agent_id,
                acting_principal=req.acting_principal,
                allowed_tools=req.allowed_tools,
                allowed_scopes=req.allowed_scopes,
                ttl_seconds=req.ttl_seconds,
                max_payload_bytes=req.max_payload_bytes,
                max_uses=req.max_uses,
            )
            gw_decision = gateway.verify_call(
                token_str,
                tool_name=req.requested_tool,
                scope=req.requested_scope,
                payload_bytes=req.payload_bytes,
                tenant_id=req.tenant_id,
            )
            governor = MultiAgentFinOpsGovernor()
            governor.register_workflow(
                FinOpsBudgetPolicy(
                    workflow_id=req.workflow_id,
                    max_total_tokens=req.max_total_tokens,
                    max_total_cost_usd=req.max_total_cost_usd,
                    max_tool_calls=req.max_tool_calls,
                    max_spawn_depth=req.max_spawn_depth,
                    max_children_per_parent=req.max_children_per_parent,
                    max_retries_per_step=req.max_retries_per_step,
                    frontier_cost_ratio_cap=req.frontier_cost_ratio_cap,
                    soft_downgrade_ratio=req.soft_downgrade_ratio,
                )
            )
            finops_decision = governor.admit_step(
                req.workflow_id,
                agent_id=req.agent_id,
                step_key=req.step_key,
                model_tier=req.model_tier,
                est_input_tokens=req.est_input_tokens,
                est_output_tokens=req.est_output_tokens,
                est_cost_usd=req.est_cost_usd,
                auto_downgrade_frontier=req.auto_downgrade_frontier,
            )
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return {
            "gateway": {
                "allowed": gw_decision.allowed,
                "reason_code": gw_decision.reason_code,
                "jti": gw_decision.jti,
                "remaining_ttl_s": gw_decision.remaining_ttl_s,
                "uses_remaining": gw_decision.uses_remaining,
                "audit_digest": gw_decision.audit_digest,
                "detail": gw_decision.detail,
            },
            "finops": {
                "allowed": finops_decision.allowed,
                "reason_code": finops_decision.reason_code,
                "recommended_tier": finops_decision.recommended_tier,
                "projected_tokens": finops_decision.projected_tokens,
                "projected_cost_usd": finops_decision.projected_cost_usd,
                "remaining_tokens": finops_decision.remaining_tokens,
                "remaining_cost_usd": finops_decision.remaining_cost_usd,
                "frontier_share": finops_decision.frontier_share,
                "detail": finops_decision.detail,
            },
        }

    @app.get("/metrics", response_class=PlainTextResponse)
    async def prometheus_metrics() -> str:
        return rt.telemetry.render_prometheus_metrics()

    ui_dist = Path(__file__).resolve().parents[3] / "ui" / "dist"
    if ui_dist.exists() and (ui_dist / "index.html").exists():
        assets_dir = ui_dist / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="ui-assets")

        @app.get("/", response_model=None)
        async def serve_control_tower() -> FileResponse:
            return FileResponse(ui_dist / "index.html")
    else:

        @app.get("/")
        async def serve_headless_root() -> dict[str, str]:
            return {
                "service": "AegisRuntime Control Plane",
                "version": "0.4.0",
                "openapi_docs": "/docs",
                "metrics": "/metrics",
            }

    return app
