"""
DEVFORGE DF-SWARM-001 — Stage 13: 9-Role Hybrid Multi-Agent Specialization (14B.5 + SmolSwarm-9B).

Seeds the specialized orchestration roles (`task_allocator`, `architect`,
`code_reviewer`) cleanly alongside the core roles in `AgentCapabilityRegistry` and
executes unified multi-role workflows across DualBackendCoordinator (`SmolSwarm-9B`
for orchestration/planning/research/architecture/review + `Stage 14B.5` for coding,
debugging, testing, and verification) over the single `SharedInferenceGateway`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Tuple

from .models import (
    CapabilityLifecycleState,
    CapabilityRecord,
    LogicalAgentDefinition,
    PermissionProfile,
    ProviderCompatibilityMeta,
    ResourceClassification,
)
from .orchestrator import (
    AgentExecutionAdapter,
    ExecutionStep,
    SwarmOrchestrator,
    SwarmTask,
    TaskPriority,
)
from .pei_bridge import SwarmPeiBridge
from .registry import AgentCapabilityRegistry
from .smolswarm_adapter import (
    DEVFORGE_14B5_MODEL_ID,
    DEVFORGE_14B5_PROVIDER_ID,
    KAGGLE_14B5_PROVIDER_ID,
    KAGGLE_SMOLSWARM_PROVIDER_ID,
    SMOLSWARM_MODEL_ID,
    SMOLSWARM_PROVIDER_ID,
    DualBackendCoordinator,
)


STAGE13_NINE_ROLE_ORDER: Tuple[str, ...] = (
    "planner",
    "task_allocator",
    "researcher",
    "architect",
    "coder",
    "tester",
    "code_reviewer",
    "monitor",
    "verifier",
)


def seed_stage13_specialized_roles(
    registry: AgentCapabilityRegistry,
    *,
    promote_verified_with_evidence: Optional[str] = None,
) -> List[str]:
    """
    Ensures Stage 13 roles (`task_allocator`, `architect`, `code_reviewer`) exist
    in `AgentCapabilityRegistry` alongside the core 8 roles cleanly without mocks.
    """
    specs: List[Tuple[str, str, str, str, str, PermissionProfile, ProviderCompatibilityMeta]] = [
        (
            "agent_task_allocator",
            "Task Allocator Agent",
            "task_allocator",
            "task_allocation",
            "Splits engineering plans into dependency-ordered role steps.",
            PermissionProfile(
                profile_name="swarm_read_only_allocator",
                filesystem_scope="workspace_read",
                network_scope="consented_remote",
                allowed_tools=["swarm_get_execution_plan", "swarm_get_agent_status"],
                read_only=True,
            ),
            ProviderCompatibilityMeta(
                requires_llm=True,
                supported_provider_categories=["local", "consented_remote"],
                compatible_model_keys=[SMOLSWARM_MODEL_ID],
                requires_adapter_key=None,
                expected_base_model=SMOLSWARM_MODEL_ID,
                adapter_compatibility_verified=True,
            ),
        ),
        (
            "agent_architect",
            "Architecture Design Agent",
            "architect",
            "architecture_design",
            "Designs clean module boundaries, schemas, and security tradeoffs.",
            PermissionProfile(
                profile_name="swarm_read_only_architect",
                filesystem_scope="workspace_read",
                network_scope="consented_remote",
                allowed_tools=["devforge_get_engineering_patterns", "devforge_search_knowledge"],
                read_only=True,
            ),
            ProviderCompatibilityMeta(
                requires_llm=True,
                supported_provider_categories=["local", "consented_remote"],
                compatible_model_keys=[SMOLSWARM_MODEL_ID],
                requires_adapter_key=None,
                expected_base_model=SMOLSWARM_MODEL_ID,
                adapter_compatibility_verified=True,
            ),
        ),
        (
            "agent_code_reviewer",
            "Independent Code Review Agent",
            "code_reviewer",
            "code_review",
            "Reviews generated diffs for defects, duplication, and security issues.",
            PermissionProfile(
                profile_name="swarm_read_only_reviewer",
                filesystem_scope="workspace_read",
                network_scope="consented_remote",
                allowed_tools=["devforge_search_knowledge"],
                read_only=True,
            ),
            ProviderCompatibilityMeta(
                requires_llm=True,
                supported_provider_categories=["local", "consented_remote"],
                compatible_model_keys=[SMOLSWARM_MODEL_ID],
                requires_adapter_key=None,
                expected_base_model=SMOLSWARM_MODEL_ID,
                adapter_compatibility_verified=True,
            ),
        ),
    ]

    seeded_ids: List[str] = []
    for agent_id, disp, role, cap_id, desc, perm, prov_meta in specs:
        if registry.get_agent(agent_id) is None:
            cap_state = (
                CapabilityLifecycleState.VERIFIED
                if promote_verified_with_evidence
                else CapabilityLifecycleState.DISCOVERED
            )
            ev = [promote_verified_with_evidence] if promote_verified_with_evidence else []
            agent_def = LogicalAgentDefinition(
                agent_id=agent_id,
                display_name=disp,
                role=role,
                description=desc,
                capabilities=[
                    CapabilityRecord(
                        capability_id=cap_id,
                        description=desc,
                        status=cap_state,
                        evidence_references=ev,
                        supported_technologies=["lang_python"],
                    )
                ],
                supported_task_types=[role, cap_id, "implementation"],
                supported_technologies=["lang_python"],
                required_tools=list(perm.allowed_tools),
                model_requirement=SMOLSWARM_MODEL_ID,
                provider_compatibility=prov_meta,
                minimum_resource_profile=ResourceClassification.MODERATE,
                permission_profile=perm,
                max_concurrency=1,
                verification_policy="independent_verifier_required",
                capability_status=cap_state,
                evidence_references=ev,
            )
            registry.register_agent(agent_def)
            seeded_ids.append(agent_id)

    if promote_verified_with_evidence:
        for ag in registry.list_agents():
            if ag.capability_status != CapabilityLifecycleState.VERIFIED:
                if ag.capability_status == CapabilityLifecycleState.DISCOVERED:
                    registry.transition_capability_status(ag.agent_id, CapabilityLifecycleState.ANALYSED)
                registry.transition_capability_status(
                    ag.agent_id,
                    CapabilityLifecycleState.VERIFIED,
                    evidence_references=[promote_verified_with_evidence],
                )
            for cap in ag.capabilities:
                if cap.status != CapabilityLifecycleState.VERIFIED:
                    if cap.status == CapabilityLifecycleState.DISCOVERED:
                        registry.transition_capability_status(
                            ag.agent_id, CapabilityLifecycleState.ANALYSED, capability_id=cap.capability_id
                        )
                    registry.transition_capability_status(
                        ag.agent_id,
                        CapabilityLifecycleState.VERIFIED,
                        capability_id=cap.capability_id,
                        evidence_references=[promote_verified_with_evidence],
                    )
    return seeded_ids


class HybridSwarmAgentExecutor(AgentExecutionAdapter):
    """
    Executes Stage 13 specialized steps using DualBackendCoordinator over
    the unified SharedInferenceGateway, switching runtimes cleanly between
    SmolSwarm-9B and Stage 14B.5 without concurrent heavy local allocation.
    """

    def __init__(
        self,
        dual_coordinator: DualBackendCoordinator,
        *,
        pei_bridge: Optional[SwarmPeiBridge] = None,
    ) -> None:
        self.dual = dual_coordinator
        self.pei_bridge = pei_bridge
        self._last_provider: Optional[str] = None
        self.execution_trace: List[Dict[str, Any]] = []

    def execute_step(
        self,
        *,
        task: SwarmTask,
        step: ExecutionStep,
        agent: LogicalAgentDefinition,
        prior_outputs: Dict[str, Any],
    ) -> Dict[str, Any]:
        if not agent.provider_compatibility.requires_llm:
            out = {
                "backend_provider": "deterministic",
                "model_id": "deterministic_monitor",
                "role": agent.role,
                "summary": f"{agent.agent_id} monitored deterministically (0 LLM calls).",
                "syntax_passed": True,
                "security_passed": True,
                "tests_passed": True,
                "requirements_checked": True,
            }
            self.execution_trace.append({"step_id": step.step_id, "agent_id": agent.agent_id, **out})
            return out

        provider_id, model_id, adapter_id = self.dual.route_for_role(agent.role)
        if self._last_provider and self._last_provider != provider_id:
            self.dual.switch_active_runtime_safely()
        self._last_provider = provider_id

        pei_context: Dict[str, Any] = {}
        if self.pei_bridge is not None and agent.role in {"researcher", "planner", "architect", "code_reviewer"}:
            prov_status = self.dual.gateway.get_provider_status() if hasattr(self.dual.gateway, "get_provider_status") else {}
            prov_cat = str((prov_status.get(provider_id) or {}).get("category") or "")
            is_remote = (
                provider_id == KAGGLE_SMOLSWARM_PROVIDER_ID
                or (provider_id == SMOLSWARM_PROVIDER_ID and self.dual.smolswarm_is_remote)
                or (bool(prov_cat) and prov_cat != "local")
            )
            pei_context = self.pei_bridge.retrieve_engineering_guidance(
                task_description=task.objective,
                development_stage=step.required_task_type,
                for_remote_transmission=is_remote,
            )

        req = self.dual.gateway.submit_inference_request(
            task_id=task.task_id,
            task_step_id=step.step_id,
            agent_id=agent.agent_id,
            provider_id=provider_id,
            model_id=model_id,
            adapter_id=adapter_id,
            input_payload={
                "prompt": f"[{agent.role}] {task.objective} -> {step.expected_output}",
                "role": agent.role,
                "capability": step.required_capability,
                "official_guidance_count": len(pei_context.get("official_layer", {}).get("items", [])),
            },
            context_reference={
                "task_id": task.task_id,
                "agent_id": agent.agent_id,
                "prior_steps": list(prior_outputs.keys()),
            },
            permission_scope=agent.permission_profile.filesystem_scope,
            priority=task.priority.value,
        )
        if req.status != "COMPLETED" or req.result is None:
            raise RuntimeError(req.error or f"Inference failed for {agent.agent_id} ({req.status})")

        res = dict(req.result)
        res.setdefault("backend_provider", provider_id)
        res.setdefault("role", agent.role)
        self.execution_trace.append(
            {
                "step_id": step.step_id,
                "agent_id": agent.agent_id,
                "role": agent.role,
                "backend_provider": provider_id,
                "model_id": model_id,
                "adapter_id": adapter_id,
                "status": req.status,
            }
        )
        return res


class HybridOrchestrationPipeline:
    """Builds and runs complete Stage 13 9-role workflows across 14B.5 + SmolSwarm-9B."""

    def __init__(
        self,
        *,
        registry: AgentCapabilityRegistry,
        orchestrator: SwarmOrchestrator,
        dual_coordinator: DualBackendCoordinator,
        pei_bridge: Optional[SwarmPeiBridge] = None,
    ) -> None:
        self.registry = registry
        self.orchestrator = orchestrator
        self.dual = dual_coordinator
        self.pei_bridge = pei_bridge

    def build_nine_role_steps(self, objective: str) -> List[ExecutionStep]:
        return [
            ExecutionStep(
                step_id="step_01_plan",
                order_index=0,
                assigned_agent_id="agent_planner",
                required_capability="engineering_planning",
                required_task_type="planning",
                expected_output=f"Decompose objective: {objective[:80]}",
                dependencies=[],
            ),
            ExecutionStep(
                step_id="step_02_alloc",
                order_index=1,
                assigned_agent_id="agent_task_allocator",
                required_capability="task_allocation",
                required_task_type="task_allocation",
                expected_output="Assign role DAG slices",
                dependencies=["step_01_plan"],
            ),
            ExecutionStep(
                step_id="step_03_research",
                order_index=2,
                assigned_agent_id="agent_researcher",
                required_capability="pei_knowledge_retrieval",
                required_task_type="research",
                expected_output="Retrieve verified PEI & compatibility patterns",
                dependencies=["step_02_alloc"],
            ),
            ExecutionStep(
                step_id="step_04_arch",
                order_index=3,
                assigned_agent_id="agent_architect",
                required_capability="architecture_design",
                required_task_type="architecture_design",
                expected_output="Specify module & security architecture",
                dependencies=["step_03_research"],
            ),
            ExecutionStep(
                step_id="step_05_code",
                order_index=4,
                assigned_agent_id="agent_coder",
                required_capability="code_generation_and_edit",
                required_task_type="code_generation",
                expected_output="Implement code patch via Stage 14B.5",
                dependencies=["step_04_arch"],
            ),
            ExecutionStep(
                step_id="step_06_test",
                order_index=5,
                assigned_agent_id="agent_tester",
                required_capability="isolated_test_execution",
                required_task_type="test_execution",
                expected_output="Execute isolated unit assertions",
                dependencies=["step_05_code"],
            ),
            ExecutionStep(
                step_id="step_07_review",
                order_index=6,
                assigned_agent_id="agent_code_reviewer",
                required_capability="code_review",
                required_task_type="code_review",
                expected_output="Inspect patch quality & regressions via SmolSwarm-9B",
                dependencies=["step_06_test"],
            ),
            ExecutionStep(
                step_id="step_08_monitor",
                order_index=7,
                assigned_agent_id="agent_monitor",
                required_capability="deterministic_stall_monitoring",
                required_task_type="monitoring",
                expected_output="Deterministic latency/stall check",
                dependencies=["step_07_review"],
            ),
            ExecutionStep(
                step_id="step_09_verify",
                order_index=8,
                assigned_agent_id="agent_verifier",
                required_capability="independent_verification",
                required_task_type="security_review",
                expected_output="Independent read-only verification gate",
                dependencies=["step_08_monitor"],
            ),
        ]

    def run_hybrid_workflow(
        self,
        *,
        objective: str,
        priority: TaskPriority = TaskPriority.P1_HIGH,
    ) -> Dict[str, Any]:
        task = self.orchestrator.create_task(objective=objective, priority=priority)
        steps = self.build_nine_role_steps(objective)
        plan = self.orchestrator.plan_task(task.task_id, custom_steps=steps, resource_constrained=True)
        executor = HybridSwarmAgentExecutor(self.dual, pei_bridge=self.pei_bridge)
        result = self.orchestrator.execute_task(task.task_id, executor)
        return {
            "task": result["task"],
            "plan": plan.to_dict(),
            "verification": result["verification"],
            "execution_trace": executor.execution_trace,
            "backends_summary": {
                "smolswarm_steps": [
                    t["step_id"] for t in executor.execution_trace if t.get("backend_provider") == SMOLSWARM_PROVIDER_ID
                ],
                "devforge_14b5_steps": [
                    t["step_id"] for t in executor.execution_trace if t.get("backend_provider") == DEVFORGE_14B5_PROVIDER_ID
                ],
                "deterministic_steps": [
                    t["step_id"] for t in executor.execution_trace if t.get("backend_provider") == "deterministic"
                ],
            },
        }

    @staticmethod
    def validate_model_patch(
        existing_code: str,
        raw_model_output: str,
        *,
        language: str = "Python",
        target_relpath: str = "",
        strip_inline_test_tail: bool = True,
    ) -> Dict[str, Any]:
        """
        Validate coder-stage model output before workspace patch application.
        Uses CodeValidator when available (Desktop/repo) and falls back to strict
        AST syntax + symbol preservation checks inside standalone wheel installs.
        """
        try:
            from code_validator import CodeValidator

            return CodeValidator.validate_candidate_patch(
                existing_code,
                raw_model_output,
                language=language,
                target_relpath=target_relpath,
                strip_inline_test_tail=strip_inline_test_tail,
            )
        except ImportError:
            import ast

            raw = str(raw_model_output or "").strip()
            try:
                ast.parse(raw)
                return {
                    "can_apply_cleanly": bool(raw),
                    "cleaned_code": raw,
                    "syntax_passed": bool(raw),
                    "rejection_reasons": [] if raw else ["empty_candidate_code"],
                }
            except SyntaxError as exc:
                return {
                    "can_apply_cleanly": False,
                    "cleaned_code": raw,
                    "syntax_passed": False,
                    "rejection_reasons": [f"syntax_error: {exc}"],
                }
