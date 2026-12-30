"""
DEVFORGE DF-SWARM-001 / DF-SWARM-003 Stage 27B — Unified MCP & Desktop Swarm Dispatcher.

Exposes lazy-loaded Swarm task planning, 9-role agent registry inspection,
production provider registration (14B.5 Kaggle, SmolSwarm-9B Kaggle, local only
when RAM-feasible), shared-gateway execution, cancellation, and checkpoint resume
without eager ML imports, weight loading, or STDOUT pollution.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .lifecycle import (
    ComponentDescriptor,
    LazyComponentLoader,
    ManagedWorkerSupervisor,
)
from .models import SwarmValidationError
from .orchestrator import (
    AgentExecutionAdapter,
    SwarmOrchestrator,
    TaskLifecycleState,
    TaskPriority,
)
from .registry import AgentCapabilityRegistry
from .resource_governor import ResourceGovernor, ResourceProfile
from .smolswarm_adapter import (
    DEVFORGE_14B5_MODEL_ID,
    KAGGLE_14B5_PROVIDER_ID,
    KAGGLE_SMOLSWARM_PROVIDER_ID,
    DualBackendCoordinator,
    KaggleOnDemandHybridSession,
    SmolSwarmBackendAdapter,
    register_production_providers,
)
from .smolswarm_orchestration import HybridSwarmAgentExecutor, seed_stage13_specialized_roles


class SwarmMcpDispatcher:
    """
    Shared lazy-initialized coordinator backing both MCP Swarm tools and Desktop
    SwarmWorkspacePanel over one unified SwarmOrchestrator + SharedInferenceGateway.
    """

    def __init__(
        self,
        *,
        swarm_db_path: Optional[Path] = None,
        resource_profile: ResourceProfile = ResourceProfile.AUTO,
        resource_governor: Optional[ResourceGovernor] = None,
        kaggle_client_factory: Optional[Callable[[], Any]] = None,
        compute_manager: Optional[Any] = None,
        hydra_gateway: Optional[Any] = None,
    ) -> None:
        self._swarm_db_path = Path(swarm_db_path) if swarm_db_path is not None else None
        self._resource_profile = resource_profile
        self._injected_governor = resource_governor
        self._kaggle_client_factory = kaggle_client_factory
        self._compute_manager = compute_manager
        self._hydra_gateway = hydra_gateway

        self._lock = threading.RLock()
        self._registry: Optional[AgentCapabilityRegistry] = None
        self._orchestrator: Optional[SwarmOrchestrator] = None
        self._governor: Optional[ResourceGovernor] = None
        self._supervisor: Optional[ManagedWorkerSupervisor] = None
        self._consent_manager: Optional[Any] = None
        self._kaggle_session: Optional[KaggleOnDemandHybridSession] = None
        self._provider_reg_info: Dict[str, Any] = {}

    def _ensure_initialized(self) -> None:
        with self._lock:
            if self._orchestrator is not None:
                return
            from .consent import RemoteConsentManager

            self._registry = AgentCapabilityRegistry(db_path=self._swarm_db_path)
            # Idempotently seed the 3 Stage 13 roles without inflating unverified states
            seed_stage13_specialized_roles(self._registry)
            if self._consent_manager is None:
                self._consent_manager = RemoteConsentManager(self._registry.connection, self._registry._lock)
            self._orchestrator = SwarmOrchestrator(self._registry)
            self._governor = self._injected_governor or ResourceGovernor(profile=self._resource_profile)
            self._kaggle_session = KaggleOnDemandHybridSession(
                kaggle_client_factory=self._kaggle_client_factory,
                compute_manager=self._compute_manager,
            )

            loader = LazyComponentLoader()
            loader.register_component(
                ComponentDescriptor(
                    component_id="swarm_orchestrator",
                    display_name="DevForge Swarm Orchestrator",
                    kind="orchestrator",
                    estimated_ram_mb=12.0,
                    idle_timeout_seconds=600.0,
                    metadata={"control_plane": True, "locality": "local"},
                ),
                factory=lambda cfg: self._orchestrator,
            )
            loader.register_component(
                ComponentDescriptor(
                    component_id="shared_inference_gateway",
                    display_name="Shared Inference Gateway (Metadata Registered)",
                    kind="gateway",
                    estimated_ram_mb=32.0,
                    idle_timeout_seconds=300.0,
                    dependencies=("swarm_orchestrator",),
                    metadata={"control_plane": True, "locality": "local"},
                ),
                factory=self._lazy_create_gateway,
            )
            self._supervisor = ManagedWorkerSupervisor(
                loader,
                admission_hook=self._governor.as_lifecycle_admission_hook(),
            )
            self._supervisor.boot_metadata_only()

    def _lazy_create_gateway(self, _cfg: Dict[str, Any]) -> Any:
        from .inference_gateway import SharedInferenceGateway

        gw = SharedInferenceGateway(resource_governor=self._governor)
        if self._consent_manager is not None:
            gw.consent_checker = self._consent_manager.as_gateway_consent_checker()
        self._provider_reg_info = register_production_providers(
            gw,
            kaggle_session=self._kaggle_session,
            hydra_gateway=self._hydra_gateway,
        )
        return gw

    def set_consent_manager(self, manager: Any) -> None:
        with self._lock:
            self._consent_manager = manager

    def set_kaggle_client(self, client: Any) -> None:
        self._ensure_initialized()
        if self._kaggle_session is not None:
            self._kaggle_session.set_client(client)

    @property
    def consent_manager(self) -> Any:
        self._ensure_initialized()
        return self._consent_manager

    @property
    def registry(self) -> AgentCapabilityRegistry:
        self._ensure_initialized()
        assert self._registry is not None
        return self._registry

    @property
    def orchestrator(self) -> SwarmOrchestrator:
        self._ensure_initialized()
        assert self._orchestrator is not None
        return self._orchestrator

    @property
    def governor(self) -> ResourceGovernor:
        self._ensure_initialized()
        assert self._governor is not None
        return self._governor

    @property
    def supervisor(self) -> ManagedWorkerSupervisor:
        self._ensure_initialized()
        assert self._supervisor is not None
        return self._supervisor

    @property
    def gateway(self) -> Any:
        return self.supervisor.ensure_active("shared_inference_gateway")

    def close(self) -> None:
        with self._lock:
            if self._kaggle_session is not None:
                try:
                    self._kaggle_session.release_remote_resources(stop_session=False)
                except Exception:
                    pass
            if self._supervisor is not None:
                self._supervisor.shutdown_all(force=True)
            if self._registry is not None:
                self._registry.close()
            self._orchestrator = None
            self._registry = None
            self._supervisor = None

    def create_task(
        self,
        *,
        objective: str,
        description: str = "",
        priority: str = "P2_NORMAL",
        execution_mode: str = "ADAPTIVE",
        technology_ids: Optional[list] = None,
        auto_plan: bool = True,
        require_verified_capabilities: bool = True,
    ) -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._orchestrator is not None
        assert self._governor is not None
        prio = TaskPriority(priority.upper())
        task = self._orchestrator.create_task(
            objective=objective,
            description=description,
            priority=prio,
            technology_ids=technology_ids,
            execution_mode=execution_mode.upper(),
        )
        plan_payload = None
        if auto_plan:
            eff_profile = self._governor.resolve_effective_profile()
            constrained = eff_profile.value == "LOW_RESOURCE"
            plan = self._orchestrator.plan_task(
                task.task_id,
                require_verified_capabilities=require_verified_capabilities,
                resource_constrained=constrained,
            )
            plan_payload = plan.to_dict()
            reloaded = self._orchestrator.get_task(task.task_id)
            if reloaded is not None:
                task = reloaded
        return {
            "task": task.to_dict(),
            "plan": plan_payload,
            "lazy_runtime_note": "Created and planned via metadata-first SwarmOrchestrator without eager local model initialization.",
        }

    def _build_default_executor(self) -> AgentExecutionAdapter:
        gw = self.gateway
        assert self._kaggle_session is not None
        smol_adapter = SmolSwarmBackendAdapter(kaggle_client_factory=self._kaggle_session.ensure_client)
        dual = DualBackendCoordinator(
            gw,
            smolswarm_adapter=smol_adapter,
            smolswarm_is_remote=True,
            is_mock=False,
            smolswarm_provider_id=KAGGLE_SMOLSWARM_PROVIDER_ID,
            devforge_14b5_provider_id=KAGGLE_14B5_PROVIDER_ID,
            register_default_providers=False,
        )
        return HybridSwarmAgentExecutor(dual)

    def execute_task(
        self,
        *,
        task_id: str,
        user_approved_execution: bool = False,
        custom_executor: Optional[AgentExecutionAdapter] = None,
    ) -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._orchestrator is not None
        if not user_approved_execution:
            raise SwarmValidationError(
                "EXECUTION_APPROVAL_REQUIRED: Explicit user confirmation is required before executing a Swarm task."
            )
        executor = custom_executor or self._build_default_executor()
        try:
            res = self._orchestrator.execute_task(task_id, executor)
            res["provider_registry"] = self.get_provider_registry_status()
            return res
        except Exception as exc:
            msg = str(exc)
            if any(tok in msg.upper() for tok in ("SESSION_EXPIRED", "410", "KAGGLE_CLIENT_UNAVAILABLE")):
                self._orchestrator.mark_interrupted(task_id, reason=msg[:240])
            raise

    def resume_task(
        self,
        *,
        task_id: str,
        user_approved_execution: bool = False,
        custom_executor: Optional[AgentExecutionAdapter] = None,
    ) -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._orchestrator is not None
        if not user_approved_execution:
            raise SwarmValidationError(
                "EXECUTION_APPROVAL_REQUIRED: Explicit user confirmation is required to resume a Swarm task."
            )
        executor = custom_executor or self._build_default_executor()
        try:
            res = self._orchestrator.resume_task(task_id, executor)
            res["provider_registry"] = self.get_provider_registry_status()
            return res
        except Exception as exc:
            msg = str(exc)
            if any(tok in msg.upper() for tok in ("SESSION_EXPIRED", "410", "KAGGLE_CLIENT_UNAVAILABLE")):
                self._orchestrator.mark_interrupted(task_id, reason=msg[:240])
            raise

    def mark_interrupted(self, *, task_id: str, reason: str = "Paused by caller") -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._orchestrator is not None
        return {"task": self._orchestrator.mark_interrupted(task_id, reason=reason).to_dict()}

    def _build_provider_lifecycle_entry(self, base: Dict[str, Any]) -> Dict[str, Any]:
        pid = str(base.get("provider_id") or "")
        cat = str(base.get("category") or "local")
        is_remote = cat != "local"
        conn_info = (
            self._kaggle_session.get_connection_state()
            if (is_remote and self._kaggle_session is not None)
            else {"connected": bool(base.get("available")), "session_expired": False, "last_error": None}
        )
        consent_granted: Optional[bool] = True if not is_remote else False
        if is_remote and self._consent_manager is not None:
            for mid in (base.get("supported_models") or []):
                try:
                    rec = self._consent_manager.get_consent(provider_id=pid, model_id=str(mid))
                    if rec is not None and rec.is_active():
                        consent_granted = True
                        break
                except Exception:
                    pass
        model_loaded = bool(base.get("model_loaded", False))
        connected = bool(conn_info["connected"])
        configured = bool(base.get("configured", base.get("available", False)))
        operational = bool(
            configured
            and connected
            and (not is_remote or consent_granted)
        )
        return {
            **base,
            "registered": True,
            "configured": configured,
            "consent_required": is_remote,
            "consent_granted": consent_granted,
            "connected": connected,
            "model_loaded": model_loaded,
            "operational": operational,
            "last_error": conn_info.get("last_error") or base.get("last_error"),
        }

    def get_provider_registry_status(self) -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._supervisor is not None
        comp = self._supervisor.get_status("shared_inference_gateway")
        if comp["state"] in ("ACTIVE", "IDLE"):
            gw = self.gateway
            raw = gw.get_provider_status()
            raw_list = list(raw.values()) if isinstance(raw, dict) else list(raw)
            providers = [
                self._build_provider_lifecycle_entry(p)
                for p in sorted(raw_list, key=lambda x: str(x.get("provider_id", "")))
            ]
            metrics = gw.get_inference_metrics()
        else:
            lazy_defs = [
                {
                    "provider_id": KAGGLE_14B5_PROVIDER_ID,
                    "category": "consented_remote",
                    "supported_models": [DEVFORGE_14B5_MODEL_ID, "stage14b5_qlora", "devforge_coder_1_0_stage14b5"],
                    "configured": True,
                    "lazy_unloaded": True,
                },
                {
                    "provider_id": KAGGLE_SMOLSWARM_PROVIDER_ID,
                    "category": "consented_remote",
                    "supported_models": ["HuggingFaceSwarms/SmolSwarm-9B"],
                    "configured": True,
                    "lazy_unloaded": True,
                },
            ]
            providers = [self._build_provider_lifecycle_entry(p) for p in lazy_defs]
            metrics = {"submitted": 0, "completed": 0}
        return {"providers": providers, "metrics": metrics, "gateway_component_state": comp["state"]}

    def get_task(self, *, task_id: str) -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._orchestrator is not None
        task = self._orchestrator.get_task(task_id)
        if task is None:
            raise SwarmValidationError(f"Unknown swarm task_id: {task_id!r}")
        return {"task": task.to_dict()}

    def get_agent_status(self, *, agent_id: Optional[str] = None) -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._registry is not None
        assert self._supervisor is not None
        assert self._governor is not None
        agents = self._registry.list_agents()
        if agent_id:
            agents = [a for a in agents if a.agent_id == agent_id]
            if not agents:
                raise SwarmValidationError(f"Unknown swarm agent_id: {agent_id!r}")
        return {
            "agents": [
                {
                    "agent_id": a.agent_id,
                    "role": a.role,
                    "display_name": a.display_name,
                    "enabled": a.enabled,
                    "capability_status": a.capability_status.value,
                    "minimum_resource_profile": a.minimum_resource_profile.value,
                    "capabilities": [c.capability_id for c in a.capabilities],
                }
                for a in agents
            ],
            "components": self._supervisor.list_statuses(),
            "resource_governor": self._governor.get_snapshot(),
            "provider_registry": self.get_provider_registry_status(),
            "startup_telemetry": (
                self._supervisor.get_startup_telemetry().to_dict()
                if self._supervisor.get_startup_telemetry() is not None
                else None
            ),
        }

    def cancel_task(self, *, task_id: str, reason: str = "Cancelled by MCP caller.") -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._orchestrator is not None
        task = self._orchestrator.cancel_task(task_id, reason=reason)
        return {"cancelled": True, "task": task.to_dict()}

    def get_execution_plan(self, *, task_id: str) -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._orchestrator is not None
        plan = self._orchestrator.get_execution_plan(task_id)
        if plan is None:
            raise SwarmValidationError(f"No execution plan found for task {task_id!r}.")
        return {"task_id": task_id, "plan": plan.to_dict()}

    def get_verification_report(self, *, task_id: str) -> Dict[str, Any]:
        self._ensure_initialized()
        assert self._orchestrator is not None
        task = self._orchestrator.get_task(task_id)
        if task is None:
            raise SwarmValidationError(f"Unknown swarm task_id: {task_id!r}")
        report = self._orchestrator.get_verification_report(task_id)
        return {
            "task_id": task_id,
            "task_status": task.status.value,
            "verification_status": task.verification_status,
            "verified": bool(report and str(report.get("outcome", "")).upper() in {"PASSED", "VERIFIED"}),
            "report": report,
        }
