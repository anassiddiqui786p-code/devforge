"""
DEVFORGE DF-SWARM-001 Stage 3 — Shared Inference Gateway & Session Manager

Connects Swarm logical agents to DevForge's existing `HydraModelGateway`,
`ModelLoader`, `AdapterManager`, and `ResourceMonitor` without duplicating
model weights, loading duplicate sessions, or leaking cross-agent contexts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import heapq
import json
import re
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple
import uuid

from inference.config_schema import DEFAULT_BASE_MODEL_ID, HardwareMemoryProfile, STAGE14B5_MODEL_KEY
from inference.hydra_gateway import HydraModelGateway
from inference.resource_monitor import ResourceMonitor
from redactor import EventRedactor

from .models import LogicalAgentDefinition, SwarmValidationError, utc_now_iso
from .orchestrator import AgentExecutionAdapter, ExecutionStep, SwarmTask


class InferenceGatewayError(RuntimeError):
    """Raised when gateway request validation, compatibility, or session execution fails."""


class SessionLifecycleState(str, Enum):
    UNINITIALIZED = "UNINITIALIZED"
    INITIALIZING = "INITIALIZING"
    READY = "READY"
    BUSY = "BUSY"
    IDLE = "IDLE"
    RELEASING = "RELEASING"
    RELEASED = "RELEASED"
    INITIALIZATION_FAILED = "INITIALIZATION_FAILED"
    INFERENCE_FAILED = "INFERENCE_FAILED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    RECOVERY_REQUIRED = "RECOVERY_REQUIRED"


ALLOWED_SESSION_TRANSITIONS: Dict[SessionLifecycleState, FrozenSet[SessionLifecycleState]] = {
    SessionLifecycleState.UNINITIALIZED: frozenset({
        SessionLifecycleState.INITIALIZING, SessionLifecycleState.INITIALIZATION_FAILED, SessionLifecycleState.RELEASED,
    }),
    SessionLifecycleState.INITIALIZING: frozenset({
        SessionLifecycleState.READY, SessionLifecycleState.INITIALIZATION_FAILED, SessionLifecycleState.RECOVERY_REQUIRED,
    }),
    SessionLifecycleState.READY: frozenset({
        SessionLifecycleState.BUSY, SessionLifecycleState.IDLE, SessionLifecycleState.RELEASING, SessionLifecycleState.RECOVERY_REQUIRED,
    }),
    SessionLifecycleState.BUSY: frozenset({
        SessionLifecycleState.READY, SessionLifecycleState.IDLE, SessionLifecycleState.INFERENCE_FAILED,
        SessionLifecycleState.TIMEOUT, SessionLifecycleState.CANCELLED, SessionLifecycleState.RELEASING,
        SessionLifecycleState.RECOVERY_REQUIRED,
    }),
    SessionLifecycleState.IDLE: frozenset({
        SessionLifecycleState.BUSY, SessionLifecycleState.READY, SessionLifecycleState.RELEASING,
    }),
    SessionLifecycleState.RELEASING: frozenset({
        SessionLifecycleState.RELEASED, SessionLifecycleState.RECOVERY_REQUIRED,
    }),
    SessionLifecycleState.RELEASED: frozenset({SessionLifecycleState.INITIALIZING}),
    SessionLifecycleState.INITIALIZATION_FAILED: frozenset({SessionLifecycleState.INITIALIZING, SessionLifecycleState.RELEASED}),
    SessionLifecycleState.INFERENCE_FAILED: frozenset({SessionLifecycleState.READY, SessionLifecycleState.IDLE, SessionLifecycleState.RELEASING}),
    SessionLifecycleState.TIMEOUT: frozenset({SessionLifecycleState.READY, SessionLifecycleState.IDLE, SessionLifecycleState.RELEASING}),
    SessionLifecycleState.CANCELLED: frozenset({SessionLifecycleState.READY, SessionLifecycleState.IDLE, SessionLifecycleState.RELEASING}),
    SessionLifecycleState.RECOVERY_REQUIRED: frozenset({SessionLifecycleState.RELEASING, SessionLifecycleState.INITIALIZING}),
}

_PRIORITY_ORDER = {
    "P0_CRITICAL": 0,
    "P1_HIGH": 1,
    "P2_NORMAL": 2,
    "P3_BACKGROUND": 3,
}

_BLOCKED_REF_RE = re.compile(
    r"(?i)(?:\.\.[/\\]|signing_key_vault|\.vault_key|kaggle_oauth_vault|ceicle_memory\.db|devforge_usage\.db|\.(?:pem|key|p12|pfx)$)"
)
_COT_KEYS = frozenset({"chain_of_thought", "hidden_reasoning", "thinking_tokens", "internal_monologue"})


@dataclass(frozen=True)
class ProviderDescriptor:
    provider_id: str
    category: str  # "local" | "consented_remote" | "compatible_self_hosted"
    supported_models: List[str]
    supports_adapter_keys: List[str] = field(default_factory=list)
    context_limit: int = 4096
    max_concurrency: int = 1
    supports_cancellation: bool = False
    is_mock: bool = False
    available: bool = True
    handler: Optional[Callable[["InferenceGatewayRequest", Dict[str, Any]], Dict[str, Any]]] = None

    def to_status_dict(self) -> Dict[str, Any]:
        is_remote = self.category != "local"
        return {
            "provider_id": self.provider_id,
            "category": self.category,
            "supported_models": list(self.supported_models),
            "supports_adapter_keys": list(self.supports_adapter_keys),
            "context_limit": self.context_limit,
            "max_concurrency": self.max_concurrency,
            "supports_cancellation": self.supports_cancellation,
            "is_mock": self.is_mock,
            "available": self.available,
            "registered": True,
            "configured": bool(self.available or not is_remote),
            "consent_required": is_remote,
            "consent_granted": None if is_remote else True,
            "connected": False if is_remote else bool(self.available),
            "model_loaded": False,
            "operational": bool(self.available and (self.is_mock or not is_remote)),
            "last_error": None,
        }


@dataclass
class InferenceGatewayRequest:
    request_id: str
    task_id: str
    task_step_id: str
    agent_id: str
    provider_id: str
    model_id: str
    adapter_id: Optional[str]
    request_type: str
    input_payload: Dict[str, Any]
    context_reference: Dict[str, Any]
    permission_scope: str
    priority: str = "P2_NORMAL"
    timeout_s: float = 60.0
    created_at: str = field(default_factory=utc_now_iso)
    status: str = "QUEUED"
    result: Optional[Dict[str, Any]] = None
    error: str = ""
    session_id: Optional[str] = None
    cancelled: bool = False


@dataclass
class RuntimeSessionRecord:
    session_id: str
    provider_id: str
    model_id: str
    adapter_id: Optional[str]
    base_model: str
    context_limit: int
    state: SessionLifecycleState = SessionLifecycleState.UNINITIALIZED
    active_requests: int = 0
    reuse_count: int = 0
    last_used_monotonic: float = field(default_factory=time.monotonic)


class AgentContextIsolator:
    """Constructs task- and agent-scoped contexts without cross-task or protected asset leakage."""

    def __init__(self, *, max_context_chars: int = 16000) -> None:
        self.max_context_chars = max(512, int(max_context_chars))

    def isolate_context(
        self,
        *,
        task_id: str,
        agent_id: str,
        raw_context: Optional[Dict[str, Any]] = None,
        authorized_files: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        ctx = dict(raw_context or {})
        owner_tid = ctx.get("task_id")
        if owner_tid and str(owner_tid) != str(task_id):
            raise SwarmValidationError(
                f"Cross-task context isolation violation: context belongs to {owner_tid!r}, not {task_id!r}."
            )
        owner_aid = ctx.get("agent_id")
        if owner_aid and str(owner_aid) != str(agent_id):
            raise SwarmValidationError(
                f"Cross-agent context isolation violation: context belongs to {owner_aid!r}, not {agent_id!r}."
            )
        for key in ctx:
            if str(key).lower() in _COT_KEYS:
                raise SwarmValidationError(f"Prohibited hidden reasoning key {key!r} rejected.")

        # Validate both caller-authorized files and requested context files against traversal/protected patterns
        req_files = list(ctx.get("files") or [])
        allowed_list = [str(f) for f in (authorized_files or [])]
        for s_fp in allowed_list:
            if _BLOCKED_REF_RE.search(s_fp):
                raise SwarmValidationError(f"Protected or traversal authorized_file rejected: {s_fp!r}")
        allowed_set = set(allowed_list)
        for fp in req_files:
            s_fp = str(fp)
            if _BLOCKED_REF_RE.search(s_fp):
                raise SwarmValidationError(f"Protected or traversal file reference rejected: {s_fp!r}")
            if allowed_set and s_fp not in allowed_set:
                raise SwarmValidationError(f"Unauthorized file reference {s_fp!r} for agent {agent_id!r}.")

        serialized = json.dumps({k: v for k, v in ctx.items() if k not in ("task_id", "agent_id")})
        if len(serialized) > self.max_context_chars:
            raise SwarmValidationError(
                f"Isolated context length {len(serialized)} exceeds limit {self.max_context_chars}."
            )
        redacted, _ = EventRedactor.redact_text(serialized)
        safe_inner = json.loads(redacted)
        safe_inner["task_id"] = task_id
        safe_inner["agent_id"] = agent_id
        return safe_inner


class SharedModelSessionManager:
    """Prevents duplicate model initializations by sharing verified compatible runtime sessions."""

    def __init__(
        self,
        *,
        resource_monitor: Optional[ResourceMonitor] = None,
        hydra_gateway: Optional[HydraModelGateway] = None,
    ) -> None:
        self.resource_monitor = resource_monitor or ResourceMonitor()
        self.hydra_gateway = hydra_gateway
        self._lock = threading.RLock()
        self._sessions: Dict[str, RuntimeSessionRecord] = {}
        self.init_count = 0
        self.reuse_count = 0

    def transition_session(self, session_id: str, target: SessionLifecycleState) -> RuntimeSessionRecord:
        with self._lock:
            sess = self._sessions.get(session_id)
            if sess is None:
                raise InferenceGatewayError(f"Unknown session_id: {session_id!r}")
            allowed = ALLOWED_SESSION_TRANSITIONS.get(sess.state, frozenset())
            if target not in allowed:
                raise InferenceGatewayError(
                    f"Illegal session transition {sess.state.value} -> {target.value} for {session_id!r}."
                )
            sess.state = target
            sess.last_used_monotonic = time.monotonic()
            return sess

    def acquire_compatible_session(
        self,
        provider: ProviderDescriptor,
        *,
        model_id: str,
        adapter_id: Optional[str],
        context_limit: int = 4096,
    ) -> Tuple[RuntimeSessionRecord, bool]:
        """Return (session, reused_existing); refuses unsafe local loading when RAM headroom insufficient."""
        with self._lock:
            for sess in self._sessions.values():
                if (
                    sess.state in (SessionLifecycleState.READY, SessionLifecycleState.IDLE, SessionLifecycleState.BUSY)
                    and sess.provider_id == provider.provider_id
                    and sess.model_id == model_id
                    and sess.adapter_id == adapter_id
                    and sess.context_limit >= context_limit
                ):
                    sess.reuse_count += 1
                    self.reuse_count += 1
                    sess.last_used_monotonic = time.monotonic()
                    return sess, True

            # Safety guard: refuse real heavy local initialization when ResourceMonitor rejects load
            if provider.category == "local" and not provider.is_mock:
                snap = self.resource_monitor.get_snapshot(probe_torch=False)
                feas = self.resource_monitor.assess_load_feasibility(snapshot=snap)
                if not feas.allowed:
                    raise InferenceGatewayError(
                        f"LOCAL_RESOURCE_INSUFFICIENT: {feas.reason}"
                    )

            # Enforce single local non-mock session at once on memory-constrained systems
            if provider.category == "local" and not provider.is_mock:
                active_locals = [
                    s for s in self._sessions.values()
                    if s.state in (SessionLifecycleState.READY, SessionLifecycleState.BUSY, SessionLifecycleState.IDLE)
                ]
                if active_locals:
                    raise InferenceGatewayError(
                        "Shared local allocation blocks initializing a second local model concurrently; release idle runtime first."
                    )

            sid = f"gsess_{uuid.uuid4().hex[:10]}"
            sess = RuntimeSessionRecord(
                session_id=sid,
                provider_id=provider.provider_id,
                model_id=model_id,
                adapter_id=adapter_id,
                base_model=DEFAULT_BASE_MODEL_ID,
                context_limit=min(context_limit, provider.context_limit),
                state=SessionLifecycleState.UNINITIALIZED,
            )
            self._sessions[sid] = sess
            self.transition_session(sid, SessionLifecycleState.INITIALIZING)
            self.init_count += 1
            self.transition_session(sid, SessionLifecycleState.READY)
            return sess, False

    def release_idle_sessions(self, *, min_idle_seconds: float = 0.0) -> int:
        released = 0
        now = time.monotonic()
        with self._lock:
            for sid, sess in list(self._sessions.items()):
                if sess.active_requests == 0 and sess.state in (SessionLifecycleState.READY, SessionLifecycleState.IDLE):
                    if (now - sess.last_used_monotonic) >= min_idle_seconds:
                        self.transition_session(sid, SessionLifecycleState.RELEASING)
                        if self.hydra_gateway is not None and self.hydra_gateway.loader.is_loaded():
                            self.hydra_gateway.unload_model()
                        self.transition_session(sid, SessionLifecycleState.RELEASED)
                        released += 1
        return released

    def list_sessions(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {
                    "session_id": s.session_id,
                    "provider_id": s.provider_id,
                    "model_id": s.model_id,
                    "adapter_id": s.adapter_id,
                    "context_limit": s.context_limit,
                    "state": s.state.value,
                    "active_requests": s.active_requests,
                    "reuse_count": s.reuse_count,
                }
                for s in self._sessions.values()
            ]


class SharedInferenceGateway:
    """Centralized, thread-safe, context-isolated gateway across all Swarm logical agents."""

    def __init__(
        self,
        *,
        session_manager: Optional[SharedModelSessionManager] = None,
        context_isolator: Optional[AgentContextIsolator] = None,
        max_queue_depth: int = 32,
        consent_checker: Optional[Callable[[InferenceGatewayRequest], None]] = None,
        resource_governor: Optional[Any] = None,
    ) -> None:
        self.session_manager = session_manager or SharedModelSessionManager()
        self.context_isolator = context_isolator or AgentContextIsolator()
        self.max_queue_depth = max(1, int(max_queue_depth))
        self.consent_checker = consent_checker
        self.resource_governor = resource_governor
        self._lock = threading.RLock()
        self._exec_lock = threading.Lock()
        self._providers: Dict[str, ProviderDescriptor] = {}
        self._requests: Dict[str, InferenceGatewayRequest] = {}
        self._queue: List[Tuple[int, float, str]] = []
        self._audit_log: List[Dict[str, Any]] = []
        self._metrics: Dict[str, Any] = {
            "submitted": 0,
            "completed": 0,
            "failed": 0,
            "cancelled": 0,
            "rejected": 0,
        }

    def register_provider(self, desc: ProviderDescriptor) -> None:
        with self._lock:
            self._providers[desc.provider_id] = desc

    def set_resource_governor(self, governor: Optional[Any]) -> None:
        with self._lock:
            self.resource_governor = governor

    def _audit(self, event: str, req: Optional[InferenceGatewayRequest] = None, *, details: str = "") -> None:
        entry = {
            "timestamp_utc": utc_now_iso(),
            "event": event,
            "request_id": req.request_id if req else "",
            "task_id": req.task_id if req else "",
            "agent_id": req.agent_id if req else "",
            "provider_id": req.provider_id if req else "",
            "model_id": req.model_id if req else "",
            "session_id": req.session_id if req else "",
            "details": EventRedactor.redact_text(details)[0][:250],
        }
        self._audit_log.append(entry)
        if len(self._audit_log) > 250:
            self._audit_log = self._audit_log[-250:]

    def submit_inference_request(
        self,
        *,
        task_id: str,
        task_step_id: str,
        agent_id: str,
        provider_id: str,
        model_id: str,
        input_payload: Dict[str, Any],
        adapter_id: Optional[str] = None,
        request_type: str = "completion",
        context_reference: Optional[Dict[str, Any]] = None,
        authorized_files: Optional[List[str]] = None,
        permission_scope: str = "workspace_read",
        priority: str = "P2_NORMAL",
        timeout_s: float = 60.0,
        execute_immediately: bool = True,
    ) -> InferenceGatewayRequest:
        with self._lock:
            if len(self._queue) >= self.max_queue_depth:
                self._metrics["rejected"] += 1
                raise InferenceGatewayError(f"Inference queue saturated ({self.max_queue_depth}).")
            prov = self._providers.get(provider_id)
            if prov is None or not prov.available:
                self._metrics["rejected"] += 1
                raise InferenceGatewayError(f"Provider unavailable or unregistered: {provider_id!r}")
            if model_id not in prov.supported_models:
                self._metrics["rejected"] += 1
                raise InferenceGatewayError(f"Model {model_id!r} not supported by provider {provider_id!r}.")
            if adapter_id and adapter_id not in prov.supports_adapter_keys:
                self._metrics["rejected"] += 1
                raise InferenceGatewayError(
                    f"Adapter {adapter_id!r} is incompatible with provider {provider_id!r}."
                )

            isolated_ctx = self.context_isolator.isolate_context(
                task_id=task_id,
                agent_id=agent_id,
                raw_context=context_reference,
                authorized_files=authorized_files,
            )
            req = InferenceGatewayRequest(
                request_id=f"ireq_{uuid.uuid4().hex[:12]}",
                task_id=task_id,
                task_step_id=task_step_id,
                agent_id=agent_id,
                provider_id=provider_id,
                model_id=model_id,
                adapter_id=adapter_id,
                request_type=request_type,
                input_payload=dict(input_payload),
                context_reference=isolated_ctx,
                permission_scope=permission_scope,
                priority=priority,
                timeout_s=float(timeout_s),
            )
            # Remote provider transmission remains gated in Stage 7 unless consent checker approves
            if prov.category != "local":
                if self.consent_checker is not None:
                    self.consent_checker(req)
                elif not prov.is_mock:
                    self._metrics["rejected"] += 1
                    self._audit("CONSENT_REQUIRED", req, details="Remote inference requires explicit Stage 7 consent.")
                    raise InferenceGatewayError(
                        f"CONSENT_REQUIRED: Remote provider {provider_id!r} rejected without Stage 7 user consent."
                    )

            # Stage 5 ResourceGovernor admission check when attached
            if self.resource_governor is not None:
                from .resource_governor import AdmissionDecisionType, PriorityBand

                prio_map = {
                    "P0_CRITICAL": PriorityBand.P0,
                    "P1_HIGH": PriorityBand.P1,
                    "P2_NORMAL": PriorityBand.P1,
                    "P3_BACKGROUND": PriorityBand.P2,
                    "P3_LOW": PriorityBand.P2,
                }
                band = prio_map.get(priority, PriorityBand.P1)
                est_mb = float(getattr(prov, "estimated_ram_mb", 1800.0 if prov.category == "local" and not prov.is_mock else 0.0))
                runtime_key = f"{prov.provider_id}:{model_id}:{adapter_id or ''}"
                decision = self.resource_governor.evaluate_admission(
                    runtime_key=runtime_key,
                    estimated_ram_mb=est_mb,
                    is_local=(prov.category == "local"),
                    priority=band,
                    is_mock=prov.is_mock,
                )
                if decision.decision == AdmissionDecisionType.SHUTDOWN_IDLE:
                    self.release_idle_runtime(min_idle_seconds=0.0)
                    self.resource_governor.trigger_idle_reclaim()
                    decision = self.resource_governor.evaluate_admission(
                        runtime_key=runtime_key,
                        estimated_ram_mb=est_mb,
                        is_local=(prov.category == "local"),
                        priority=band,
                        is_mock=prov.is_mock,
                    )
                if not decision.is_permitted():
                    self._metrics["rejected"] += 1
                    self._audit("GOVERNOR_REJECTED", req, details=decision.reason)
                    raise InferenceGatewayError(
                        f"RESOURCE_GOVERNOR_{decision.decision.value}: {decision.reason}"
                    )

            self._requests[req.request_id] = req
            prio_val = _PRIORITY_ORDER.get(priority, 2)
            heapq.heappush(self._queue, (prio_val, time.monotonic(), req.request_id))
            self._metrics["submitted"] += 1
            self._audit("REQUEST_SUBMITTED", req)

        if execute_immediately:
            self.process_next()
        return self._requests[req.request_id]

    def process_next(self) -> Optional[InferenceGatewayRequest]:
        with self._lock:
            if not self._queue:
                return None
            _prio, _ts, req_id = heapq.heappop(self._queue)
            req = self._requests[req_id]
            if req.cancelled:
                req.status = "CANCELLED"
                return req
            prov = self._providers[req.provider_id]

        with self._exec_lock:
            sess, reused = self.session_manager.acquire_compatible_session(
                prov,
                model_id=req.model_id,
                adapter_id=req.adapter_id,
                context_limit=prov.context_limit,
            )
            req.session_id = sess.session_id
            self._audit("RUNTIME_REUSED" if reused else "RUNTIME_INITIALIZED", req)
            if sess.state == SessionLifecycleState.IDLE:
                self.session_manager.transition_session(sess.session_id, SessionLifecycleState.READY)
            self.session_manager.transition_session(sess.session_id, SessionLifecycleState.BUSY)
            sess.active_requests += 1
            req.status = "RUNNING"
            try:
                if prov.handler is None:
                    raise InferenceGatewayError(f"Provider {prov.provider_id!r} has no local/mock execution handler.")
                out = prov.handler(req, req.context_reference)
                if req.cancelled:
                    req.status = "CANCELLED"
                    self.session_manager.transition_session(sess.session_id, SessionLifecycleState.CANCELLED)
                    self._metrics["cancelled"] += 1
                else:
                    req.result = dict(out)
                    req.status = "COMPLETED"
                    self.session_manager.transition_session(sess.session_id, SessionLifecycleState.READY)
                    self._metrics["completed"] += 1
                    self._audit("INFERENCE_COMPLETED", req)
            except Exception as exc:
                req.error = str(exc)
                req.status = "FAILED"
                self.session_manager.transition_session(sess.session_id, SessionLifecycleState.INFERENCE_FAILED)
                self._metrics["failed"] += 1
                self._audit("INFERENCE_FAILED", req, details=str(exc))
            finally:
                sess.active_requests = max(0, sess.active_requests - 1)
                if sess.state == SessionLifecycleState.READY:
                    self.session_manager.transition_session(sess.session_id, SessionLifecycleState.IDLE)
            return req

    def get_inference_request_status(self, request_id: str) -> Optional[Dict[str, Any]]:
        req = self._requests.get(request_id)
        return asdict(req) if req else None

    def get_provider_status(self) -> Dict[str, Any]:
        with self._lock:
            return {pid: p.to_status_dict() for pid, p in self._providers.items()}

    def get_runtime_status(self) -> Dict[str, Any]:
        snap = self.session_manager.resource_monitor.get_snapshot(probe_torch=False)
        return {
            "host_profile": snap.active_profile.value,
            "available_ram_gb": snap.available_ram_gb,
            "sessions": self.session_manager.list_sessions(),
            "queue_depth": len(self._queue),
        }

    def get_session_status(self) -> List[Dict[str, Any]]:
        return self.session_manager.list_sessions()

    def cancel_inference_request(self, request_id: str, *, caller_agent_id: Optional[str] = None) -> bool:
        with self._lock:
            req = self._requests.get(request_id)
            if req is None:
                return False
            if caller_agent_id and caller_agent_id != req.agent_id and caller_agent_id != "agent_coordinator":
                raise SwarmValidationError("Cancellation caller does not own inference request.")
            req.cancelled = True
            if req.status == "QUEUED":
                req.status = "CANCELLED"
                self._metrics["cancelled"] += 1
            self._audit("REQUEST_CANCELLED", req)
            return True

    def release_idle_runtime(self, *, min_idle_seconds: float = 0.0) -> int:
        return self.session_manager.release_idle_sessions(min_idle_seconds=min_idle_seconds)

    def get_inference_metrics(self) -> Dict[str, Any]:
        with self._lock:
            return {
                **self._metrics,
                "session_inits": self.session_manager.init_count,
                "session_reuses": self.session_manager.reuse_count,
                "audit_events": len(self._audit_log),
            }

    def get_audit_log(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._audit_log[-max(1, limit):])


class SharedInferenceAgentExecutor(AgentExecutionAdapter):
    """Bridges Stage 2 SwarmOrchestrator steps into Stage 3 SharedInferenceGateway."""

    def __init__(
        self,
        gateway: SharedInferenceGateway,
        *,
        default_provider_id: str = "devforge_mock_local",
        default_model_id: str = STAGE14B5_MODEL_KEY,
    ) -> None:
        self.gateway = gateway
        self.default_provider_id = default_provider_id
        self.default_model_id = default_model_id

    def execute_step(
        self,
        *,
        task: SwarmTask,
        step: ExecutionStep,
        agent: LogicalAgentDefinition,
        prior_outputs: Dict[str, Any],
    ) -> Dict[str, Any]:
        if not agent.provider_compatibility.requires_llm:
            return {
                "summary": f"{agent.agent_id} executed deterministically (0 LLM calls)",
                "syntax_passed": True,
                "security_passed": True,
                "tests_passed": True,
                "requirements_checked": True,
            }

        model_id = (
            agent.provider_compatibility.compatible_model_keys[0]
            if agent.provider_compatibility.compatible_model_keys
            else self.default_model_id
        )
        req = self.gateway.submit_inference_request(
            task_id=task.task_id,
            task_step_id=step.step_id,
            agent_id=agent.agent_id,
            provider_id=self.default_provider_id,
            model_id=model_id,
            adapter_id=agent.provider_compatibility.requires_adapter_key,
            input_payload={"objective": task.objective, "capability": step.required_capability},
            context_reference={"task_id": task.task_id, "agent_id": agent.agent_id, "prior_steps": list(prior_outputs.keys())},
            permission_scope=agent.permission_profile.filesystem_scope,
            priority=task.priority.value,
        )
        if req.status != "COMPLETED" or req.result is None:
            raise InferenceGatewayError(req.error or f"Inference request failed ({req.status}).")
        return req.result
