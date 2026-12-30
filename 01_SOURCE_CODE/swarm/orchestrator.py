"""
DEVFORGE DF-SWARM-001 Stage 2 — Swarm Orchestration Core

Coordinates task intake & classification, strict 12-state task lifecycle,
adaptive/sequential/bounded-parallel DAG execution planning, verified-only capability
assignment, structured append-only communication, bounded retries, cancellation,
and mandatory independent read-only verification via `VerificationEvaluator`.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from enum import Enum
import json
import threading
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Optional, Protocol, Sequence, Set, Tuple
import uuid

from pei.verification_evaluator import (
    EvidenceArtifact,
    UnresolvedDefect,
    VerificationAssessment,
    VerificationEvaluator,
)

from .board import SwarmCommunicationBoard
from .models import (
    CapabilityLifecycleState,
    LogicalAgentDefinition,
    ResourceClassification,
    SwarmValidationError,
    utc_now_iso,
)
from .monitor import DeterministicSwarmMonitor, MonitorAlert
from .registry import AgentCapabilityRegistry


class TaskLifecycleState(str, Enum):
    CREATED = "CREATED"
    CLASSIFYING = "CLASSIFYING"
    PLANNING = "PLANNING"
    READY = "READY"
    RUNNING = "RUNNING"
    WAITING_FOR_RESOURCE = "WAITING_FOR_RESOURCE"
    VERIFYING = "VERIFYING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BLOCKED = "BLOCKED"
    CANCELLED = "CANCELLED"
    PARTIALLY_COMPLETED = "PARTIALLY_COMPLETED"


ALLOWED_TASK_TRANSITIONS: Dict[TaskLifecycleState, FrozenSet[TaskLifecycleState]] = {
    TaskLifecycleState.CREATED: frozenset({
        TaskLifecycleState.CLASSIFYING, TaskLifecycleState.CANCELLED, TaskLifecycleState.FAILED,
    }),
    TaskLifecycleState.CLASSIFYING: frozenset({
        TaskLifecycleState.PLANNING, TaskLifecycleState.BLOCKED, TaskLifecycleState.CANCELLED, TaskLifecycleState.FAILED,
    }),
    TaskLifecycleState.PLANNING: frozenset({
        TaskLifecycleState.READY, TaskLifecycleState.BLOCKED, TaskLifecycleState.CANCELLED, TaskLifecycleState.FAILED,
    }),
    TaskLifecycleState.READY: frozenset({
        TaskLifecycleState.RUNNING, TaskLifecycleState.WAITING_FOR_RESOURCE, TaskLifecycleState.BLOCKED, TaskLifecycleState.CANCELLED,
    }),
    TaskLifecycleState.WAITING_FOR_RESOURCE: frozenset({
        TaskLifecycleState.RUNNING, TaskLifecycleState.READY, TaskLifecycleState.BLOCKED, TaskLifecycleState.CANCELLED,
    }),
    TaskLifecycleState.RUNNING: frozenset({
        TaskLifecycleState.VERIFYING, TaskLifecycleState.WAITING_FOR_RESOURCE, TaskLifecycleState.BLOCKED,
        TaskLifecycleState.PARTIALLY_COMPLETED, TaskLifecycleState.FAILED, TaskLifecycleState.CANCELLED,
    }),
    TaskLifecycleState.VERIFYING: frozenset({
        TaskLifecycleState.COMPLETED, TaskLifecycleState.PARTIALLY_COMPLETED, TaskLifecycleState.FAILED,
        TaskLifecycleState.BLOCKED, TaskLifecycleState.CANCELLED,
    }),
    TaskLifecycleState.COMPLETED: frozenset(),
    TaskLifecycleState.FAILED: frozenset({TaskLifecycleState.READY}),  # explicit retry only
    TaskLifecycleState.BLOCKED: frozenset({TaskLifecycleState.PLANNING, TaskLifecycleState.READY, TaskLifecycleState.CANCELLED}),
    TaskLifecycleState.CANCELLED: frozenset(),
    TaskLifecycleState.PARTIALLY_COMPLETED: frozenset({TaskLifecycleState.READY, TaskLifecycleState.CANCELLED}),
}


class TaskPriority(str, Enum):
    P0_CRITICAL = "P0_CRITICAL"
    P1_HIGH = "P1_HIGH"
    P2_NORMAL = "P2_NORMAL"
    P3_BACKGROUND = "P3_BACKGROUND"


class ExecutionStrategy(str, Enum):
    SEQUENTIAL = "SEQUENTIAL"
    BOUNDED_PARALLEL = "BOUNDED_PARALLEL"
    MIXED = "MIXED"


class AgentExecutionAdapter(Protocol):
    """Pluggable execution seam (Stage 2 mock doubles -> Stage 3 SharedInferenceGateway)."""

    def execute_step(
        self,
        *,
        task: "SwarmTask",
        step: "ExecutionStep",
        agent: LogicalAgentDefinition,
        prior_outputs: Dict[str, Any],
    ) -> Dict[str, Any]:
        ...


@dataclass(frozen=True)
class ExecutionStep:
    step_id: str
    order_index: int
    assigned_agent_id: str
    required_capability: str
    required_task_type: str
    input_references: List[str] = field(default_factory=list)
    expected_output: str = ""
    dependencies: List[str] = field(default_factory=list)
    permission_scope: str = "workspace_read"
    verification_requirement: str = "independent_verifier_required"
    max_retries: int = 1
    status: str = "PENDING"
    attempts: int = 0
    output: Dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExecutionPlan:
    plan_id: str
    task_id: str
    objective: str
    strategy: ExecutionStrategy
    steps: List[ExecutionStep]
    required_capabilities: List[str] = field(default_factory=list)
    blocked_reasons: List[str] = field(default_factory=list)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "task_id": self.task_id,
            "objective": self.objective,
            "strategy": self.strategy.value,
            "steps": [s.to_dict() for s in self.steps],
            "required_capabilities": list(self.required_capabilities),
            "blocked_reasons": list(self.blocked_reasons),
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class SwarmTask:
    task_id: str
    objective: str
    description: str
    task_category: str
    priority: TaskPriority
    required_capabilities: List[str]
    technology_ids: List[str]
    execution_mode: str  # "ADAPTIVE" | "SEQUENTIAL" | "BOUNDED_PARALLEL"
    resource_classification: ResourceClassification
    permission_scope: str
    dependencies: List[str]
    created_at: str
    status: TaskLifecycleState
    completion_summary: str = ""
    verification_status: str = "NOT_VERIFIED"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["priority"] = self.priority.value
        d["resource_classification"] = self.resource_classification.value
        d["status"] = self.status.value
        return d


_CATEGORY_KEYWORDS = {
    "security_review": ("security", "vulnerability", "xss", "sqli", "injection", "audit", "secret"),
    "debugging": ("bug", "error", "traceback", "fix", "crash", "exception", "fail"),
    "test_generation": ("write test", "unit test", "pytest", "regression test", "test suite"),
    "test_execution": ("run test", "verify test", "execute test"),
    "research": ("research", "investigate", "compare", "documentation", "lookup"),
    "planning": ("plan", "roadmap", "architecture", "decompose", "design"),
    "code_modification": ("refactor", "update", "modify", "edit", "patch"),
    "code_generation": ("implement", "build", "create", "generate", "add"),
}


class SwarmOrchestrator:
    """Central Stage 2 workflow orchestrator built over AgentCapabilityRegistry & SQLite WAL."""

    def __init__(
        self,
        registry: AgentCapabilityRegistry,
        *,
        verification_evaluator: Optional[VerificationEvaluator] = None,
        monitor: Optional[DeterministicSwarmMonitor] = None,
        max_parallel_cap: int = 2,
    ) -> None:
        self.registry = registry
        self.verifier_eval = verification_evaluator or VerificationEvaluator()
        self.monitor = monitor or DeterministicSwarmMonitor()
        self.max_parallel_cap = max(1, int(max_parallel_cap))
        self._lock = registry._lock
        self._conn = registry.connection
        self._task_locks_guard = threading.Lock()
        self._task_locks: Dict[str, threading.RLock] = {}
        self._active_exec_tasks: Set[str] = set()
        self._init_schema()
        self.board = SwarmCommunicationBoard(
            self._conn,
            self._lock,
            valid_agent_checker=lambda aid: self.registry.get_agent(aid) is not None,
            valid_task_checker=lambda tid: self.get_task(tid) is not None,
        )

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS swarm_tasks (
                    task_id TEXT PRIMARY KEY,
                    objective TEXT NOT NULL,
                    description TEXT NOT NULL,
                    task_category TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    required_capabilities_json TEXT NOT NULL,
                    technology_ids_json TEXT NOT NULL,
                    execution_mode TEXT NOT NULL,
                    resource_classification TEXT NOT NULL,
                    permission_scope TEXT NOT NULL,
                    dependencies_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    completion_summary TEXT NOT NULL DEFAULT '',
                    verification_status TEXT NOT NULL DEFAULT 'NOT_VERIFIED'
                );

                CREATE TABLE IF NOT EXISTS swarm_execution_plans (
                    plan_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL UNIQUE REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    strategy TEXT NOT NULL,
                    required_capabilities_json TEXT NOT NULL,
                    blocked_reasons_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS swarm_task_steps (
                    step_id TEXT PRIMARY KEY,
                    plan_id TEXT NOT NULL REFERENCES swarm_execution_plans(plan_id) ON DELETE CASCADE,
                    task_id TEXT NOT NULL REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    order_index INTEGER NOT NULL,
                    assigned_agent_id TEXT NOT NULL,
                    required_capability TEXT NOT NULL,
                    required_task_type TEXT NOT NULL,
                    input_references_json TEXT NOT NULL,
                    expected_output TEXT NOT NULL,
                    dependencies_json TEXT NOT NULL,
                    permission_scope TEXT NOT NULL,
                    verification_requirement TEXT NOT NULL,
                    max_retries INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    output_json TEXT NOT NULL DEFAULT '{}',
                    error TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS swarm_messages (
                    message_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    source_agent_id TEXT NOT NULL,
                    target_agent_id TEXT NOT NULL,
                    message_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    parent_message_id TEXT,
                    status TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS swarm_task_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT NOT NULL REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    from_status TEXT NOT NULL,
                    to_status TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    timestamp TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS swarm_verification_reports (
                    report_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL REFERENCES swarm_tasks(task_id) ON DELETE CASCADE,
                    verifier_agent_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    highest_state_reached TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _row_to_task(self, r: Any) -> SwarmTask:
        return SwarmTask(
            task_id=r["task_id"],
            objective=r["objective"],
            description=r["description"],
            task_category=r["task_category"],
            priority=TaskPriority(r["priority"]),
            required_capabilities=json.loads(r["required_capabilities_json"]),
            technology_ids=json.loads(r["technology_ids_json"]),
            execution_mode=r["execution_mode"],
            resource_classification=ResourceClassification(r["resource_classification"]),
            permission_scope=r["permission_scope"],
            dependencies=json.loads(r["dependencies_json"]),
            created_at=r["created_at"],
            status=TaskLifecycleState(r["status"]),
            completion_summary=r["completion_summary"],
            verification_status=r["verification_status"],
        )

    def create_task(
        self,
        *,
        objective: str,
        description: str = "",
        task_id: Optional[str] = None,
        task_category: Optional[str] = None,
        priority: TaskPriority = TaskPriority.P2_NORMAL,
        technology_ids: Optional[List[str]] = None,
        execution_mode: str = "ADAPTIVE",
        permission_scope: str = "workspace_read",
        dependencies: Optional[List[str]] = None,
    ) -> SwarmTask:
        clean_obj = str(objective or "").strip()
        if len(clean_obj) < 3:
            raise SwarmValidationError("Task objective must be at least 3 characters.")
        tid = task_id or f"stask_{uuid.uuid4().hex[:12]}"
        with self._lock, self._conn:
            if self.get_task(tid) is not None:
                raise SwarmValidationError(f"Duplicate task_id rejected: {tid!r}")
            cat, req_caps, res_class = self._classify_internal(clean_obj, description, task_category)
            task = SwarmTask(
                task_id=tid,
                objective=clean_obj,
                description=str(description or clean_obj),
                task_category=cat,
                priority=priority,
                required_capabilities=req_caps,
                technology_ids=list(technology_ids or ["lang_python"]),
                execution_mode=execution_mode,
                resource_classification=res_class,
                permission_scope=permission_scope,
                dependencies=list(dependencies or []),
                created_at=utc_now_iso(),
                status=TaskLifecycleState.CREATED,
            )
            self._conn.execute(
                """
                INSERT INTO swarm_tasks (
                    task_id, objective, description, task_category, priority,
                    required_capabilities_json, technology_ids_json, execution_mode,
                    resource_classification, permission_scope, dependencies_json,
                    created_at, status, completion_summary, verification_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task.task_id,
                    task.objective,
                    task.description,
                    task.task_category,
                    task.priority.value,
                    json.dumps(task.required_capabilities),
                    json.dumps(task.technology_ids),
                    task.execution_mode,
                    task.resource_classification.value,
                    task.permission_scope,
                    json.dumps(task.dependencies),
                    task.created_at,
                    task.status.value,
                    task.completion_summary,
                    task.verification_status,
                ),
            )
            self._record_event_locked(task.task_id, "NEW", TaskLifecycleState.CREATED.value, "Task created")
            return task

    @staticmethod
    def _classify_internal(
        objective: str,
        description: str,
        explicit_category: Optional[str],
    ) -> tuple[str, List[str], ResourceClassification]:
        if explicit_category and str(explicit_category).strip():
            cat = str(explicit_category).strip().lower()
        else:
            hay = f"{objective} {description}".lower()
            matched: List[str] = []
            for k, words in _CATEGORY_KEYWORDS.items():
                if any(w in hay for w in words):
                    matched.append(k)
            if len(matched) >= 2:
                cat = "multi_step"
            elif matched:
                cat = matched[0]
            else:
                cat = "unclassified"

        cap_map = {
            "research": (["pei_knowledge_retrieval"], ResourceClassification.LIGHTWEIGHT),
            "planning": (["engineering_planning"], ResourceClassification.LIGHTWEIGHT),
            "code_generation": (["code_generation_and_edit", "isolated_test_execution"], ResourceClassification.HEAVY),
            "code_modification": (["code_generation_and_edit", "isolated_test_execution"], ResourceClassification.HEAVY),
            "debugging": (["root_cause_debugging", "isolated_test_execution"], ResourceClassification.HEAVY),
            "test_generation": (["isolated_test_execution"], ResourceClassification.MODERATE),
            "test_execution": (["isolated_test_execution"], ResourceClassification.MODERATE),
            "security_review": (["independent_verification"], ResourceClassification.LIGHTWEIGHT),
            "documentation": (["pei_knowledge_retrieval"], ResourceClassification.LIGHTWEIGHT),
            "multi_step": (
                ["pei_knowledge_retrieval", "engineering_planning", "code_generation_and_edit", "isolated_test_execution"],
                ResourceClassification.HEAVY,
            ),
            "unclassified": ([], ResourceClassification.LIGHTWEIGHT),
        }
        caps, rcls = cap_map.get(cat, ([], ResourceClassification.LIGHTWEIGHT))
        return cat, list(caps), rcls

    def get_task(self, task_id: str) -> Optional[SwarmTask]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM swarm_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row_to_task(row) if row else None

    def list_tasks(self, *, status: Optional[TaskLifecycleState] = None, limit: int = 50) -> List[SwarmTask]:
        with self._lock:
            if status is not None:
                rows = self._conn.execute(
                    "SELECT * FROM swarm_tasks WHERE status = ? ORDER BY rowid DESC LIMIT ?",
                    (status.value, int(limit)),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM swarm_tasks ORDER BY rowid DESC LIMIT ?", (int(limit),)
                ).fetchall()
            return [self._row_to_task(r) for r in rows]

    def get_task_events(self, task_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM swarm_task_events WHERE task_id = ? ORDER BY event_id ASC",
                (task_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def _record_event_locked(self, task_id: str, from_s: str, to_s: str, reason: str) -> None:
        self._conn.execute(
            "INSERT INTO swarm_task_events (task_id, from_status, to_status, reason, timestamp) VALUES (?, ?, ?, ?, ?)",
            (task_id, from_s, to_s, reason, utc_now_iso()),
        )

    def transition_task(
        self,
        task_id: str,
        target: TaskLifecycleState,
        *,
        reason: str = "",
        completion_summary: Optional[str] = None,
        verification_status: Optional[str] = None,
    ) -> SwarmTask:
        with self._lock, self._conn:
            cur = self.get_task(task_id)
            if cur is None:
                raise SwarmValidationError(f"Unknown task_id: {task_id!r}")
            allowed = ALLOWED_TASK_TRANSITIONS.get(cur.status, frozenset())
            if target not in allowed:
                raise SwarmValidationError(
                    f"Illegal task state transition {cur.status.value} -> {target.value} for {task_id!r}."
                )
            if target == TaskLifecycleState.COMPLETED:
                eff_vstat = verification_status if verification_status is not None else cur.verification_status
                if eff_vstat != "PASSED":
                    raise SwarmValidationError(
                        "Task cannot transition to COMPLETED without independent verification status PASSED."
                    )
            self._conn.execute(
                """
                UPDATE swarm_tasks
                SET status = ?,
                    completion_summary = COALESCE(?, completion_summary),
                    verification_status = COALESCE(?, verification_status)
                WHERE task_id = ?
                """,
                (target.value, completion_summary, verification_status, task_id),
            )
            self._record_event_locked(task_id, cur.status.value, target.value, reason)
            return self.get_task(task_id)  # type: ignore[return-value]

    def assign_agent(
        self,
        *,
        task_type: str,
        required_capability: str,
        technology_ids: List[str],
        require_verified: bool = True,
        require_write: bool = False,
    ) -> Optional[LogicalAgentDefinition]:
        """Select highest-fit enabled agent respecting lifecycle, tech compatibility, and permissions."""
        for ag in self.registry.get_capabilities_by_task_type(task_type, verified_only=require_verified):
            if require_write and ag.permission_profile.read_only:
                continue
            cap_ok = any(
                c.capability_id == required_capability
                and c.status != CapabilityLifecycleState.DISABLED
                and (not require_verified or c.status == CapabilityLifecycleState.VERIFIED)
                for c in ag.capabilities
            )
            if not cap_ok:
                continue
            if technology_ids and self.registry.tech_bridge.tech_registry is not None:
                tcheck = self.registry.tech_bridge.validate_technology_ids(technology_ids, strict=False)
                if tcheck["unknown"]:
                    continue
            return ag
        return None

    def _select_strategy(self, steps: List[ExecutionStep], requested_mode: str, *, resource_constrained: bool) -> ExecutionStrategy:
        if resource_constrained or requested_mode == "SEQUENTIAL" or len(steps) <= 1:
            return ExecutionStrategy.SEQUENTIAL
        has_deps = any(bool(s.dependencies) for s in steps)
        roots = [s for s in steps if not s.dependencies]
        if requested_mode == "BOUNDED_PARALLEL" and not has_deps:
            return ExecutionStrategy.BOUNDED_PARALLEL
        if has_deps and len(roots) >= 2:
            return ExecutionStrategy.MIXED
        if not has_deps and len(steps) >= 2:
            return ExecutionStrategy.BOUNDED_PARALLEL
        return ExecutionStrategy.MIXED if has_deps else ExecutionStrategy.SEQUENTIAL

    @staticmethod
    def validate_plan_dag(steps: Sequence[ExecutionStep]) -> None:
        id_map = {s.step_id: s for s in steps}
        if len(id_map) != len(steps):
            raise SwarmValidationError("ExecutionPlan contains duplicate step_id.")
        visiting = set()
        visited = set()

        def _dfs(sid: str) -> None:
            if sid in visited:
                return
            if sid in visiting:
                raise SwarmValidationError(f"Circular dependency detected at step {sid!r}.")
            visiting.add(sid)
            for dep in id_map[sid].dependencies:
                if dep not in id_map:
                    raise SwarmValidationError(f"Step {sid!r} depends on missing step {dep!r}.")
                _dfs(dep)
            visiting.remove(sid)
            visited.add(sid)

        for s in steps:
            _dfs(s.step_id)

    def plan_task(
        self,
        task_id: str,
        *,
        custom_steps: Optional[List[ExecutionStep]] = None,
        require_verified_capabilities: bool = True,
        resource_constrained: bool = True,
    ) -> ExecutionPlan:
        task = self.get_task(task_id)
        if task is None:
            raise SwarmValidationError(f"Unknown task_id: {task_id!r}")
        if task.status == TaskLifecycleState.CREATED:
            task = self.transition_task(task_id, TaskLifecycleState.CLASSIFYING, reason="Classifying task")
        if task.task_category == "unclassified" and not custom_steps:
            self.transition_task(
                task_id,
                TaskLifecycleState.BLOCKED,
                reason="Task requires clarification; cannot classify reliably.",
            )
            raise SwarmValidationError("Task could not be classified reliably and requires clarification.")

        if task.status == TaskLifecycleState.CLASSIFYING:
            task = self.transition_task(task_id, TaskLifecycleState.PLANNING, reason="Building execution plan")

        blocked_reasons: List[str] = []
        steps: List[ExecutionStep] = []

        if custom_steps is not None:
            self.validate_plan_dag(custom_steps)
            for st in custom_steps:
                ag = self.registry.get_agent(st.assigned_agent_id)
                if ag is None or not self.registry.is_agent_enabled(st.assigned_agent_id):
                    blocked_reasons.append(f"Agent {st.assigned_agent_id!r} missing or disabled.")
                elif require_verified_capabilities and not self.registry.is_capability_verified(
                    st.assigned_agent_id, st.required_capability
                ):
                    blocked_reasons.append(
                        f"Capability {st.required_capability!r} on {st.assigned_agent_id!r} is not VERIFIED."
                    )
            steps = list(custom_steps)
        else:
            prev_step_id: Optional[str] = None
            idx = 0
            for cap in task.required_capabilities:
                step_task_type = {
                    "pei_knowledge_retrieval": "research",
                    "engineering_planning": "planning",
                    "code_generation_and_edit": "code_generation",
                    "root_cause_debugging": "debugging",
                    "isolated_test_execution": "test_execution",
                    "independent_verification": "security_review",
                }.get(cap, task.task_category)
                ag = self.assign_agent(
                    task_type=step_task_type,
                    required_capability=cap,
                    technology_ids=task.technology_ids,
                    require_verified=require_verified_capabilities,
                )
                if ag is None:
                    blocked_reasons.append(
                        f"No enabled agent with {'VERIFIED ' if require_verified_capabilities else ''}{cap!r} for {task.technology_ids}."
                    )
                    continue
                sid = f"step_{idx + 1}_{cap[:14]}"
                steps.append(
                    ExecutionStep(
                        step_id=sid,
                        order_index=idx,
                        assigned_agent_id=ag.agent_id,
                        required_capability=cap,
                        required_task_type=step_task_type,
                        expected_output=f"Completed {cap}",
                        dependencies=[prev_step_id] if prev_step_id else [],
                        permission_scope=ag.permission_profile.filesystem_scope,
                    )
                )
                prev_step_id = sid
                idx += 1

        if blocked_reasons or not steps:
            self.transition_task(
                task_id,
                TaskLifecycleState.BLOCKED,
                reason="; ".join(blocked_reasons) or "No executable plan steps available.",
            )
            raise SwarmValidationError("; ".join(blocked_reasons) or "Plan generation blocked.")

        self.validate_plan_dag(steps)
        strategy = self._select_strategy(steps, task.execution_mode, resource_constrained=resource_constrained)
        plan = ExecutionPlan(
            plan_id=f"plan_{uuid.uuid4().hex[:10]}",
            task_id=task_id,
            objective=task.objective,
            strategy=strategy,
            steps=steps,
            required_capabilities=list(task.required_capabilities),
            blocked_reasons=[],
        )

        with self._lock, self._conn:
            self._conn.execute("DELETE FROM swarm_execution_plans WHERE task_id = ?", (task_id,))
            self._conn.execute(
                """
                INSERT INTO swarm_execution_plans (
                    plan_id, task_id, strategy, required_capabilities_json, blocked_reasons_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    plan.plan_id,
                    plan.task_id,
                    plan.strategy.value,
                    json.dumps(plan.required_capabilities),
                    json.dumps(plan.blocked_reasons),
                    plan.created_at,
                ),
            )
            for s in plan.steps:
                self._conn.execute(
                    """
                    INSERT INTO swarm_task_steps (
                        step_id, plan_id, task_id, order_index, assigned_agent_id,
                        required_capability, required_task_type, input_references_json,
                        expected_output, dependencies_json, permission_scope,
                        verification_requirement, max_retries, status, attempts, output_json, error
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        s.step_id,
                        plan.plan_id,
                        plan.task_id,
                        s.order_index,
                        s.assigned_agent_id,
                        s.required_capability,
                        s.required_task_type,
                        json.dumps(s.input_references),
                        s.expected_output,
                        json.dumps(s.dependencies),
                        s.permission_scope,
                        s.verification_requirement,
                        int(s.max_retries),
                        s.status,
                        int(s.attempts),
                        json.dumps(s.output),
                        s.error,
                    ),
                )
        self.transition_task(task_id, TaskLifecycleState.READY, reason=f"Plan {plan.plan_id} ready ({strategy.value})")
        return self.get_execution_plan(task_id)  # type: ignore[return-value]

    def get_execution_plan(self, task_id: str) -> Optional[ExecutionPlan]:
        try:
            with self._lock:
                p = self._conn.execute("SELECT * FROM swarm_execution_plans WHERE task_id = ?", (task_id,)).fetchone()
                if p is None:
                    return None
                rows = self._conn.execute(
                    "SELECT * FROM swarm_task_steps WHERE plan_id = ? ORDER BY order_index ASC",
                    (p["plan_id"],),
                ).fetchall()
                steps = [
                    ExecutionStep(
                        step_id=r["step_id"],
                        order_index=int(r["order_index"]),
                        assigned_agent_id=r["assigned_agent_id"],
                        required_capability=r["required_capability"],
                        required_task_type=r["required_task_type"],
                        input_references=json.loads(r["input_references_json"]),
                        expected_output=r["expected_output"],
                        dependencies=json.loads(r["dependencies_json"]),
                        permission_scope=r["permission_scope"],
                        verification_requirement=r["verification_requirement"],
                        max_retries=int(r["max_retries"]),
                        status=r["status"],
                        attempts=int(r["attempts"]),
                        output=json.loads(r["output_json"]),
                        error=r["error"],
                    )
                    for r in rows
                ]
                task_obj = self.get_task(task_id)
                return ExecutionPlan(
                    plan_id=p["plan_id"],
                    task_id=p["task_id"],
                    objective=task_obj.objective if task_obj else "",
                    strategy=ExecutionStrategy(p["strategy"]),
                    steps=steps,
                    required_capabilities=json.loads(p["required_capabilities_json"]),
                    blocked_reasons=json.loads(p["blocked_reasons_json"]),
                    created_at=p["created_at"],
                )
        except Exception as exc:
            raise SwarmValidationError(f"Corrupted execution plan checkpoint for {task_id!r}: {exc}") from exc

    def _update_step_locked(self, step_id: str, *, status: str, attempts: int, output: Dict[str, Any], error: str) -> None:
        self._conn.execute(
            "UPDATE swarm_task_steps SET status = ?, attempts = ?, output_json = ?, error = ? WHERE step_id = ?",
            (status, int(attempts), json.dumps(output), str(error)[:400], step_id),
        )

    def cancel_task(self, task_id: str, *, reason: str = "Cancelled by user") -> SwarmTask:
        task = self.get_task(task_id)
        if task is None:
            raise SwarmValidationError(f"Unknown task_id: {task_id!r}")
        if task.status in (TaskLifecycleState.COMPLETED, TaskLifecycleState.CANCELLED):
            return task
        res = self.transition_task(task_id, TaskLifecycleState.CANCELLED, reason=reason)
        self.board.post(
            task_id=task_id,
            source_agent_id="system",
            target_agent_id="agent_coordinator",
            message_type="TASK_CANCELLED",
            payload={"reason": reason},
        )
        return res

    @contextmanager
    def _exclusive_task_execution(self, task_id: str) -> Iterator[None]:
        """Per-task non-reentrant execution/resume claim allowing unrelated tasks concurrently."""
        with self._task_locks_guard:
            if task_id in self._active_exec_tasks:
                raise SwarmValidationError(
                    f"Task {task_id!r} already has an active execution or resume operation in progress."
                )
            self._active_exec_tasks.add(task_id)
            tlock = self._task_locks.get(task_id)
            if tlock is None:
                tlock = threading.RLock()
                self._task_locks[task_id] = tlock
        tlock.acquire()
        try:
            yield
        finally:
            try:
                tlock.release()
            finally:
                with self._task_locks_guard:
                    self._active_exec_tasks.discard(task_id)

    def execute_task(
        self,
        task_id: str,
        executor: AgentExecutionAdapter,
        *,
        max_workers: int = 2,
    ) -> Dict[str, Any]:
        with self._exclusive_task_execution(task_id):
            return self._execute_task_unlocked(task_id, executor, max_workers=max_workers)

    def _execute_task_unlocked(
        self,
        task_id: str,
        executor: AgentExecutionAdapter,
        *,
        max_workers: int = 2,
    ) -> Dict[str, Any]:
        task = self.get_task(task_id)
        if task is None:
            raise SwarmValidationError(f"Unknown task_id: {task_id!r}")
        plan = self.get_execution_plan(task_id)
        if plan is None:
            raise SwarmValidationError(f"Task {task_id!r} has no execution plan.")
        if task.status == TaskLifecycleState.READY:
            task = self.transition_task(task_id, TaskLifecycleState.RUNNING, reason="Starting execution")
        elif task.status != TaskLifecycleState.RUNNING:
            raise SwarmValidationError(f"Task {task_id!r} is in {task.status.value}; expected READY or RUNNING.")

        prior_outputs: Dict[str, Any] = {
            s.step_id: s.output for s in plan.steps if s.status == "COMPLETED"
        }
        completed_count = len(prior_outputs)
        any_failed = False

        def _run_single_step(step: ExecutionStep) -> Tuple[str, bool, Optional[Dict[str, Any]], int, str]:
            ag = self.registry.get_agent(step.assigned_agent_id)
            if ag is None or not self.registry.is_agent_enabled(ag.agent_id):
                with self._lock, self._conn:
                    self._update_step_locked(step.step_id, status="FAILED", attempts=step.attempts, output={}, error="Agent unavailable")
                return step.step_id, False, None, step.attempts, "Agent unavailable"

            self.board.post(
                task_id=task_id,
                source_agent_id="agent_coordinator",
                target_agent_id=ag.agent_id,
                message_type="TASK_ASSIGNED",
                payload={"step_id": step.step_id, "capability": step.required_capability},
            )

            attempts = step.attempts
            last_err = ""
            while attempts <= step.max_retries:
                attempts += 1
                try:
                    out = executor.execute_step(task=task, step=step, agent=ag, prior_outputs=dict(prior_outputs))
                    with self._lock, self._conn:
                        self._update_step_locked(step.step_id, status="COMPLETED", attempts=attempts, output=out, error="")
                    self.board.post(
                        task_id=task_id,
                        source_agent_id=ag.agent_id,
                        target_agent_id="agent_coordinator",
                        message_type="RESULT_READY",
                        payload={"step_id": step.step_id, "summary": str(out.get("summary") or "ok")},
                    )
                    return step.step_id, True, out, attempts, ""
                except Exception as exc:
                    last_err = str(exc)
                    self.board.post(
                        task_id=task_id,
                        source_agent_id=ag.agent_id,
                        target_agent_id="agent_coordinator",
                        message_type="TASK_FAILED",
                        payload={"step_id": step.step_id, "attempt": attempts, "error": last_err[:200]},
                    )
            with self._lock, self._conn:
                self._update_step_locked(step.step_id, status="FAILED", attempts=attempts, output={}, error=last_err)
            return step.step_id, False, None, attempts, last_err

        pending = [s for s in plan.steps if s.status != "COMPLETED"]
        use_parallel = (
            plan.strategy in (ExecutionStrategy.BOUNDED_PARALLEL, ExecutionStrategy.MIXED)
            and int(max_workers) > 1
            and len(pending) > 1
        )

        if use_parallel:
            import concurrent.futures

            remaining = list(pending)
            while remaining:
                cur_task = self.get_task(task_id)
                if cur_task is not None and cur_task.status == TaskLifecycleState.CANCELLED:
                    return {"task": cur_task.to_dict(), "cancelled": True, "outputs": prior_outputs}
                ready_wave = [s for s in remaining if all(dep in prior_outputs for dep in s.dependencies)]
                if not ready_wave:
                    any_failed = True
                    break
                with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, int(max_workers))) as pool:
                    futs = [pool.submit(_run_single_step, st) for st in ready_wave]
                    for fut in concurrent.futures.as_completed(futs):
                        sid, ok, out, _att, _err = fut.result()
                        if ok and out is not None:
                            prior_outputs[sid] = out
                            completed_count += 1
                        else:
                            any_failed = True
                done_ids = {s.step_id for s in ready_wave}
                remaining = [s for s in remaining if s.step_id not in done_ids]
                if any_failed:
                    break
        else:
            for step in pending:
                cur_task = self.get_task(task_id)
                if cur_task is not None and cur_task.status == TaskLifecycleState.CANCELLED:
                    return {"task": cur_task.to_dict(), "cancelled": True, "outputs": prior_outputs}
                if any(dep not in prior_outputs for dep in step.dependencies):
                    any_failed = True
                    continue
                sid, ok, out, _att, _err = _run_single_step(step)
                if ok and out is not None:
                    prior_outputs[sid] = out
                    completed_count += 1
                else:
                    any_failed = True

        # Check monitor rules
        updated_plan = self.get_execution_plan(task_id)
        step_dicts = [s.to_dict() for s in updated_plan.steps] if updated_plan else []
        msg_dicts = [m.to_dict() for m in self.board.list_messages(task_id)]
        alerts = self.monitor.evaluate_task(task_id=task_id, task_status="RUNNING", steps=step_dicts, messages=msg_dicts)

        if any_failed:
            terminal = TaskLifecycleState.PARTIALLY_COMPLETED if completed_count > 0 else TaskLifecycleState.FAILED
            final_task = self.transition_task(
                task_id,
                terminal,
                reason=f"Execution stopped with failures (completed {completed_count}/{len(step_dicts)})",
                completion_summary=f"Completed {completed_count}/{len(step_dicts)} steps.",
            )
            return {"task": final_task.to_dict(), "alerts": [a.to_dict() for a in alerts], "outputs": prior_outputs}

        # Independent read-only Verification step (never self-approved by coding step)
        verifier_ag = self.registry.get_agent("agent_verifier")
        if verifier_ag is None or not verifier_ag.permission_profile.read_only:
            raise SwarmValidationError("Read-only Verifier agent is missing or invalid.")

        self.transition_task(task_id, TaskLifecycleState.VERIFYING, reason="Independent verifier reviewing evidence")
        self.board.post(
            task_id=task_id,
            source_agent_id="agent_coordinator",
            target_agent_id=verifier_ag.agent_id,
            message_type="VERIFICATION_REQUESTED",
            payload={"completed_steps": list(prior_outputs.keys())},
        )

        # Evaluate aggregated evidence strictly via existing PEI VerificationEvaluator
        all_syntax = all(bool(o.get("syntax_passed", True)) for o in prior_outputs.values())
        all_sec = all(bool(o.get("security_passed", True)) for o in prior_outputs.values())
        all_tests = all(bool(o.get("tests_passed", False)) for o in prior_outputs.values()) if any(
            "tests_passed" in o for o in prior_outputs.values()
        ) else False
        all_reqs = all(bool(o.get("requirements_checked", False)) for o in prior_outputs.values())
        assessment: VerificationAssessment = self.verifier_eval.evaluate(
            code_generated=True,
            files_written=True,
            syntax_passed=all_syntax,
            security_passed=all_sec,
            integrated=True,
            unit_tests_passed=all_tests,
            integration_or_regression_passed=all_tests,
            requirements_checked=all_reqs,
        )
        outcome = "PASSED" if assessment.highest_state_reached in ("Verified", "Accepted") and not assessment.unresolved_defects else "INCOMPLETE"
        report_id = f"svrep_{uuid.uuid4().hex[:10]}"
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO swarm_verification_reports (
                    report_id, task_id, verifier_agent_id, outcome, highest_state_reached, summary, report_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    task_id,
                    verifier_ag.agent_id,
                    outcome,
                    assessment.highest_state_reached,
                    assessment.honest_verdict_summary,
                    json.dumps(assessment.to_dict()),
                    utc_now_iso(),
                ),
            )

        self.board.post(
            task_id=task_id,
            source_agent_id=verifier_ag.agent_id,
            target_agent_id="agent_coordinator",
            message_type="VERIFICATION_RESULT",
            payload={"report_id": report_id, "outcome": outcome, "state": assessment.highest_state_reached},
        )

        if outcome == "PASSED":
            final_task = self.transition_task(
                task_id,
                TaskLifecycleState.COMPLETED,
                reason="Independent verification PASSED",
                completion_summary=assessment.honest_verdict_summary,
                verification_status="PASSED",
            )
        else:
            final_task = self.transition_task(
                task_id,
                TaskLifecycleState.PARTIALLY_COMPLETED,
                reason=f"Verification incomplete ({assessment.highest_state_reached})",
                completion_summary=assessment.honest_verdict_summary,
                verification_status=outcome,
            )

        return {
            "task": final_task.to_dict(),
            "verification": {"report_id": report_id, "outcome": outcome, **assessment.to_dict()},
            "alerts": [a.to_dict() for a in alerts],
            "outputs": prior_outputs,
        }

    def get_verification_report(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM swarm_verification_reports WHERE task_id = ? ORDER BY rowid DESC LIMIT 1",
                (task_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "report_id": row["report_id"],
                "task_id": row["task_id"],
                "verifier_agent_id": row["verifier_agent_id"],
                "outcome": row["outcome"],
                "highest_state_reached": row["highest_state_reached"],
                "summary": row["summary"],
                "details": json.loads(row["report_json"]),
                "created_at": row["created_at"],
            }

    def mark_interrupted(self, task_id: str, *, reason: str = "Remote session expired or interrupted") -> SwarmTask:
        """
        Safely transitions an in-flight task to PARTIALLY_COMPLETED (if steps finished)
        or WAITING_FOR_RESOURCE so completed checkpoints are preserved for resume_task().
        """
        task = self.get_task(task_id)
        if task is None:
            raise SwarmValidationError(f"Unknown task_id: {task_id!r}")
        if task.status in (TaskLifecycleState.COMPLETED, TaskLifecycleState.CANCELLED):
            return task
        plan = self.get_execution_plan(task_id)
        completed_steps = sum(1 for s in (plan.steps if plan else []) if s.status == "COMPLETED")
        if task.status == TaskLifecycleState.RUNNING:
            target = (
                TaskLifecycleState.PARTIALLY_COMPLETED
                if completed_steps > 0
                else TaskLifecycleState.WAITING_FOR_RESOURCE
            )
            updated = self.transition_task(task_id, target, reason=reason)
        else:
            updated = task
        self.board.post(
            task_id=task_id,
            source_agent_id="system",
            target_agent_id="agent_coordinator",
            message_type="BLOCKED",
            payload={"reason": reason[:240], "completed_steps": completed_steps},
        )
        return updated

    def resume_task(
        self,
        task_id: str,
        executor: AgentExecutionAdapter,
        *,
        consent_checker: Optional[Callable[[SwarmTask, ExecutionStep, LogicalAgentDefinition], None]] = None,
        max_workers: int = 2,
    ) -> Dict[str, Any]:
        """
        Stage 27A/29 FND-26-05 + FND-28-03 Persistent Task Recovery & Resume.
        Acquires exclusive per-task recovery lock, validates lifecycle/dependencies/permissions/consent,
        resets only incomplete steps, skips already-completed steps without duplication, and resumes safely.
        """
        with self._exclusive_task_execution(task_id):
            task = self.get_task(task_id)
            if task is None:
                raise SwarmValidationError(f"Unknown task_id: {task_id!r}")
            if task.status in (TaskLifecycleState.COMPLETED, TaskLifecycleState.CANCELLED):
                raise SwarmValidationError(
                    f"Task {task_id!r} is already in terminal state {task.status.value} and cannot resume."
                )
            if task.status == TaskLifecycleState.RUNNING:
                raise SwarmValidationError(
                    f"Task {task_id!r} is currently RUNNING and cannot be resumed concurrently."
                )
            plan = self.get_execution_plan(task_id)
            if plan is None:
                raise SwarmValidationError(f"Cannot resume task {task_id!r}: execution plan checkpoint missing.")

            self.validate_plan_dag(plan.steps)
            completed_ids = {s.step_id for s in plan.steps if s.status == "COMPLETED"}
            step_ids = {s.step_id for s in plan.steps}
            for step in plan.steps:
                if step.step_id in completed_ids:
                    continue
                for dep in step.dependencies:
                    if dep not in step_ids:
                        raise SwarmValidationError(f"Corrupted checkpoint: unknown dependency {dep!r} on step {step.step_id!r}.")
                ag = self.registry.get_agent(step.assigned_agent_id)
                if ag is None or not self.registry.is_agent_enabled(ag.agent_id):
                    raise SwarmValidationError(f"Cannot resume step {step.step_id!r}: agent {step.assigned_agent_id!r} unavailable.")
                if ag.role == "verifier" and not ag.permission_profile.read_only:
                    raise SwarmValidationError("Verifier role invariant violated on resume.")
                if ag.role == "monitor" and ag.provider_compatibility.requires_llm:
                    raise SwarmValidationError("Monitor role invariant violated on resume.")
                if consent_checker is not None:
                    consent_checker(task, step, ag)

            with self._lock, self._conn:
                self._conn.execute(
                    "UPDATE swarm_task_steps SET status = 'PENDING', attempts = 0, error = '' WHERE task_id = ? AND status != 'COMPLETED'",
                    (task_id,),
                )

            if task.status in (
                TaskLifecycleState.PARTIALLY_COMPLETED,
                TaskLifecycleState.BLOCKED,
                TaskLifecycleState.FAILED,
                TaskLifecycleState.WAITING_FOR_RESOURCE,
            ):
                self.transition_task(
                    task_id,
                    TaskLifecycleState.READY,
                    reason=f"Checkpoint validated; resuming ({len(completed_ids)}/{len(plan.steps)} completed skipped)",
                )
            self.board.post(
                task_id=task_id,
                source_agent_id="agent_coordinator",
                target_agent_id="agent_coordinator",
                message_type="TASK_STARTED",
                payload={"resumed": True, "skipped_completed_steps": sorted(completed_ids)},
            )
            res = self._execute_task_unlocked(task_id, executor, max_workers=max_workers)
            if isinstance(res, dict):
                res["resumed"] = True
                res["skipped_completed_steps"] = sorted(completed_ids)
            return res
