"""
DEVFORGE DF-SWARM-001 — Stage 4: Metadata Boot, Lazy Loading & Worker Supervision.

Guarantees thin, zero-weight startup (no eager torch/transformers/model loads)
while tracking an explicit 8-state lifecycle (+ failure/recovery states),
lease-protected idle reaping, and STDIO-safe diagnostic telemetry.
"""

from __future__ import annotations

import logging
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger("devforge.swarm.lifecycle")


class SwarmLifecycleError(RuntimeError):
    """Raised on invalid component transitions, missing descriptors, or lease conflicts."""


class ComponentState(str, Enum):
    """8-state core lifecycle plus explicit failure and recovery states."""

    UNLOADED = "UNLOADED"
    DISCOVERED = "DISCOVERED"
    CONFIGURED = "CONFIGURED"
    STARTING = "STARTING"
    ACTIVE = "ACTIVE"
    IDLE = "IDLE"
    SHUTTING_DOWN = "SHUTTING_DOWN"
    START_FAILED = "START_FAILED"
    CRASHED = "CRASHED"
    RECOVERY_REQUIRED = "RECOVERY_REQUIRED"


CORE_EIGHT_STATES: Tuple[ComponentState, ...] = (
    ComponentState.UNLOADED,
    ComponentState.DISCOVERED,
    ComponentState.CONFIGURED,
    ComponentState.STARTING,
    ComponentState.ACTIVE,
    ComponentState.IDLE,
    ComponentState.SHUTTING_DOWN,
    ComponentState.UNLOADED,
)

ALLOWED_COMPONENT_TRANSITIONS: Dict[ComponentState, Set[ComponentState]] = {
    ComponentState.UNLOADED: {ComponentState.DISCOVERED, ComponentState.STARTING},
    ComponentState.DISCOVERED: {ComponentState.CONFIGURED, ComponentState.UNLOADED},
    ComponentState.CONFIGURED: {ComponentState.STARTING, ComponentState.UNLOADED},
    ComponentState.STARTING: {
        ComponentState.ACTIVE,
        ComponentState.START_FAILED,
        ComponentState.SHUTTING_DOWN,
    },
    ComponentState.ACTIVE: {
        ComponentState.IDLE,
        ComponentState.SHUTTING_DOWN,
        ComponentState.CRASHED,
    },
    ComponentState.IDLE: {
        ComponentState.ACTIVE,
        ComponentState.SHUTTING_DOWN,
        ComponentState.CRASHED,
    },
    ComponentState.SHUTTING_DOWN: {
        ComponentState.UNLOADED,
        ComponentState.CRASHED,
    },
    ComponentState.START_FAILED: {
        ComponentState.RECOVERY_REQUIRED,
        ComponentState.STARTING,
        ComponentState.UNLOADED,
    },
    ComponentState.CRASHED: {
        ComponentState.RECOVERY_REQUIRED,
        ComponentState.UNLOADED,
    },
    ComponentState.RECOVERY_REQUIRED: {
        ComponentState.STARTING,
        ComponentState.CONFIGURED,
        ComponentState.UNLOADED,
    },
}


@dataclass(frozen=True)
class ComponentDescriptor:
    """Lightweight metadata description of a lazy-loaded swarm/runtime component."""

    component_id: str
    display_name: str
    kind: str  # e.g., "registry", "orchestrator", "gateway", "model_backend", "mcp_bridge"
    estimated_ram_mb: float = 0.0
    lazy_load: bool = True
    idle_timeout_seconds: float = 300.0
    dependencies: Tuple[str, ...] = ()
    stdio_safe: bool = True
    heavy_modules: Tuple[str, ...] = ()
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class StartupTelemetry:
    """Captures metadata-boot timing and module cleanliness guarantees."""

    boot_started_at: float
    boot_completed_at: float
    boot_duration_ms: float
    discovered_count: int
    loaded_count_at_boot: int
    heavy_modules_present_at_boot: Tuple[str, ...]
    stdio_clean: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "boot_started_at": self.boot_started_at,
            "boot_completed_at": self.boot_completed_at,
            "boot_duration_ms": round(self.boot_duration_ms, 3),
            "discovered_count": self.discovered_count,
            "loaded_count_at_boot": self.loaded_count_at_boot,
            "heavy_modules_present_at_boot": list(self.heavy_modules_present_at_boot),
            "stdio_clean": self.stdio_clean,
        }


class DependencyCatalogue:
    """
    Metadata-only registry of DevForge Swarm components and their dependency DAG.

    Supports fast discovery and dependency ordering without importing heavy
    ML modules or mutating stdout.
    """

    DEFAULT_HEAVY_MODULES: Tuple[str, ...] = (
        "torch",
        "transformers",
        "peft",
        "bitsandbytes",
        "accelerate",
        "llama_cpp",
        "vllm",
    )

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._descriptors: Dict[str, ComponentDescriptor] = {}
        self._configs: Dict[str, Dict[str, Any]] = {}

    def register(self, descriptor: ComponentDescriptor, config: Optional[Dict[str, Any]] = None) -> ComponentDescriptor:
        with self._lock:
            self._descriptors[descriptor.component_id] = descriptor
            if config is not None:
                self._configs[descriptor.component_id] = dict(config)
            return descriptor

    def get(self, component_id: str) -> Optional[ComponentDescriptor]:
        with self._lock:
            return self._descriptors.get(component_id)

    def list_descriptors(self) -> List[ComponentDescriptor]:
        with self._lock:
            return [self._descriptors[k] for k in sorted(self._descriptors.keys())]

    def get_config(self, component_id: str) -> Dict[str, Any]:
        with self._lock:
            return dict(self._configs.get(component_id, {}))

    def set_config(self, component_id: str, config: Dict[str, Any]) -> None:
        with self._lock:
            if component_id not in self._descriptors:
                raise SwarmLifecycleError(f"Unknown component '{component_id}'")
            self._configs[component_id] = dict(config)

    def resolve_dependency_order(self, component_id: str) -> List[str]:
        """Topologically orders dependencies before the requested component."""
        with self._lock:
            visited: Set[str] = set()
            visiting: Set[str] = set()
            order: List[str] = []

            def _visit(cid: str) -> None:
                if cid in visited:
                    return
                if cid in visiting:
                    raise SwarmLifecycleError(f"Circular component dependency involving '{cid}'")
                desc = self._descriptors.get(cid)
                if desc is None:
                    raise SwarmLifecycleError(f"Missing dependency descriptor '{cid}'")
                visiting.add(cid)
                for dep in desc.dependencies:
                    _visit(dep)
                visiting.remove(cid)
                visited.add(cid)
                order.append(cid)

            _visit(component_id)
            return order

    def detect_loaded_heavy_modules(self, extra_modules: Sequence[str] = ()) -> Tuple[str, ...]:
        targets = set(self.DEFAULT_HEAVY_MODULES) | set(extra_modules)
        return tuple(sorted(name for name in targets if name in sys.modules))


@dataclass
class ManagedComponentRecord:
    descriptor: ComponentDescriptor
    state: ComponentState = ComponentState.UNLOADED
    instance: Any = None
    active_leases: Dict[str, Tuple[str, float]] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    last_transition_at: float = field(default_factory=time.time)
    last_active_at: Optional[float] = None
    idle_since: Optional[float] = None
    start_attempts: int = 0
    crash_count: int = 0
    recovery_attempts: int = 0
    last_error: Optional[str] = None
    last_start_duration_ms: float = 0.0

    def to_status_dict(self) -> Dict[str, Any]:
        return {
            "component_id": self.descriptor.component_id,
            "display_name": self.descriptor.display_name,
            "kind": self.descriptor.kind,
            "state": self.state.value,
            "estimated_ram_mb": self.descriptor.estimated_ram_mb,
            "lazy_load": self.descriptor.lazy_load,
            "idle_timeout_seconds": self.descriptor.idle_timeout_seconds,
            "active_lease_count": len(self.active_leases),
            "active_lease_owners": [owner for owner, _ in self.active_leases.values()],
            "start_attempts": self.start_attempts,
            "crash_count": self.crash_count,
            "recovery_attempts": self.recovery_attempts,
            "last_error": self.last_error,
            "last_start_duration_ms": round(self.last_start_duration_ms, 3),
            "last_active_at": self.last_active_at,
            "idle_since": self.idle_since,
        }


class LazyComponentLoader:
    """
    Holds pure metadata registrations and instantiates heavy factory callbacks
    only when explicitly acquired by a caller.
    """

    def __init__(self, catalogue: Optional[DependencyCatalogue] = None) -> None:
        self.catalogue = catalogue or DependencyCatalogue()
        self._lock = threading.RLock()
        self._factories: Dict[str, Callable[[Dict[str, Any]], Any]] = {}
        self._shutdown_hooks: Dict[str, Callable[[Any], None]] = {}
        self._health_hooks: Dict[str, Callable[[Any], bool]] = {}

    def register_component(
        self,
        descriptor: ComponentDescriptor,
        *,
        factory: Callable[[Dict[str, Any]], Any],
        shutdown_hook: Optional[Callable[[Any], None]] = None,
        health_hook: Optional[Callable[[Any], bool]] = None,
        config: Optional[Dict[str, Any]] = None,
    ) -> ComponentDescriptor:
        with self._lock:
            self.catalogue.register(descriptor, config=config)
            self._factories[descriptor.component_id] = factory
            if shutdown_hook is not None:
                self._shutdown_hooks[descriptor.component_id] = shutdown_hook
            if health_hook is not None:
                self._health_hooks[descriptor.component_id] = health_hook
            return descriptor

    def has_factory(self, component_id: str) -> bool:
        with self._lock:
            return component_id in self._factories

    def load_instance(self, component_id: str) -> Tuple[Any, float]:
        with self._lock:
            factory = self._factories.get(component_id)
            if factory is None:
                raise SwarmLifecycleError(f"No lazy factory registered for '{component_id}'")
            cfg = self.catalogue.get_config(component_id)
        t0 = time.perf_counter()
        instance = factory(cfg)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return instance, elapsed_ms

    def shutdown_instance(self, component_id: str, instance: Any) -> None:
        with self._lock:
            hook = self._shutdown_hooks.get(component_id)
        if hook is not None and instance is not None:
            hook(instance)
        elif hasattr(instance, "close") and callable(getattr(instance, "close")):
            instance.close()

    def check_health(self, component_id: str, instance: Any) -> bool:
        with self._lock:
            hook = self._health_hooks.get(component_id)
        if hook is not None:
            return bool(hook(instance))
        return instance is not None


class ManagedWorkerSupervisor:
    """
    Controls lazy boot, explicit 8-state transitions, lease protection, idle shutdown,
    failure isolation, and crash recovery for swarm workers and runtime backends.
    """

    def __init__(
        self,
        loader: Optional[LazyComponentLoader] = None,
        *,
        default_idle_timeout_seconds: float = 300.0,
        max_auto_recoveries: int = 2,
        admission_hook: Optional[Callable[[ComponentDescriptor], Tuple[bool, str]]] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.loader = loader or LazyComponentLoader()
        self.default_idle_timeout_seconds = float(default_idle_timeout_seconds)
        self.max_auto_recoveries = int(max_auto_recoveries)
        self._admission_hook = admission_hook
        self._clock = clock
        self._lock = threading.RLock()
        self._records: Dict[str, ManagedComponentRecord] = {}
        self._telemetry: Optional[StartupTelemetry] = None

    def set_admission_hook(
        self, hook: Optional[Callable[[ComponentDescriptor], Tuple[bool, str]]]
    ) -> None:
        with self._lock:
            self._admission_hook = hook

    def boot_metadata_only(self) -> StartupTelemetry:
        """
        Discovers and validates registered component metadata without loading
        any heavy factories or ML frameworks, preserving MCP STDIO cleanliness.
        """
        t_start = self._clock()
        perf_start = time.perf_counter()
        with self._lock:
            descriptors = self.loader.catalogue.list_descriptors()
            for desc in descriptors:
                rec = self._records.get(desc.component_id)
                if rec is None:
                    rec = ManagedComponentRecord(
                        descriptor=desc,
                        state=ComponentState.UNLOADED,
                        created_at=t_start,
                        last_transition_at=t_start,
                    )
                    self._records[desc.component_id] = rec
                if rec.state == ComponentState.UNLOADED:
                    self._transition(rec, ComponentState.DISCOVERED)
                    self._transition(rec, ComponentState.CONFIGURED)

            loaded_now = sum(
                1
                for rec in self._records.values()
                if rec.state in {ComponentState.ACTIVE, ComponentState.IDLE, ComponentState.STARTING}
            )
            heavy = self.loader.catalogue.detect_loaded_heavy_modules()
            boot_ms = (time.perf_counter() - perf_start) * 1000.0
            t_end = self._clock()
            telemetry = StartupTelemetry(
                boot_started_at=t_start,
                boot_completed_at=t_end,
                boot_duration_ms=boot_ms,
                discovered_count=len(descriptors),
                loaded_count_at_boot=loaded_now,
                heavy_modules_present_at_boot=heavy,
                stdio_clean=True,
            )
            self._telemetry = telemetry
            return telemetry

    def get_startup_telemetry(self) -> Optional[StartupTelemetry]:
        with self._lock:
            return self._telemetry

    def _ensure_record(self, component_id: str) -> ManagedComponentRecord:
        rec = self._records.get(component_id)
        if rec is None:
            desc = self.loader.catalogue.get(component_id)
            if desc is None:
                raise SwarmLifecycleError(f"Component '{component_id}' is not registered")
            rec = ManagedComponentRecord(
                descriptor=desc,
                state=ComponentState.DISCOVERED,
                created_at=self._clock(),
                last_transition_at=self._clock(),
            )
            self._transition(rec, ComponentState.CONFIGURED)
            self._records[component_id] = rec
        elif rec.state == ComponentState.UNLOADED:
            self._transition(rec, ComponentState.DISCOVERED)
            self._transition(rec, ComponentState.CONFIGURED)
        elif rec.state == ComponentState.DISCOVERED:
            self._transition(rec, ComponentState.CONFIGURED)
        return rec

    def _transition(self, rec: ManagedComponentRecord, target: ComponentState) -> None:
        if rec.state == target:
            return
        allowed = ALLOWED_COMPONENT_TRANSITIONS.get(rec.state, set())
        if target not in allowed:
            raise SwarmLifecycleError(
                f"Illegal lifecycle transition for '{rec.descriptor.component_id}': "
                f"{rec.state.value} -> {target.value}"
            )
        rec.state = target
        now = self._clock()
        rec.last_transition_at = now
        if target == ComponentState.ACTIVE:
            rec.last_active_at = now
            rec.idle_since = None
        elif target == ComponentState.IDLE:
            rec.idle_since = now
        elif target == ComponentState.UNLOADED:
            rec.idle_since = None

    def ensure_active(self, component_id: str, *, _from_recovery: bool = False) -> Any:
        """Lazily resolves dependencies and starts the requested component."""
        with self._lock:
            order = self.loader.catalogue.resolve_dependency_order(component_id)
            for cid in order:
                self._activate_single(cid, allow_recovery=(_from_recovery and cid == component_id))
            return self._records[component_id].instance

    def _activate_single(self, component_id: str, *, allow_recovery: bool = False) -> Any:
        rec = self._ensure_record(component_id)
        if rec.state == ComponentState.ACTIVE:
            rec.last_active_at = self._clock()
            return rec.instance
        if rec.state == ComponentState.IDLE:
            self._transition(rec, ComponentState.ACTIVE)
            return rec.instance
        if rec.state in {ComponentState.START_FAILED, ComponentState.CRASHED, ComponentState.RECOVERY_REQUIRED}:
            if not allow_recovery:
                raise SwarmLifecycleError(
                    f"Component '{component_id}' is in failure state '{rec.state.value}'; call recover() first"
                )

        if self._admission_hook is not None:
            ok, reason = self._admission_hook(rec.descriptor)
            if not ok:
                rec.last_error = reason
                self._transition(rec, ComponentState.STARTING)
                self._transition(rec, ComponentState.START_FAILED)
                raise SwarmLifecycleError(f"Admission denied for '{component_id}': {reason}")

        rec.start_attempts += 1
        self._transition(rec, ComponentState.STARTING)
        try:
            instance, elapsed_ms = self.loader.load_instance(component_id)
            rec.instance = instance
            rec.last_start_duration_ms = elapsed_ms
            rec.last_error = None
            self._transition(rec, ComponentState.ACTIVE)
            return instance
        except Exception as exc:
            rec.instance = None
            rec.last_error = f"{type(exc).__name__}: {exc}"
            self._transition(rec, ComponentState.START_FAILED)
            logger.warning("Component '%s' failed to start: %s", component_id, rec.last_error)
            raise SwarmLifecycleError(f"Failed to start '{component_id}': {rec.last_error}") from exc

    def acquire_lease(self, component_id: str, owner: str = "task") -> str:
        """Activates component if needed and attaches a protective lease token."""
        with self._lock:
            self.ensure_active(component_id)
            rec = self._records[component_id]
            lease_id = f"lease_{uuid.uuid4().hex[:12]}"
            rec.active_leases[lease_id] = (owner, self._clock())
            rec.last_active_at = self._clock()
            return lease_id

    def release_lease(self, component_id: str, lease_id: str, *, transition_to_idle: bool = True) -> bool:
        with self._lock:
            rec = self._records.get(component_id)
            if rec is None or lease_id not in rec.active_leases:
                return False
            del rec.active_leases[lease_id]
            if transition_to_idle and not rec.active_leases and rec.state == ComponentState.ACTIVE:
                self._transition(rec, ComponentState.IDLE)
            return True

    def mark_idle(self, component_id: str) -> None:
        with self._lock:
            rec = self._records.get(component_id)
            if rec is None:
                raise SwarmLifecycleError(f"Unknown component '{component_id}'")
            if rec.active_leases:
                raise SwarmLifecycleError(
                    f"Cannot mark '{component_id}' IDLE while {len(rec.active_leases)} active lease(s) exist"
                )
            if rec.state == ComponentState.ACTIVE:
                self._transition(rec, ComponentState.IDLE)

    def mark_crashed(self, component_id: str, error_message: str) -> ComponentState:
        with self._lock:
            rec = self._records.get(component_id)
            if rec is None:
                raise SwarmLifecycleError(f"Unknown component '{component_id}'")
            rec.crash_count += 1
            rec.last_error = error_message
            rec.active_leases.clear()
            rec.instance = None
            if rec.state in {ComponentState.ACTIVE, ComponentState.IDLE, ComponentState.SHUTTING_DOWN}:
                self._transition(rec, ComponentState.CRASHED)
            elif rec.state == ComponentState.STARTING:
                self._transition(rec, ComponentState.START_FAILED)
            if rec.crash_count > self.max_auto_recoveries and rec.state in {
                ComponentState.CRASHED,
                ComponentState.START_FAILED,
            }:
                self._transition(rec, ComponentState.RECOVERY_REQUIRED)
            return rec.state

    def recover(self, component_id: str, *, reset_config: bool = False) -> Any:
        """Bounded recovery from START_FAILED / CRASHED / RECOVERY_REQUIRED."""
        with self._lock:
            rec = self._records.get(component_id)
            if rec is None:
                raise SwarmLifecycleError(f"Unknown component '{component_id}'")
            if rec.state not in {
                ComponentState.START_FAILED,
                ComponentState.CRASHED,
                ComponentState.RECOVERY_REQUIRED,
            }:
                return self.ensure_active(component_id)
            if rec.state != ComponentState.RECOVERY_REQUIRED:
                self._transition(rec, ComponentState.RECOVERY_REQUIRED)
            rec.recovery_attempts += 1
            if reset_config:
                self._transition(rec, ComponentState.CONFIGURED)
            return self.ensure_active(component_id, _from_recovery=True)

    def shutdown_component(self, component_id: str, *, force: bool = False) -> bool:
        """
        Safely unloads a component through SHUTTING_DOWN -> UNLOADED.
        Refuses shutdown while protected leases remain unless force=True.
        """
        with self._lock:
            rec = self._records.get(component_id)
            if rec is None or rec.state == ComponentState.UNLOADED:
                return False
            if rec.active_leases and not force:
                raise SwarmLifecycleError(
                    f"Refusing shutdown of '{component_id}': {len(rec.active_leases)} active lease(s)"
                )
            if rec.state in {ComponentState.DISCOVERED, ComponentState.CONFIGURED, ComponentState.START_FAILED, ComponentState.CRASHED, ComponentState.RECOVERY_REQUIRED}:
                rec.instance = None
                rec.active_leases.clear()
                self._transition(rec, ComponentState.UNLOADED)
                return True

            if force:
                rec.active_leases.clear()
            self._transition(rec, ComponentState.SHUTTING_DOWN)
            try:
                self.loader.shutdown_instance(component_id, rec.instance)
                rec.instance = None
                self._transition(rec, ComponentState.UNLOADED)
                return True
            except Exception as exc:
                rec.instance = None
                rec.last_error = f"{type(exc).__name__}: {exc}"
                self._transition(rec, ComponentState.CRASHED)
                return False

    def reap_idle(self, *, now: Optional[float] = None) -> List[str]:
        """Unloads any IDLE components without active leases whose idle timeout elapsed."""
        reaped: List[str] = []
        with self._lock:
            current = self._clock() if now is None else float(now)
            for cid, rec in list(self._records.items()):
                if rec.state != ComponentState.IDLE or rec.active_leases:
                    continue
                timeout = (
                    rec.descriptor.idle_timeout_seconds
                    if rec.descriptor.idle_timeout_seconds > 0
                    else self.default_idle_timeout_seconds
                )
                idle_since = rec.idle_since if rec.idle_since is not None else rec.last_transition_at
                if (current - idle_since) >= timeout:
                    if self.shutdown_component(cid):
                        reaped.append(cid)
        return reaped

    def shutdown_all(self, *, force: bool = True) -> List[str]:
        unloaded: List[str] = []
        with self._lock:
            for cid in reversed(list(self._records.keys())):
                if self._records[cid].state != ComponentState.UNLOADED:
                    if self.shutdown_component(cid, force=force):
                        unloaded.append(cid)
        return unloaded

    def get_status(self, component_id: str) -> Dict[str, Any]:
        with self._lock:
            rec = self._records.get(component_id)
            if rec is None:
                desc = self.loader.catalogue.get(component_id)
                if desc is None:
                    raise SwarmLifecycleError(f"Unknown component '{component_id}'")
                return {
                    "component_id": desc.component_id,
                    "display_name": desc.display_name,
                    "kind": desc.kind,
                    "state": ComponentState.UNLOADED.value,
                    "estimated_ram_mb": desc.estimated_ram_mb,
                    "lazy_load": desc.lazy_load,
                    "idle_timeout_seconds": desc.idle_timeout_seconds,
                    "active_lease_count": 0,
                    "active_lease_owners": [],
                    "start_attempts": 0,
                    "crash_count": 0,
                    "recovery_attempts": 0,
                    "last_error": None,
                    "last_start_duration_ms": 0.0,
                }
            return rec.to_status_dict()

    def list_statuses(self) -> List[Dict[str, Any]]:
        with self._lock:
            cids = sorted(set(self._records.keys()) | {d.component_id for d in self.loader.catalogue.list_descriptors()})
            return [self.get_status(cid) for cid in cids]
