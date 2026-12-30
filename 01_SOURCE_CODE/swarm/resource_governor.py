"""
DEVFORGE DF-SWARM-001 — Stage 5: Adaptive Resource Governor.

Wraps `inference.resource_monitor.ResourceMonitor` to govern swarm concurrency,
model/component admission, memory pressure hysteresis, P0..P2 priority
admission, and shared runtime memory accounting without exceeding safe host limits.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple

from inference.config_schema import HardwareMemoryProfile
from inference.resource_monitor import ResourceMonitor

from .lifecycle import ComponentDescriptor


class ResourceProfile(str, Enum):
    LOW_RESOURCE = "LOW_RESOURCE"
    STANDARD = "STANDARD"
    HIGH_PERFORMANCE = "HIGH_PERFORMANCE"
    AUTO = "AUTO"


class PressureLevel(str, Enum):
    NORMAL = "NORMAL"
    ELEVATED = "ELEVATED"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AdmissionDecisionType(str, Enum):
    ALLOW = "ALLOW"
    WAIT = "WAIT"
    DEFER = "DEFER"
    YIELD = "YIELD"
    SHUTDOWN_IDLE = "SHUTDOWN_IDLE"
    REJECT_UNSAFE = "REJECT_UNSAFE"


class PriorityBand(int, Enum):
    P0 = 0  # Critical verification / user cancel / core safety
    P1 = 1  # Active coding / planning / debugging
    P2 = 2  # Background synthesis / non-urgent indexing


@dataclass(frozen=True)
class ProfileLimits:
    profile: ResourceProfile
    max_concurrent_agents: int
    max_local_runtime_ram_mb: float
    idle_unload_seconds: float
    safety_margin_mb: float
    allow_local_large_models: bool


PROFILE_LIMITS: Dict[ResourceProfile, ProfileLimits] = {
    ResourceProfile.LOW_RESOURCE: ProfileLimits(
        profile=ResourceProfile.LOW_RESOURCE,
        max_concurrent_agents=1,
        max_local_runtime_ram_mb=1200.0,
        idle_unload_seconds=30.0,
        safety_margin_mb=512.0,
        allow_local_large_models=False,
    ),
    ResourceProfile.STANDARD: ProfileLimits(
        profile=ResourceProfile.STANDARD,
        max_concurrent_agents=3,
        max_local_runtime_ram_mb=4096.0,
        idle_unload_seconds=180.0,
        safety_margin_mb=1024.0,
        allow_local_large_models=True,
    ),
    ResourceProfile.HIGH_PERFORMANCE: ProfileLimits(
        profile=ResourceProfile.HIGH_PERFORMANCE,
        max_concurrent_agents=6,
        max_local_runtime_ram_mb=10240.0,
        idle_unload_seconds=600.0,
        safety_margin_mb=1536.0,
        allow_local_large_models=True,
    ),
}


@dataclass(frozen=True)
class AdmissionDecision:
    decision: AdmissionDecisionType
    reason: str
    effective_profile: ResourceProfile
    pressure_level: PressureLevel
    estimated_ram_mb: float
    available_ram_mb: float
    allocated_shared_ram_mb: float
    idle_reclaimable_ram_mb: float
    should_reclaim_idle: bool = False

    def is_permitted(self) -> bool:
        return self.decision in {AdmissionDecisionType.ALLOW, AdmissionDecisionType.SHUTDOWN_IDLE}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "decision": self.decision.value,
            "reason": self.reason,
            "effective_profile": self.effective_profile.value,
            "pressure_level": self.pressure_level.value,
            "estimated_ram_mb": round(self.estimated_ram_mb, 2),
            "available_ram_mb": round(self.available_ram_mb, 2),
            "allocated_shared_ram_mb": round(self.allocated_shared_ram_mb, 2),
            "idle_reclaimable_ram_mb": round(self.idle_reclaimable_ram_mb, 2),
            "should_reclaim_idle": self.should_reclaim_idle,
        }


@dataclass
class _SharedRuntimeAllocation:
    runtime_key: str
    ram_mb: float
    active_users: int = 0
    is_idle: bool = False
    is_local: bool = True
    updated_at: float = field(default_factory=time.time)


class ResourceGovernor:
    """
    Coordinates hardware-aware admission, hysteresis-stabilized pressure levels,
    P0..P2 priority gating, and deduplicated shared-runtime RAM accounting.
    """

    def __init__(
        self,
        *,
        profile: ResourceProfile = ResourceProfile.AUTO,
        resource_monitor: Optional[ResourceMonitor] = None,
        telemetry_provider: Optional[Callable[[], Dict[str, float]]] = None,
        hysteresis_hold_seconds: float = 5.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._configured_profile = profile
        self._monitor = resource_monitor or ResourceMonitor(HardwareMemoryProfile.STRICT_4GB)
        self._telemetry_provider = telemetry_provider
        self._hysteresis_hold_seconds = float(hysteresis_hold_seconds)
        self._clock = clock
        self._lock = threading.RLock()

        self._pressure: PressureLevel = PressureLevel.NORMAL
        self._pressure_changed_at: float = 0.0
        self._allocations: Dict[str, _SharedRuntimeAllocation] = {}
        self._active_agent_count: int = 0
        self._idle_reclaim_callbacks: List[Callable[[], int]] = []

    def _read_host_telemetry(self) -> Dict[str, float]:
        if self._telemetry_provider is not None:
            raw = dict(self._telemetry_provider())
            return {
                "total_ram_mb": float(raw.get("total_ram_mb", 4096.0)),
                "available_ram_mb": float(raw.get("available_ram_mb", 1024.0)),
                "ram_used_pct": float(raw.get("ram_used_pct", 75.0)),
                "cpu_percent": float(raw.get("cpu_percent", 25.0)),
            }
        import math

        snap = self._monitor.get_snapshot(probe_torch=False)
        raw_total_gb = getattr(snap, "total_ram_gb", None)
        raw_avail_gb = getattr(snap, "available_ram_gb", None)
        raw_used_pct = getattr(snap, "ram_used_percent", None)

        def _valid_num(val: Any) -> Optional[float]:
            if val is None or isinstance(val, bool):
                return None
            try:
                f = float(val)
            except (TypeError, ValueError):
                return None
            if not math.isfinite(f) or f < 0.0:
                return None
            return f

        t_gb = _valid_num(raw_total_gb)
        a_gb = _valid_num(raw_avail_gb)
        if t_gb is not None and t_gb > 0.0:
            total_mb = t_gb * 1024.0
            avail_mb = (a_gb * 1024.0) if a_gb is not None else max(0.0, total_mb * 0.25)
        else:
            # Compatibility fallback only if custom snap uses _mb fields or missing values
            t_mb_fallback = _valid_num(getattr(snap, "total_ram_mb", None))
            a_mb_fallback = _valid_num(getattr(snap, "available_ram_mb", None))
            total_mb = t_mb_fallback if (t_mb_fallback is not None and t_mb_fallback > 0.0) else 3890.0
            avail_mb = a_mb_fallback if a_mb_fallback is not None else 512.0

        u_pct = _valid_num(raw_used_pct)
        if u_pct is None:
            u_pct = ((total_mb - avail_mb) / total_mb * 100.0) if total_mb > 0 else 90.0
        cpu_pct = _valid_num(getattr(snap, "cpu_percent", None)) or 0.0
        return {
            "total_ram_mb": total_mb,
            "available_ram_mb": min(avail_mb, total_mb),
            "ram_used_pct": max(0.0, min(100.0, u_pct)),
            "cpu_percent": max(0.0, min(100.0, cpu_pct)),
        }

    def resolve_effective_profile(self, telemetry: Optional[Dict[str, float]] = None) -> ResourceProfile:
        if self._configured_profile != ResourceProfile.AUTO:
            return self._configured_profile
        t = telemetry or self._read_host_telemetry()
        total_mb = t["total_ram_mb"]
        if total_mb <= 6144.0:
            return ResourceProfile.LOW_RESOURCE
        if total_mb <= 14336.0:
            return ResourceProfile.STANDARD
        return ResourceProfile.HIGH_PERFORMANCE

    def set_profile(self, profile: ResourceProfile) -> None:
        with self._lock:
            self._configured_profile = profile

    def get_limits(self, telemetry: Optional[Dict[str, float]] = None) -> ProfileLimits:
        effective = self.resolve_effective_profile(telemetry)
        return PROFILE_LIMITS[effective]

    def _compute_raw_pressure(self, telemetry: Dict[str, float], limits: ProfileLimits) -> PressureLevel:
        avail = telemetry["available_ram_mb"]
        used_pct = telemetry["ram_used_pct"]
        cpu_pct = telemetry["cpu_percent"]
        if avail < max(300.0, limits.safety_margin_mb * 0.6) or used_pct >= 93.0:
            return PressureLevel.CRITICAL
        if avail < limits.safety_margin_mb or used_pct >= 86.0 or cpu_pct >= 92.0:
            return PressureLevel.HIGH
        if avail < limits.safety_margin_mb * 1.6 or used_pct >= 75.0 or cpu_pct >= 80.0:
            return PressureLevel.ELEVATED
        return PressureLevel.NORMAL

    def evaluate_pressure(self) -> PressureLevel:
        """Applies asymmetric hysteresis: escalates immediately, relaxes only after hold."""
        with self._lock:
            t = self._read_host_telemetry()
            limits = self.get_limits(t)
            raw = self._compute_raw_pressure(t, limits)
            rank = {
                PressureLevel.NORMAL: 0,
                PressureLevel.ELEVATED: 1,
                PressureLevel.HIGH: 2,
                PressureLevel.CRITICAL: 3,
            }
            now = self._clock()
            if rank[raw] > rank[self._pressure]:
                self._pressure = raw
                self._pressure_changed_at = now
            elif rank[raw] < rank[self._pressure]:
                if (now - self._pressure_changed_at) >= self._hysteresis_hold_seconds:
                    # Step down safely (or apply clear drop when memory comfortably recovered)
                    self._pressure = raw
                    self._pressure_changed_at = now
            return self._pressure

    def register_shared_runtime(
        self,
        runtime_key: str,
        *,
        ram_mb: float,
        is_local: bool = True,
        active_users: int = 1,
    ) -> None:
        """Accounts shared runtime footprint once regardless of how many agents share it."""
        with self._lock:
            existing = self._allocations.get(runtime_key)
            if existing is None:
                self._allocations[runtime_key] = _SharedRuntimeAllocation(
                    runtime_key=runtime_key,
                    ram_mb=max(0.0, float(ram_mb)),
                    active_users=max(0, int(active_users)),
                    is_idle=(active_users == 0),
                    is_local=is_local,
                    updated_at=self._clock(),
                )
            else:
                existing.active_users = max(existing.active_users, int(active_users))
                existing.is_idle = existing.active_users == 0
                existing.updated_at = self._clock()

    def mark_runtime_idle(self, runtime_key: str) -> None:
        with self._lock:
            alloc = self._allocations.get(runtime_key)
            if alloc is not None:
                alloc.active_users = 0
                alloc.is_idle = True
                alloc.updated_at = self._clock()

    def release_runtime(self, runtime_key: str) -> None:
        with self._lock:
            self._allocations.pop(runtime_key, None)

    def acquire_agent_slot(self) -> None:
        with self._lock:
            self._active_agent_count += 1

    def release_agent_slot(self) -> None:
        with self._lock:
            self._active_agent_count = max(0, self._active_agent_count - 1)

    def register_idle_reclaim_callback(self, cb: Callable[[], int]) -> None:
        with self._lock:
            self._idle_reclaim_callbacks.append(cb)

    def trigger_idle_reclaim(self) -> int:
        with self._lock:
            callbacks = list(self._idle_reclaim_callbacks)
            reclaimed_keys = [k for k, v in self._allocations.items() if v.is_idle]
            for k in reclaimed_keys:
                del self._allocations[k]
        total = len(reclaimed_keys)
        for cb in callbacks:
            try:
                total += int(cb())
            except Exception:
                pass
        return total

    def total_allocated_ram_mb(self) -> float:
        with self._lock:
            return sum(a.ram_mb for a in self._allocations.values() if a.is_local)

    def idle_reclaimable_ram_mb(self) -> float:
        with self._lock:
            return sum(a.ram_mb for a in self._allocations.values() if a.is_local and a.is_idle)

    def evaluate_admission(
        self,
        *,
        runtime_key: str,
        estimated_ram_mb: float,
        is_local: bool = True,
        priority: PriorityBand = PriorityBand.P1,
        is_mock: bool = False,
        is_control_plane: bool = False,
    ) -> AdmissionDecision:
        with self._lock:
            telemetry = self._read_host_telemetry()
            effective = self.resolve_effective_profile(telemetry)
            limits = PROFILE_LIMITS[effective]
            pressure = self.evaluate_pressure()
            avail = telemetry["available_ram_mb"]
            allocated = self.total_allocated_ram_mb()
            reclaimable = self.idle_reclaimable_ram_mb()
            req_mb = 0.0 if (not is_local or is_mock) else max(0.0, float(estimated_ram_mb))
            already_loaded = runtime_key in self._allocations

            # Remote / metadata / mock tasks have zero local weight footprint
            if not is_local or is_mock:
                if pressure == PressureLevel.CRITICAL and priority == PriorityBand.P2:
                    return AdmissionDecision(
                        decision=AdmissionDecisionType.DEFER,
                        reason="Host in CRITICAL pressure; deferring P2 background work.",
                        effective_profile=effective,
                        pressure_level=pressure,
                        estimated_ram_mb=req_mb,
                        available_ram_mb=avail,
                        allocated_shared_ram_mb=allocated,
                        idle_reclaimable_ram_mb=reclaimable,
                    )
                if self._active_agent_count >= limits.max_concurrent_agents and priority > PriorityBand.P0:
                    return AdmissionDecision(
                        decision=AdmissionDecisionType.WAIT,
                        reason=f"Concurrency cap reached ({self._active_agent_count}/{limits.max_concurrent_agents}).",
                        effective_profile=effective,
                        pressure_level=pressure,
                        estimated_ram_mb=req_mb,
                        available_ram_mb=avail,
                        allocated_shared_ram_mb=allocated,
                        idle_reclaimable_ram_mb=reclaimable,
                    )
                return AdmissionDecision(
                    decision=AdmissionDecisionType.ALLOW,
                    reason="Remote or lightweight operation permitted.",
                    effective_profile=effective,
                    pressure_level=pressure,
                    estimated_ram_mb=req_mb,
                    available_ram_mb=avail,
                    allocated_shared_ram_mb=allocated,
                    idle_reclaimable_ram_mb=reclaimable,
                )

            # Lightweight local control-plane operations (orchestrator/gateway metadata <= 64 MB)
            # do not load model weights; admit unless the host is near actual OOM exhaustion.
            if is_control_plane and req_mb <= 64.0:
                min_ctrl_headroom = max(96.0, req_mb * 2.0)
                if avail < min_ctrl_headroom or telemetry["ram_used_pct"] >= 98.5:
                    return AdmissionDecision(
                        decision=AdmissionDecisionType.REJECT_UNSAFE,
                        reason=(
                            f"Host near OOM exhaustion ({avail:.0f} MB free, {telemetry['ram_used_pct']:.1f}% used); "
                            f"cannot start control-plane component ({req_mb:.0f} MB)."
                        ),
                        effective_profile=effective,
                        pressure_level=pressure,
                        estimated_ram_mb=req_mb,
                        available_ram_mb=avail,
                        allocated_shared_ram_mb=allocated,
                        idle_reclaimable_ram_mb=reclaimable,
                    )
                return AdmissionDecision(
                    decision=AdmissionDecisionType.ALLOW,
                    reason="Lightweight local control-plane operation permitted within OOM safety bound.",
                    effective_profile=effective,
                    pressure_level=pressure,
                    estimated_ram_mb=req_mb,
                    available_ram_mb=avail,
                    allocated_shared_ram_mb=allocated,
                    idle_reclaimable_ram_mb=reclaimable,
                )

            # Reuse already loaded shared runtime without charging RAM a second time
            if already_loaded:
                if pressure == PressureLevel.CRITICAL and priority == PriorityBand.P2:
                    return AdmissionDecision(
                        decision=AdmissionDecisionType.YIELD,
                        reason="Existing runtime shared, but CRITICAL pressure yields P2 task.",
                        effective_profile=effective,
                        pressure_level=pressure,
                        estimated_ram_mb=0.0,
                        available_ram_mb=avail,
                        allocated_shared_ram_mb=allocated,
                        idle_reclaimable_ram_mb=reclaimable,
                    )
                return AdmissionDecision(
                    decision=AdmissionDecisionType.ALLOW,
                    reason=f"Reusing already loaded shared runtime '{runtime_key}' with 0 incremental RAM.",
                    effective_profile=effective,
                    pressure_level=pressure,
                    estimated_ram_mb=0.0,
                    available_ram_mb=avail,
                    allocated_shared_ram_mb=allocated,
                    idle_reclaimable_ram_mb=reclaimable,
                )

            # New local heavy model/runtime load safety guards
            if (not limits.allow_local_large_models) and req_mb >= 1500.0:
                return AdmissionDecision(
                    decision=AdmissionDecisionType.REJECT_UNSAFE,
                    reason=(
                        f"Profile {effective.value} forbids local model load of {req_mb:.0f} MB "
                        f"(host total {telemetry['total_ram_mb']:.0f} MB)."
                    ),
                    effective_profile=effective,
                    pressure_level=pressure,
                    estimated_ram_mb=req_mb,
                    available_ram_mb=avail,
                    allocated_shared_ram_mb=allocated,
                    idle_reclaimable_ram_mb=reclaimable,
                )

            if (allocated + req_mb) > limits.max_local_runtime_ram_mb:
                if (allocated - reclaimable + req_mb) <= limits.max_local_runtime_ram_mb and reclaimable > 0:
                    return AdmissionDecision(
                        decision=AdmissionDecisionType.SHUTDOWN_IDLE,
                        reason="Idle runtime reclaim frees sufficient budget for requested local runtime.",
                        effective_profile=effective,
                        pressure_level=pressure,
                        estimated_ram_mb=req_mb,
                        available_ram_mb=avail,
                        allocated_shared_ram_mb=allocated,
                        idle_reclaimable_ram_mb=reclaimable,
                        should_reclaim_idle=True,
                    )
                return AdmissionDecision(
                    decision=AdmissionDecisionType.REJECT_UNSAFE,
                    reason=(
                        f"Requested {req_mb:.0f} MB + allocated {allocated:.0f} MB exceeds "
                        f"{effective.value} cap ({limits.max_local_runtime_ram_mb:.0f} MB)."
                    ),
                    effective_profile=effective,
                    pressure_level=pressure,
                    estimated_ram_mb=req_mb,
                    available_ram_mb=avail,
                    allocated_shared_ram_mb=allocated,
                    idle_reclaimable_ram_mb=reclaimable,
                )

            if (avail - req_mb) < limits.safety_margin_mb:
                if reclaimable > 0 and (avail + reclaimable - req_mb) >= limits.safety_margin_mb:
                    return AdmissionDecision(
                        decision=AdmissionDecisionType.SHUTDOWN_IDLE,
                        reason="Need idle runtime unload before admitting local component safely.",
                        effective_profile=effective,
                        pressure_level=pressure,
                        estimated_ram_mb=req_mb,
                        available_ram_mb=avail,
                        allocated_shared_ram_mb=allocated,
                        idle_reclaimable_ram_mb=reclaimable,
                        should_reclaim_idle=True,
                    )
                if priority == PriorityBand.P2:
                    return AdmissionDecision(
                        decision=AdmissionDecisionType.DEFER,
                        reason="Insufficient headroom for P2 local workload.",
                        effective_profile=effective,
                        pressure_level=pressure,
                        estimated_ram_mb=req_mb,
                        available_ram_mb=avail,
                        allocated_shared_ram_mb=allocated,
                        idle_reclaimable_ram_mb=reclaimable,
                    )
                return AdmissionDecision(
                    decision=AdmissionDecisionType.REJECT_UNSAFE,
                    reason=(
                        f"Available RAM ({avail:.0f} MB) minus {req_mb:.0f} MB drops below "
                        f"safety margin ({limits.safety_margin_mb:.0f} MB)."
                    ),
                    effective_profile=effective,
                    pressure_level=pressure,
                    estimated_ram_mb=req_mb,
                    available_ram_mb=avail,
                    allocated_shared_ram_mb=allocated,
                    idle_reclaimable_ram_mb=reclaimable,
                )

            if pressure in {PressureLevel.HIGH, PressureLevel.CRITICAL} and priority == PriorityBand.P2:
                return AdmissionDecision(
                    decision=AdmissionDecisionType.DEFER,
                    reason=f"Pressure {pressure.value} defers P2 allocation.",
                    effective_profile=effective,
                    pressure_level=pressure,
                    estimated_ram_mb=req_mb,
                    available_ram_mb=avail,
                    allocated_shared_ram_mb=allocated,
                    idle_reclaimable_ram_mb=reclaimable,
                )

            if self._active_agent_count >= limits.max_concurrent_agents and priority > PriorityBand.P0:
                return AdmissionDecision(
                    decision=AdmissionDecisionType.WAIT,
                    reason=f"Active concurrency cap reached ({self._active_agent_count}/{limits.max_concurrent_agents}).",
                    effective_profile=effective,
                    pressure_level=pressure,
                    estimated_ram_mb=req_mb,
                    available_ram_mb=avail,
                    allocated_shared_ram_mb=allocated,
                    idle_reclaimable_ram_mb=reclaimable,
                )

            return AdmissionDecision(
                decision=AdmissionDecisionType.ALLOW,
                reason="Admission approved within profile budget and safety margin.",
                effective_profile=effective,
                pressure_level=pressure,
                estimated_ram_mb=req_mb,
                available_ram_mb=avail,
                allocated_shared_ram_mb=allocated,
                idle_reclaimable_ram_mb=reclaimable,
            )

    def as_lifecycle_admission_hook(self) -> Callable[[ComponentDescriptor], Tuple[bool, str]]:
        """Adapter for `ManagedWorkerSupervisor(admission_hook=...)`."""

        def _hook(desc: ComponentDescriptor) -> Tuple[bool, str]:
            is_local = str(desc.metadata.get("locality", "local")).lower() != "remote"
            is_mock = bool(desc.metadata.get("is_mock", False))
            is_ctrl = bool(desc.metadata.get("control_plane", False)) or desc.kind in ("orchestrator", "gateway")
            prio_val = int(desc.metadata.get("priority", PriorityBand.P1.value))
            priority = PriorityBand(max(0, min(2, prio_val)))
            decision = self.evaluate_admission(
                runtime_key=desc.component_id,
                estimated_ram_mb=desc.estimated_ram_mb,
                is_local=is_local,
                priority=priority,
                is_mock=is_mock,
                is_control_plane=is_ctrl,
            )
            if decision.decision == AdmissionDecisionType.SHUTDOWN_IDLE:
                self.trigger_idle_reclaim()
                decision = self.evaluate_admission(
                    runtime_key=desc.component_id,
                    estimated_ram_mb=desc.estimated_ram_mb,
                    is_local=is_local,
                    priority=priority,
                    is_mock=is_mock,
                    is_control_plane=is_ctrl,
                )
            if decision.decision == AdmissionDecisionType.ALLOW:
                self.register_shared_runtime(
                    desc.component_id,
                    ram_mb=desc.estimated_ram_mb,
                    is_local=is_local,
                    active_users=1,
                )
                return True, decision.reason
            return False, f"{decision.decision.value}: {decision.reason}"

        return _hook

    def get_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            t = self._read_host_telemetry()
            eff = self.resolve_effective_profile(t)
            limits = PROFILE_LIMITS[eff]
            pressure = self.evaluate_pressure()
            return {
                "configured_profile": self._configured_profile.value,
                "effective_profile": eff.value,
                "pressure_level": pressure.value,
                "total_ram_mb": round(t["total_ram_mb"], 2),
                "available_ram_mb": round(t["available_ram_mb"], 2),
                "ram_used_pct": round(t["ram_used_pct"], 2),
                "cpu_percent": round(t["cpu_percent"], 2),
                "max_concurrent_agents": limits.max_concurrent_agents,
                "active_agent_count": self._active_agent_count,
                "max_local_runtime_ram_mb": limits.max_local_runtime_ram_mb,
                "allocated_shared_ram_mb": round(self.total_allocated_ram_mb(), 2),
                "idle_reclaimable_ram_mb": round(self.idle_reclaimable_ram_mb(), 2),
                "loaded_runtimes": sorted(self._allocations.keys()),
            }
