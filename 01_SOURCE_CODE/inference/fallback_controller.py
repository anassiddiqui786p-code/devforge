"""
DEVFORGE V2 — Fallback Controller

Handles adapter loading errors, checksum failures, OOM / memory-admission denials,
and authorized optional cloud fallback cleanly while logging every fallback reason.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class FallbackEvent:
    """Audit trail record for every model fallback decision."""
    requested_model_key: str
    fallback_target_key: str
    reason: str
    stage: str
    cloud_fallback: bool = False
    error_type: Optional[str] = None
    timestamp_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class FallbackController:
    """
    Coordinates deterministic fallback decisions without silent model switches.
    """

    def __init__(
        self,
        base_fallback_key: str,
        allow_cloud_fallback: bool = False,
        cloud_fallback_key: Optional[str] = None,
    ) -> None:
        self.base_fallback_key = base_fallback_key
        self.allow_cloud_fallback = allow_cloud_fallback
        self.cloud_fallback_key = cloud_fallback_key
        self._events: List[FallbackEvent] = []

    def decide_after_load_failure(
        self,
        requested_model_key: str,
        exc: Exception,
        is_adapter: bool,
        is_memory_limit: bool = False,
    ) -> Optional[FallbackEvent]:
        """
        Determine next fallback target after a load error.
        - If an adapter failed (and NOT a host-wide memory deficit), fall back to base model.
        - If host memory/CUDA OOM prevents local loading, use authorized cloud fallback ONLY
          when explicitly enabled and configured.
        - Otherwise returns None so caller raises the explicit failure.
        """
        err_name = type(exc).__name__
        if not is_memory_limit and is_adapter and requested_model_key != self.base_fallback_key:
            event = FallbackEvent(
                requested_model_key=requested_model_key,
                fallback_target_key=self.base_fallback_key,
                reason=f"Adapter load failed ({err_name}): {exc}",
                stage="model_load",
                cloud_fallback=False,
                error_type=err_name,
            )
            self._events.append(event)
            return event

        if self.allow_cloud_fallback and self.cloud_fallback_key and requested_model_key != self.cloud_fallback_key:
            event = FallbackEvent(
                requested_model_key=requested_model_key,
                fallback_target_key=self.cloud_fallback_key,
                reason=f"Local load blocked/failed ({err_name}): {exc}; using authorized cloud fallback",
                stage="model_load",
                cloud_fallback=True,
                error_type=err_name,
            )
            self._events.append(event)
            return event

        return None

    def decide_after_runtime_failure(
        self,
        active_model_key: str,
        exc: Exception,
        is_adapter: bool,
    ) -> Optional[FallbackEvent]:
        """
        Decide fallback if runtime inference fails on an adapter or local host.
        """
        err_name = type(exc).__name__
        if is_adapter and active_model_key != self.base_fallback_key:
            event = FallbackEvent(
                requested_model_key=active_model_key,
                fallback_target_key=self.base_fallback_key,
                reason=f"Adapter inference failed ({err_name}): {exc}",
                stage="inference",
                cloud_fallback=False,
                error_type=err_name,
            )
            self._events.append(event)
            return event

        if self.allow_cloud_fallback and self.cloud_fallback_key and active_model_key != self.cloud_fallback_key:
            event = FallbackEvent(
                requested_model_key=active_model_key,
                fallback_target_key=self.cloud_fallback_key,
                reason=f"Base local inference failed ({err_name}): {exc}; using authorized cloud fallback",
                stage="inference",
                cloud_fallback=True,
                error_type=err_name,
            )
            self._events.append(event)
            return event

        return None

    def get_events(self) -> List[FallbackEvent]:
        return list(self._events)

    def get_last_event(self) -> Optional[FallbackEvent]:
        return self._events[-1] if self._events else None
