"""
DEVFORGE DF-SWARM-001 Stage 2 — Deterministic Workflow & Stall Monitor

Pure rule-based watchdog requiring ZERO LLM inference calls.
Detects stalls, repeated failures, missing responses, dependency deadlocks,
cancelled-task drift, and orphaned steps without mutating protected state.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class MonitorAlert:
    alert_code: str
    severity: str  # "info" | "warning" | "critical"
    task_id: str
    step_id: str
    agent_id: str
    summary: str
    recommended_action: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DeterministicSwarmMonitor:
    """Zero-LLM rule monitor over task steps, message board events, and elapsed durations."""

    def __init__(
        self,
        *,
        stall_threshold_s: float = 300.0,
        max_repeated_failures: int = 3,
        response_timeout_s: float = 120.0,
    ) -> None:
        self.stall_threshold_s = float(stall_threshold_s)
        self.max_repeated_failures = int(max_repeated_failures)
        self.response_timeout_s = float(response_timeout_s)

    def evaluate_task(
        self,
        *,
        task_id: str,
        task_status: str,
        steps: List[Dict[str, Any]],
        messages: List[Dict[str, Any]],
        idle_seconds: float = 0.0,
    ) -> List[MonitorAlert]:
        alerts: List[MonitorAlert] = []
        norm_status = str(task_status or "").upper()

        # 1. Cancelled task receiving late progress updates
        if norm_status == "CANCELLED":
            late = [
                m for m in messages
                if m.get("message_type") in ("PROGRESS_UPDATE", "RESULT_READY", "TASK_STARTED")
                and str(m.get("status") or "") == "LATE_AFTER_CANCEL"
            ]
            if late:
                alerts.append(
                    MonitorAlert(
                        alert_code="CANCELLED_TASK_DRIFT",
                        severity="warning",
                        task_id=task_id,
                        step_id="",
                        agent_id=str(late[-1].get("source_agent_id") or ""),
                        summary="Cancelled task continued emitting execution messages.",
                        recommended_action="Ignore late output and confirm worker stopped cleanly.",
                    )
                )
            return alerts

        # 2. Orphaned running steps when task is terminal
        if norm_status in ("FAILED", "COMPLETED", "BLOCKED"):
            orphans = [s for s in steps if s.get("status") == "RUNNING"]
            for s in orphans:
                alerts.append(
                    MonitorAlert(
                        alert_code="ORPHANED_RUNNING_STEP",
                        severity="critical",
                        task_id=task_id,
                        step_id=str(s.get("step_id") or ""),
                        agent_id=str(s.get("assigned_agent_id") or ""),
                        summary=f"Step {s.get('step_id')} remains RUNNING while parent task is {norm_status}.",
                        recommended_action="Mark step interrupted cleanly and trigger safe cleanup.",
                    )
                )

        # 3. Repeated failures on steps
        for s in steps:
            attempts = int(s.get("attempts") or 0)
            if attempts >= self.max_repeated_failures and s.get("status") in ("FAILED", "RUNNING"):
                alerts.append(
                    MonitorAlert(
                        alert_code="REPEATED_FAILURE_LOOP",
                        severity="critical",
                        task_id=task_id,
                        step_id=str(s.get("step_id") or ""),
                        agent_id=str(s.get("assigned_agent_id") or ""),
                        summary=f"Step {s.get('step_id')} hit {attempts} consecutive failures.",
                        recommended_action="Stop automated retries and surface root cause to user.",
                    )
                )

        # 4. Dependency deadlock detection among incomplete steps
        incomplete = {str(s["step_id"]): s for s in steps if s.get("status") in ("PENDING", "READY", "RUNNING")}
        if norm_status == "RUNNING" and incomplete:
            completed_ids = {str(s["step_id"]) for s in steps if s.get("status") == "COMPLETED"}
            failed_ids = {str(s["step_id"]) for s in steps if s.get("status") == "FAILED"}
            blocked_by_failure = [
                sid for sid, st in incomplete.items()
                if any(dep in failed_ids for dep in (st.get("dependencies") or []))
            ]
            runnable = [
                sid for sid, st in incomplete.items()
                if all(dep in completed_ids for dep in (st.get("dependencies") or []))
            ]
            if not runnable and blocked_by_failure:
                alerts.append(
                    MonitorAlert(
                        alert_code="DEPENDENCY_DEADLOCK_FAILED_PREREQ",
                        severity="critical",
                        task_id=task_id,
                        step_id=blocked_by_failure[0],
                        agent_id=str(incomplete[blocked_by_failure[0]].get("assigned_agent_id") or ""),
                        summary="Remaining steps are blocked by failed prerequisite steps.",
                        recommended_action="Transition task to BLOCKED or PARTIALLY_COMPLETED preserving finished outputs.",
                    )
                )
            elif not runnable and not any(st.get("status") == "RUNNING" for st in incomplete.values()):
                alerts.append(
                    MonitorAlert(
                        alert_code="DEPENDENCY_DEADLOCK_UNRESOLVABLE",
                        severity="critical",
                        task_id=task_id,
                        step_id=next(iter(incomplete)),
                        agent_id="",
                        summary="Circular or unresolvable step dependencies prevented progress.",
                        recommended_action="Halt execution and flag invalid execution plan.",
                    )
                )

        # 5. Stalled progress / missing response timeout
        if norm_status in ("RUNNING", "VERIFYING") and idle_seconds >= self.stall_threshold_s:
            alerts.append(
                MonitorAlert(
                    alert_code="STALLED_TASK_NO_PROGRESS",
                    severity="warning",
                    task_id=task_id,
                    step_id="",
                    agent_id="",
                    summary=f"Task made no progress for {idle_seconds:.1f}s (threshold {self.stall_threshold_s:.1f}s).",
                    recommended_action="Deliver unread messages or request bounded timeout cancellation.",
                )
            )

        # 6. Missing response from target agent on QUESTION or VERIFICATION_REQUESTED
        pending_reqs = [
            m for m in messages
            if m.get("message_type") in ("QUESTION", "VERIFICATION_REQUESTED")
            and m.get("status") == "PENDING_RESPONSE"
        ]
        if pending_reqs and idle_seconds >= self.response_timeout_s:
            req = pending_reqs[-1]
            alerts.append(
                MonitorAlert(
                    alert_code="MISSING_AGENT_RESPONSE",
                    severity="warning",
                    task_id=task_id,
                    step_id=str((req.get("payload") or {}).get("step_id") or ""),
                    agent_id=str(req.get("target_agent_id") or ""),
                    summary=f"Agent {req.get('target_agent_id')} has not answered {req.get('message_type')}.",
                    recommended_action="Re-wake target agent or escalate timeout.",
                )
            )

        return alerts
