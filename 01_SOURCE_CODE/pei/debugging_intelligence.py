"""
DEVFORGE PEI-01A — Module G: Systematic Debugging & Failure Intelligence

Enforces the evidence-backed cycle:
  OBSERVE -> REPRODUCE -> ISOLATE -> DIAGNOSE -> FIX -> TEST -> VERIFY -> LEARN

Persists debugging sessions in SQLite (`ceicle_memory.db`) and connects verified
fixes to `EngineeringLearningEngine` so DEVFORGE learns without blindly saving
unverified claims.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
import uuid

from ceicle.experience_memory import ExperienceMemoryStore

from .learning_engine import EngineeringEventInput, EngineeringLearningEngine, LearningOutcome


DEBUG_STAGES = (
    "OBSERVE",
    "REPRODUCE",
    "ISOLATE",
    "DIAGNOSE",
    "FIX",
    "TEST",
    "VERIFY",
    "LEARN",
)


@dataclass
class DebugCycleRecord:
    debug_id: str
    root_task_id: str
    current_stage: str
    symptom: str
    environment: Dict[str, Any]
    reproduction_steps: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    suspected_causes: List[str] = field(default_factory=list)
    confirmed_root_cause: str = ""
    fix_summary: str = ""
    regression_test: str = ""
    final_result: str = "OPEN"  # OPEN | REPRODUCED | FIXED_UNVERIFIED | VERIFIED_FIXED | UNRESOLVED
    learned_experience_id: Optional[str] = None
    experience_id: Optional[str] = None
    stage_history: List[str] = field(default_factory=lambda: ["OBSERVE"])
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DebuggingIntelligenceEngine:
    """Manages persistent systematic debugging cycles and verified fix learning."""

    def __init__(
        self,
        memory_store: ExperienceMemoryStore,
        learning_engine: Optional[EngineeringLearningEngine] = None,
    ) -> None:
        self.memory = memory_store
        self.learning = learning_engine or EngineeringLearningEngine(memory_store)

    def _persist(self, rec: DebugCycleRecord) -> None:
        self.memory.save_debug_session(rec.to_dict())

    def start_observation(
        self,
        *,
        root_task_id: str,
        symptom: str,
        environment: Optional[Dict[str, Any]] = None,
        experience_id: Optional[str] = None,
    ) -> DebugCycleRecord:
        rec = DebugCycleRecord(
            debug_id=f"dbg_{uuid.uuid4().hex[:12]}",
            root_task_id=root_task_id,
            current_stage="OBSERVE",
            symptom=symptom,
            environment=dict(environment or {}),
            experience_id=experience_id,
        )
        self._persist(rec)
        return rec

    def record_reproduction(
        self,
        rec: DebugCycleRecord,
        *,
        steps: List[str],
        reproduced: bool,
        evidence_note: str,
    ) -> DebugCycleRecord:
        rec.current_stage = "REPRODUCE"
        rec.stage_history.append("REPRODUCE")
        rec.reproduction_steps.extend(steps)
        rec.evidence.append(evidence_note)
        rec.final_result = "REPRODUCED" if reproduced else "UNRESOLVED"
        self._persist(rec)
        return rec

    def isolate_and_diagnose(
        self,
        rec: DebugCycleRecord,
        *,
        isolated_component: str,
        suspected_causes: List[str],
        confirmed_root_cause: str,
    ) -> DebugCycleRecord:
        rec.current_stage = "ISOLATE"
        rec.stage_history.append("ISOLATE")
        rec.evidence.append(f"Isolated component: {isolated_component}")
        rec.suspected_causes.extend(suspected_causes)

        rec.current_stage = "DIAGNOSE"
        rec.stage_history.append("DIAGNOSE")
        rec.confirmed_root_cause = confirmed_root_cause
        self._persist(rec)
        return rec

    def apply_fix_and_verify(
        self,
        rec: DebugCycleRecord,
        *,
        fix_summary: str,
        regression_test_name: str,
        regression_runner: Callable[[], bool],
        language: str = "Python",
        framework: str = "",
        prerequisites: Optional[List[str]] = None,
        version_context: str = "",
        tags: Optional[List[str]] = None,
    ) -> tuple[DebugCycleRecord, Optional[LearningOutcome]]:
        """
        Execute FIX -> TEST -> VERIFY -> LEARN transitions.
        Never claims VERIFIED_FIXED unless `regression_runner()` actually returns True!
        """
        rec.current_stage = "FIX"
        rec.stage_history.append("FIX")
        rec.fix_summary = fix_summary
        rec.regression_test = regression_test_name

        rec.current_stage = "TEST"
        rec.stage_history.append("TEST")
        test_passed = False
        err_note = ""
        try:
            test_passed = bool(regression_runner())
        except Exception as exc:
            test_passed = False
            err_note = str(exc)

        if not test_passed:
            rec.final_result = "FIXED_UNVERIFIED"
            rec.evidence.append(f"Regression test '{regression_test_name}' FAILED: {err_note or 'returned False'}")
            self._persist(rec)
            # Record failed fix attempt strictly as failed_approach caution warning
            outcome = self.learning.learn(
                EngineeringEventInput(
                    root_task_id=rec.root_task_id,
                    event_source="failed_attempt",
                    title=f"Unsuccessful fix for: {rec.symptom[:90]}",
                    problem_description=f"{rec.symptom} | Root cause: {rec.confirmed_root_cause}",
                    proposed_lesson=f"Attempted fix failed regression check: {fix_summary}",
                    outcome_passed=False,
                    language=language,
                    framework=framework,
                    knowledge_category="failed_approach",
                    prerequisites=list(prerequisites or []),
                    version_context=version_context,
                    evidence_type="regression_test_failure",
                    verification_details=err_note or "Regression assertion returned False",
                    tags=list(tags or []),
                )
            )
            return rec, outcome

        rec.current_stage = "VERIFY"
        rec.stage_history.append("VERIFY")
        rec.final_result = "VERIFIED_FIXED"
        rec.evidence.append(f"Regression test '{regression_test_name}' PASSED.")

        rec.current_stage = "LEARN"
        rec.stage_history.append("LEARN")
        outcome = self.learning.learn(
            EngineeringEventInput(
                root_task_id=rec.root_task_id,
                event_source="bug_fix",
                title=f"Diagnose & fix: {rec.symptom[:100]}",
                problem_description=f"Symptom: {rec.symptom}. Root cause: {rec.confirmed_root_cause}",
                proposed_lesson=f"Root cause: {rec.confirmed_root_cause}. Verified fix: {fix_summary}",
                outcome_passed=True,
                language=language,
                framework=framework,
                knowledge_category="debugging_lesson",
                prerequisites=list(prerequisites or []),
                version_context=version_context,
                evidence_type="regression_test",
                verification_details=f"Passed {regression_test_name} after reproduction & isolation.",
                artifact_reference=rec.debug_id,
                tags=list(set((tags or []) + ["debugging", "regression_verified"])),
            )
        )
        rec.learned_experience_id = outcome.experience_id
        self._persist(rec)
        return rec, outcome
