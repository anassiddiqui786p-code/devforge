"""
DEVFORGE PEI-01A — Module D: Engineering Learning Engine

Learns structured, deduplicated, evidence-gated engineering lessons from:
  - Successful implementations
  - Verified bug fixes
  - Failed attempts (recorded strictly as failed_approach warnings, never recommended skills)
  - Test results
  - Architecture decisions
  - Code reviews & repeated development patterns
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import re
from typing import Any, Callable, Dict, List, Optional

from ceicle.deduplication_store import PersistentDeduplicationStore, jaccard_similarity, normalize_prompt
from ceicle.experience_memory import ExperienceMemoryStore, ExperienceRecord, KNOWLEDGE_CATEGORIES


@dataclass(frozen=True)
class EngineeringEventInput:
    root_task_id: str
    event_source: str  # "implementation" | "bug_fix" | "failed_attempt" | "test_result" | "adr" | "code_review"
    title: str
    problem_description: str
    proposed_lesson: str
    outcome_passed: bool
    language: str = ""
    framework: str = ""
    knowledge_category: str = "project_experience"
    prerequisites: List[str] = field(default_factory=list)
    version_context: str = ""
    evidence_type: str = ""
    verification_details: str = ""
    artifact_reference: str = ""
    tags: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class LearningOutcome:
    action: str  # "LEARNED_VERIFIED" | "STORED_AUDITED" | "RECORDED_FAILED_WARNING" | "REINFORCED_EXISTING" | "REJECTED_UNVERIFIED"
    experience_id: Optional[str]
    verification_status: str
    knowledge_category: str
    deduplicated: bool
    practical_check_passed: Optional[bool]
    reason: str
    record: Optional[ExperienceRecord] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.record is not None:
            d["record"] = self.record.to_dict()
        return d


class EngineeringLearningEngine:
    """Evidence-gated, deduplicated continuous engineering learning engine."""

    def __init__(
        self,
        memory_store: ExperienceMemoryStore,
        dedup_store: Optional[PersistentDeduplicationStore] = None,
    ) -> None:
        self.memory = memory_store
        self.dedup = dedup_store or PersistentDeduplicationStore(memory_store)

    def _find_duplicate_lesson(
        self,
        *,
        title: str,
        problem_description: str,
        proposed_lesson: str,
        language: str,
        is_failed: bool,
    ) -> Optional[ExperienceRecord]:
        norm_title = normalize_prompt(title)
        norm_prob = normalize_prompt(problem_description)
        existing = self.memory.search(
            f"{title} {problem_description[:100]}",
            language=language or None,
            limit=12,
        )
        for hit in existing:
            exp = hit.experience
            if exp.is_failed_approach != is_failed:
                continue
            if normalize_prompt(exp.title) == norm_title and normalize_prompt(exp.problem_description) == norm_prob:
                return exp
            sim_p = jaccard_similarity(exp.problem_description, problem_description)
            sim_l = jaccard_similarity(exp.knowledge_content or exp.solution_summary, proposed_lesson)
            if sim_p >= 0.78 and sim_l >= 0.72:
                return exp
        return None

    def learn(
        self,
        event: EngineeringEventInput,
        *,
        practical_check: Optional[Callable[[], bool]] = None,
    ) -> LearningOutcome:
        """
        Capture, extract, deduplicate, validate evidence, and store reusable engineering knowledge.
        Never promotes unverified or failed attempts into recommended VERIFIED skills.
        """
        clean_title = (event.title or "").strip()[:160]
        clean_problem = (event.problem_description or "").strip()
        clean_lesson = (event.proposed_lesson or "").strip()
        if not clean_title or not clean_problem or not clean_lesson:
            return LearningOutcome(
                action="REJECTED_UNVERIFIED",
                experience_id=None,
                verification_status="REJECTED",
                knowledge_category="project_experience",
                deduplicated=False,
                practical_check_passed=None,
                reason="Empty title, problem description, or lesson content.",
            )

        # Optional practical test check before trusting lesson
        practical_ok: Optional[bool] = None
        if practical_check is not None:
            try:
                practical_ok = bool(practical_check())
            except Exception:
                practical_ok = False

        effective_passed = bool(event.outcome_passed) and (practical_ok is not False)
        has_concrete_evidence = bool(event.evidence_type.strip() and event.verification_details.strip())

        # Case 1: Failed attempt -> store strictly as failed_approach warning, NEVER as recommended VERIFIED skill
        if not effective_passed or event.event_source == "failed_attempt" or event.knowledge_category == "failed_approach":
            dup = self._find_duplicate_lesson(
                title=clean_title,
                problem_description=clean_problem,
                proposed_lesson=clean_lesson,
                language=event.language,
                is_failed=True,
            )
            if dup is not None:
                return LearningOutcome(
                    action="REINFORCED_EXISTING",
                    experience_id=dup.experience_id,
                    verification_status=dup.verification_status,
                    knowledge_category=dup.knowledge_category,
                    deduplicated=True,
                    practical_check_passed=practical_ok,
                    reason="Matching failed_approach warning already stored (deduplicated).",
                    record=dup,
                )

            rec = self.memory.upsert_experience(
                root_task_id=event.root_task_id,
                experience_type=event.event_source,
                title=clean_title,
                problem_description=clean_problem,
                solution_summary=f"AVOID: {clean_lesson[:240]}",
                language=event.language,
                framework=event.framework,
                verification_status="AUDITED" if has_concrete_evidence else "OBSERVED",
                quality_score=0.35,
                source_type=f"learning_{event.event_source}",
                source_reference=event.artifact_reference or event.root_task_id,
                tags=list(set(event.tags + ["failed_approach", "anti_pattern"])),
                knowledge_category="failed_approach",
                prerequisites=event.prerequisites,
                knowledge_content=clean_lesson,
                confidence=0.8 if has_concrete_evidence else 0.4,
                version_context=event.version_context,
                is_failed_approach=True,
                audit_notes="Stored as negative caution warning; blocked from positive recommendations.",
            )
            if has_concrete_evidence:
                self.memory.add_evidence(
                    rec.experience_id,
                    evidence_type=event.evidence_type,
                    artifact_reference=event.artifact_reference,
                    verification_details=f"Confirmed failure warning: {event.verification_details}",
                )
            return LearningOutcome(
                action="RECORDED_FAILED_WARNING",
                experience_id=rec.experience_id,
                verification_status=rec.verification_status,
                knowledge_category="failed_approach",
                deduplicated=False,
                practical_check_passed=practical_ok,
                reason="Failed attempt stored strictly as failed_approach caution warning, never recommended procedure.",
                record=rec,
            )

        # Normalize positive knowledge category
        cat = (event.knowledge_category or "project_experience").strip().lower()
        if cat not in KNOWLEDGE_CATEGORIES or cat == "failed_approach":
            cat = "project_experience"

        # Case 2: Deduplicate positive lesson
        dup = self._find_duplicate_lesson(
            title=clean_title,
            problem_description=clean_problem,
            proposed_lesson=clean_lesson,
            language=event.language,
            is_failed=False,
        )
        if dup is not None:
            if has_concrete_evidence and dup.verification_status != "VERIFIED":
                ver = self.memory.verify_experience(
                    dup.experience_id,
                    evidence_type=event.evidence_type,
                    artifact_reference=event.artifact_reference,
                    verification_details=event.verification_details,
                    quality_score=max(dup.quality_score, 0.88),
                    solution_summary=clean_lesson[:280],
                )
                return LearningOutcome(
                    action="LEARNED_VERIFIED",
                    experience_id=ver.experience_id,
                    verification_status=ver.verification_status,
                    knowledge_category=ver.knowledge_category,
                    deduplicated=True,
                    practical_check_passed=practical_ok,
                    reason="Existing lesson upgraded to VERIFIED with concrete verification evidence.",
                    record=ver,
                )
            return LearningOutcome(
                action="REINFORCED_EXISTING",
                experience_id=dup.experience_id,
                verification_status=dup.verification_status,
                knowledge_category=dup.knowledge_category,
                deduplicated=True,
                practical_check_passed=practical_ok,
                reason="Duplicate engineering lesson skipped/reinforced cleanly.",
                record=dup,
            )

        # Case 3: New positive lesson -> require concrete evidence to mark VERIFIED
        base_status = "OBSERVED"
        conf = 0.55
        if event.event_source in ("adr", "code_review") and not has_concrete_evidence:
            base_status = "AUDITED"
            conf = 0.72

        rec = self.memory.upsert_experience(
            root_task_id=event.root_task_id,
            experience_type=event.event_source,
            title=clean_title,
            problem_description=clean_problem,
            solution_summary=clean_lesson[:280],
            language=event.language,
            framework=event.framework,
            verification_status=base_status,
            quality_score=0.75 if base_status == "AUDITED" else 0.45,
            source_type=f"learning_{event.event_source}",
            source_reference=event.artifact_reference or event.root_task_id,
            tags=list(set(event.tags + [cat, event.language.lower()] if event.language else event.tags + [cat])),
            knowledge_category=cat,
            prerequisites=event.prerequisites,
            knowledge_content=clean_lesson,
            confidence=conf,
            version_context=event.version_context,
            is_failed_approach=False,
        )

        if has_concrete_evidence:
            ver = self.memory.verify_experience(
                rec.experience_id,
                evidence_type=event.evidence_type,
                artifact_reference=event.artifact_reference,
                checksum=hashlib.sha256(clean_lesson.encode("utf-8")).hexdigest()[:16],
                verification_details=event.verification_details,
                quality_score=0.9,
                solution_summary=clean_lesson[:280],
            )
            # Upgrade confidence after verified evidence
            ver = self.memory.upsert_experience(
                experience_id=ver.experience_id,
                root_task_id=ver.root_task_id,
                title=ver.title,
                problem_description=ver.problem_description,
                verification_status="VERIFIED",
                knowledge_category=cat,
                confidence=0.92,
                audit_notes=f"Verified via {event.evidence_type}",
            )
            return LearningOutcome(
                action="LEARNED_VERIFIED",
                experience_id=ver.experience_id,
                verification_status="VERIFIED",
                knowledge_category=ver.knowledge_category,
                deduplicated=False,
                practical_check_passed=practical_ok,
                reason="Lesson validated with concrete evidence and promoted to VERIFIED.",
                record=ver,
            )

        return LearningOutcome(
            action="STORED_AUDITED" if base_status == "AUDITED" else "STORED_AUDITED",
            experience_id=rec.experience_id,
            verification_status=rec.verification_status,
            knowledge_category=rec.knowledge_category,
            deduplicated=False,
            practical_check_passed=practical_ok,
            reason="Stored unverified/audited observation; concrete test/execution evidence required before VERIFIED.",
            record=rec,
        )
