"""
DEVFORGE PEI-01A — Module I: Adaptive Engineering Orchestrator

Integrates Modules A-H cleanly atop DEVFORGE's existing persistent SQLite WAL
memory, knowledge store, repository indexer, and execution/debugging infrastructure:
  1. EngineeringIntentAnalyzer (Module A)
  2. EngineeringKnowledgeRetriever (Module C)
  3. TechnologyDecisionEngine + ADRs (Module E)
  4. EngineeringPlanner - 12 Stages + Atomic Tasks (Module F)
  5. DebuggingIntelligenceEngine (Module G)
  6. VerificationEvaluator (Module H)
  7. EngineeringLearningEngine (Module D)
  8. ExperienceMemoryStore (Module B)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional
import uuid

from ceicle.experience_memory import ExperienceMemoryStore
from research.knowledge_store import PersistentKnowledgeStore

from .debugging_intelligence import DebugCycleRecord, DebuggingIntelligenceEngine
from .intent_analyzer import EngineeringIntentAnalyzer, EngineeringIntentResult
from .knowledge_retriever import (
    EngineeringKnowledgeRetriever,
    KnowledgeRetrievalBundle,
    RetrievalContext,
)
from .learning_engine import EngineeringEventInput, EngineeringLearningEngine, LearningOutcome
from .planner import EngineeringPlan, EngineeringPlanner
from .technology_decision import (
    ProjectConstraints,
    TechnologyDecisionEngine,
    TechnologyEvaluationResult,
)
from .verification_evaluator import (
    EvidenceArtifact,
    UnresolvedDefect,
    VerificationAssessment,
    VerificationEvaluator,
)


@dataclass
class AdaptiveEngineeringResult:
    run_id: str
    intent: EngineeringIntentResult
    retrieval: KnowledgeRetrievalBundle
    tech_decision: Optional[TechnologyEvaluationResult]
    plan: EngineeringPlan
    debug_cycle: Optional[DebugCycleRecord] = None
    verification: Optional[VerificationAssessment] = None
    learning_outcomes: List[LearningOutcome] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "intent": self.intent.to_dict(),
            "retrieval": self.retrieval.to_dict(),
            "tech_decision": self.tech_decision.to_dict() if self.tech_decision else None,
            "plan": self.plan.to_dict(),
            "debug_cycle": self.debug_cycle.to_dict() if self.debug_cycle else None,
            "verification": self.verification.to_dict() if self.verification else None,
            "learning_outcomes": [lo.to_dict() for lo in self.learning_outcomes],
        }

    def format_explanation(self, *, mode: str = "technical") -> str:
        """Render the 7 transparent PEI explanation blocks cleanly for Simple or Technical mode."""
        is_simple = (mode or "").strip().lower() == "simple"
        lines: List[str] = []

        # 1. What DEVFORGE understood
        lines.append("=== 1. WHAT DEVFORGE UNDERSTOOD ===" if not is_simple else "1. What DEVFORGE Understood:")
        lines.append(
            f"  Category: {self.intent.primary_category} | Scope: {self.intent.scope_complexity} | Risk: {self.intent.risk_level}"
        )
        lines.append(f"  Goal: {self.intent.user_objective}")
        lines.append(f"  Stage: {self.intent.development_stage} | Direct 1.5B Allowed: {self.intent.direct_to_1_5b_allowed}")

        # 2. Knowledge retrieved & why
        lines.append("\n=== 2. KNOWLEDGE RETRIEVED & WHY ===" if not is_simple else "\n2. Past Knowledge Found & Why:")
        if self.retrieval.recommended_items:
            for item in self.retrieval.recommended_items:
                lines.append(
                    f"  • [{item.verification_status}] {item.title} ({item.knowledge_category}) -> {'; '.join(item.retrieval_reasons[:2])}"
                )
        else:
            lines.append("  • No directly matched verified prior lessons; proceeding from base engineering standards.")
        if self.retrieval.caution_warnings:
            for w in self.retrieval.caution_warnings:
                lines.append(f"  ! [WARNING / AVOID] {w.title}: {w.content[:140]}")

        # 3. Selected technologies & alternatives
        lines.append("\n=== 3. TECHNOLOGY DECISIONS & ALTERNATIVES ===" if not is_simple else "\n3. Technology Choices & Why:")
        if self.tech_decision:
            for cat, chosen in self.tech_decision.selected_summary.items():
                lines.append(f"  • {cat}: {chosen}")
            for adr in self.tech_decision.all_adrs()[:3]:
                alts = ", ".join(a.name for a in adr.alternatives[:2])
                lines.append(f"    ADR ({adr.category}): {adr.rationale} | Alternatives considered: {alts}")
        else:
            lines.append("  • Reused existing task/repository stack without introducing new architecture.")

        # 4. Implementation plan
        lines.append("\n=== 4. IMPLEMENTATION PLAN ===" if not is_simple else "\n4. Step-by-Step Plan:")
        for t in self.plan.atomic_tasks[:8]:
            files = ", ".join(t.expected_files) if t.expected_files else "(diagnosis/verification)"
            lines.append(f"  • [{t.stage}] {t.objective} -> {files}")

        # 5. Diagnostic findings
        lines.append("\n=== 5. DIAGNOSTIC & DEBUG FINDINGS ===" if not is_simple else "\n5. Issues & Diagnostics:")
        if self.debug_cycle:
            lines.append(f"  • Cycle Stage: {self.debug_cycle.current_stage} | Result: {self.debug_cycle.final_result}")
            lines.append(f"  • Root Cause: {self.debug_cycle.confirmed_root_cause or '(investigating)'}")
            lines.append(f"  • Fix Summary: {self.debug_cycle.fix_summary or '(pending)'}")
        elif self.intent.error_signals:
            lines.append(f"  • Detected error signals: {', '.join(self.intent.error_signals)}")
        else:
            lines.append("  • No active failures reported during planning.")

        # 6. Verification results & unresolved defects
        lines.append("\n=== 6. VERIFICATION STATUS & DEFECTS ===" if not is_simple else "\n6. Verification & Remaining Checks:")
        if self.verification:
            lines.append(f"  • Highest Evidence State: {self.verification.highest_state_reached}")
            lines.append(f"  • Verdict: {self.verification.honest_verdict_summary}")
            if self.verification.unresolved_defects:
                for d in self.verification.unresolved_defects:
                    lines.append(f"  ! Defect [{d.severity}]: {d.description}")
        else:
            lines.append("  • Current State: Planned (execution & test evidence required before Verified/Accepted).")

        # 7. Lessons learned & status
        lines.append("\n=== 7. LESSONS LEARNED ===" if not is_simple else "\n7. Saved Engineering Lessons:")
        if self.learning_outcomes:
            for lo in self.learning_outcomes:
                lines.append(f"  • [{lo.verification_status}] {lo.action} ({lo.knowledge_category}): {lo.reason}")
        else:
            lines.append("  • No unverified assumptions saved as proven lessons.")

        return "\n".join(lines)


class AdaptiveEngineeringOrchestrator:
    """Unified PEI-01A coordinator linking Intent -> Retrieval -> ADR -> Planning -> Debug -> Verify -> Learn."""

    def __init__(
        self,
        memory_store: Optional[ExperienceMemoryStore] = None,
        knowledge_store: Optional[PersistentKnowledgeStore] = None,
    ) -> None:
        self.memory = memory_store or ExperienceMemoryStore()
        self.knowledge_store = knowledge_store
        self.intent_analyzer = EngineeringIntentAnalyzer()
        self.retriever = EngineeringKnowledgeRetriever(self.memory, self.knowledge_store)
        self.learning_engine = EngineeringLearningEngine(self.memory)
        self.tech_engine = TechnologyDecisionEngine(self.memory)
        self.planner = EngineeringPlanner()
        self.debugger = DebuggingIntelligenceEngine(self.memory, self.learning_engine)
        self.verifier = VerificationEvaluator()

    @staticmethod
    def _constraints_from_intent(
        intent: EngineeringIntentResult,
        *,
        override: Optional[ProjectConstraints] = None,
    ) -> ProjectConstraints:
        if override is not None:
            return override
        low = intent.raw_prompt.lower()
        hosting = str(intent.constraints.get("hosting_environment") or "unspecified")
        low_ram = bool(intent.constraints.get("low_ram", False))
        prod_type = "web_app"
        if "backend" in low or "rest api" in low or "microservice" in low:
            prod_type = "backend_api"
        elif "desktop" in low:
            prod_type = "desktop_app"
        elif "android" in low or "mobile" in low:
            prod_type = "mobile_app"
        elif "website" in low and "portal" not in low and "database" not in low and "login" not in low:
            prod_type = "interactive_website"
        elif "cli" in low or "script" in low:
            prod_type = "cli_tool"

        scale = "large" if any(k in low for k in ("high traffic", "enterprise", "scalable", "thousands")) else "small"
        complexity = "high" if any(k in low for k in ("distributed", "microservice", "multi-tenant", "real-time")) else (
            "medium" if intent.scope_complexity == "complex_project" else "low"
        )
        return ProjectConstraints(
            product_type=prod_type,
            scale=scale,
            complexity=complexity,
            hosting_environment=hosting,
            hardware_constraints="low_ram" if low_ram else "standard",
            budget_sensitivity=str(intent.constraints.get("budget_sensitivity") or "standard"),
            offline_required=bool(intent.constraints.get("offline_only", False) or prod_type == "desktop_app"),
            realtime_or_async=any(k in low for k in ("realtime", "real-time", "websocket", "async", "streaming")),
            concurrent_writes=any(k in low for k in ("concurrent", "high concurrency", "multi-user write")),
            relational_data=any(k in low for k in ("sql", "mysql", "postgres", "sqlite", "database", "portal", "user", "student", "auth", "login", "migration")),
            seo_ssr_needed=any(k in low for k in ("seo", "ssr", "server-side render")),
            existing_stack=list(intent.existing_technology),
        )

    def analyze_and_plan(
        self,
        prompt: str,
        *,
        existing_workspace_info: Optional[Dict[str, Any]] = None,
        repo_summary: Optional[Dict[str, Any]] = None,
        constraints_override: Optional[ProjectConstraints] = None,
        run_tech_decision: Optional[bool] = None,
        persist_adrs: bool = True,
        explicit_language: Optional[str] = None,
        explicit_framework: Optional[str] = None,
        explicit_database: Optional[str] = None,
    ) -> AdaptiveEngineeringResult:
        run_id = f"pei_{uuid.uuid4().hex[:10]}"
        intent = self.intent_analyzer.analyze(
            prompt,
            existing_workspace_info=existing_workspace_info,
            repo_summary=repo_summary,
        )

        # Evaluate technology decision for New project / Architecture design / complex tasks
        should_decide_tech = (
            run_tech_decision
            if run_tech_decision is not None
            else (
                intent.primary_category in ("New project", "Architecture design", "Deployment")
                or intent.scope_complexity == "complex_project"
                or constraints_override is not None
            )
        )
        tech_dec: Optional[TechnologyEvaluationResult] = None
        if should_decide_tech:
            constraints = self._constraints_from_intent(intent, override=constraints_override)
            tech_dec = self.tech_engine.evaluate(
                project_context=intent.user_objective,
                constraints=constraints,
                persist_adrs=persist_adrs,
            )

        # Determine active language/framework/database prioritizing explicit registry choices
        active_lang = explicit_language or (intent.detected_languages[0] if intent.detected_languages else None)
        active_fw = explicit_framework or (intent.detected_frameworks[0] if intent.detected_frameworks else None)
        if not active_lang and tech_dec and tech_dec.backend:
            be = tech_dec.backend.selected_technology
            if "PHP" in be:
                active_lang = "PHP"
            elif "Python" in be:
                active_lang = "Python"
            elif "Node" in be or "NestJS" in be:
                active_lang = "JavaScript"

        deps = list(intent.detected_frameworks)
        if explicit_framework and explicit_framework not in deps:
            deps.append(explicit_framework)
        if explicit_database and explicit_database not in deps:
            deps.append(explicit_database)
        elif tech_dec and tech_dec.database:
            deps.append(tech_dec.database.selected_technology)

        retrieval = self.retriever.retrieve(
            RetrievalContext(
                task_description=prompt,
                intent_category=intent.primary_category,
                development_stage=intent.development_stage,
                language=active_lang,
                framework=active_fw,
                database=explicit_database or (tech_dec.database.selected_technology if tech_dec and tech_dec.database else None),
                dependencies=deps,
                error_signals=list(intent.error_signals),
                max_items=5,
                include_failed_warnings=True,
            )
        )

        plan = self.planner.build_plan(
            plan_id=run_id,
            intent=intent,
            tech_decision=tech_dec,
            retrieved_knowledge=retrieval,
            repo_summary=repo_summary,
        )

        return AdaptiveEngineeringResult(
            run_id=run_id,
            intent=intent,
            retrieval=retrieval,
            tech_decision=tech_dec,
            plan=plan,
        )

    def evaluate_and_learn(
        self,
        result: AdaptiveEngineeringResult,
        *,
        code_generated: bool,
        files_written: bool,
        syntax_passed: bool,
        security_passed: bool,
        integrated: bool,
        unit_tests_passed: bool,
        integration_or_regression_passed: bool,
        requirements_checked: bool,
        human_accepted: bool = False,
        defects: Optional[List[UnresolvedDefect]] = None,
        proposed_lesson_title: Optional[str] = None,
        proposed_lesson_content: Optional[str] = None,
        knowledge_category: str = "verified_reusable_skill",
        language: Optional[str] = None,
        framework: Optional[str] = None,
    ) -> AdaptiveEngineeringResult:
        assessment = self.verifier.evaluate(
            code_generated=code_generated,
            files_written=files_written,
            syntax_passed=syntax_passed,
            security_passed=security_passed,
            integrated=integrated,
            unit_tests_passed=unit_tests_passed,
            integration_or_regression_passed=integration_or_regression_passed,
            requirements_checked=requirements_checked,
            human_accepted=human_accepted,
            defects=defects,
        )
        result.verification = assessment

        eff_lang = language or (result.intent.detected_languages[0] if result.intent.detected_languages else "")
        eff_fw = framework or (result.intent.detected_frameworks[0] if result.intent.detected_frameworks else "")
        if not eff_lang and result.tech_decision and result.tech_decision.backend:
            if "PHP" in result.tech_decision.backend.selected_technology:
                eff_lang = "PHP"
            elif "Python" in result.tech_decision.backend.selected_technology:
                eff_lang = "Python"

        if assessment.ready_for_learning_promotion and proposed_lesson_content:
            lo = self.learning_engine.learn(
                EngineeringEventInput(
                    root_task_id=result.run_id,
                    event_source="implementation",
                    title=proposed_lesson_title or f"Verified pattern: {result.intent.user_objective[:80]}",
                    problem_description=result.intent.user_objective,
                    proposed_lesson=proposed_lesson_content,
                    outcome_passed=True,
                    language=eff_lang,
                    framework=eff_fw,
                    knowledge_category=knowledge_category,
                    evidence_type=f"verification_{assessment.highest_state_reached.lower()}",
                    verification_details=assessment.honest_verdict_summary,
                )
            )
            result.learning_outcomes.append(lo)
        elif not assessment.ready_for_learning_promotion and proposed_lesson_content:
            # Store failure or incomplete work honestly WITHOUT promoting to VERIFIED recommended skill
            lo = self.learning_engine.learn(
                EngineeringEventInput(
                    root_task_id=result.run_id,
                    event_source="failed_attempt" if defects else "implementation",
                    title=proposed_lesson_title or f"Incomplete/unverified attempt: {result.intent.user_objective[:70]}",
                    problem_description=result.intent.user_objective,
                    proposed_lesson=proposed_lesson_content,
                    outcome_passed=False if defects else True,
                    language=eff_lang,
                    framework=eff_fw,
                    knowledge_category="failed_approach" if defects else "project_experience",
                    evidence_type="",
                    verification_details="",
                )
            )
            result.learning_outcomes.append(lo)
        return result
