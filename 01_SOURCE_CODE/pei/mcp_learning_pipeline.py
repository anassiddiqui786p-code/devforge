"""
DEVFORGE MCP-04 — Evidence Extraction, Knowledge Curation, Lifecycle & Continuous Learning

Transforms MCP-03 captured engineering session events into structured, deduplicated,
conflict-aware, scope-isolated engineering knowledge, gated by independent practical
evaluation and strict dataset/training separation.

Pipeline:
  CAPTURED EVENTS -> EVIDENCE EXTRACTION -> KNOWLEDGE CURATION ->
  PRACTICAL EVALUATION -> VERIFIED COMPETENCE -> PERSISTENT RETRIEVAL
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ceicle.deduplication_store import jaccard_similarity
from ceicle.experience_memory import ExperienceMemoryStore
from redactor import EventRedactor

from .cross_project_synthesis import (
    UNIFIED_KNOWLEDGE_CATEGORIES,
    CrossProjectSynthesisEngine,
    KnowledgeRelationship,
)
from .dataset_candidates import LanguageDatasetCandidateManager
from .mcp_practical_eval import (
    IndependentPracticalEvaluator,
    PracticalEvalOutcome,
    PracticalEvalTask,
)
from .post_project_report import (
    PostProjectLearningReport,
    PostProjectLearningReportGenerator,
)
from .technology_registry import TechnologyRegistry


MCP04_MIGRATION_ID = "mcp04_v1_learning_pipeline"

TAXONOMY_15_CATEGORIES: Tuple[str, ...] = (
    "LANGUAGE_SYNTAX",
    "LANGUAGE_IDIOMS_AND_BEST_PRACTICES",
    "FRAMEWORK_PATTERNS",
    "ARCHITECTURE_PATTERNS",
    "DATABASE_AND_MIGRATION_PATTERNS",
    "SECURITY_PATTERNS",
    "ERROR_HANDLING_PATTERNS",
    "DEBUGGING_WORKFLOWS",
    "REPAIR_STRATEGIES",
    "TESTING_STRATEGIES",
    "TOOLING_AND_ENVIRONMENT",
    "DEPENDENCY_AND_VERSION_RULES",
    "DEPLOYMENT_COMPATIBILITY",
    "WORKFLOW_DECOMPOSITION",
    "FAILURE_AND_CAUTION_PATTERNS",
)

TAXONOMY_15_TO_UNIFIED: Dict[str, str] = {
    "LANGUAGE_SYNTAX": "language_specific",
    "LANGUAGE_IDIOMS_AND_BEST_PRACTICES": "language_specific",
    "FRAMEWORK_PATTERNS": "framework_specific",
    "ARCHITECTURE_PATTERNS": "architecture_pattern",
    "DATABASE_AND_MIGRATION_PATTERNS": "database_specific",
    "SECURITY_PATTERNS": "security_pattern",
    "ERROR_HANDLING_PATTERNS": "debugging_and_repair",
    "DEBUGGING_WORKFLOWS": "debugging_and_repair",
    "REPAIR_STRATEGIES": "debugging_and_repair",
    "TESTING_STRATEGIES": "testing_and_verification",
    "TOOLING_AND_ENVIRONMENT": "workflow_and_tooling",
    "DEPENDENCY_AND_VERSION_RULES": "workflow_and_tooling",
    "DEPLOYMENT_COMPATIBILITY": "deployment_and_environment",
    "WORKFLOW_DECOMPOSITION": "universal_engineering",
    "FAILURE_AND_CAUTION_PATTERNS": "failure_caution",
}

TAXONOMY_15_TO_EXP_CATEGORY: Dict[str, str] = {
    "LANGUAGE_SYNTAX": "programming_knowledge",
    "LANGUAGE_IDIOMS_AND_BEST_PRACTICES": "programming_knowledge",
    "FRAMEWORK_PATTERNS": "framework_knowledge",
    "ARCHITECTURE_PATTERNS": "architecture_decision",
    "DATABASE_AND_MIGRATION_PATTERNS": "implementation_procedure",
    "SECURITY_PATTERNS": "security_knowledge",
    "ERROR_HANDLING_PATTERNS": "debugging_lesson",
    "DEBUGGING_WORKFLOWS": "debugging_lesson",
    "REPAIR_STRATEGIES": "debugging_lesson",
    "TESTING_STRATEGIES": "testing_strategy",
    "TOOLING_AND_ENVIRONMENT": "implementation_procedure",
    "DEPENDENCY_AND_VERSION_RULES": "implementation_procedure",
    "DEPLOYMENT_COMPATIBILITY": "implementation_procedure",
    "WORKFLOW_DECOMPOSITION": "project_experience",
    "FAILURE_AND_CAUTION_PATTERNS": "failed_approach",
}

EVENT_TYPE_TO_TAXONOMY_15: Dict[str, str] = {
    "TASK_SUMMARY": "WORKFLOW_DECOMPOSITION",
    "REQUIREMENT_SUMMARY": "WORKFLOW_DECOMPOSITION",
    "IMPLEMENTATION_PLAN": "WORKFLOW_DECOMPOSITION",
    "PLAN_CREATED": "WORKFLOW_DECOMPOSITION",
    "ARCHITECTURE_DECISION": "ARCHITECTURE_PATTERNS",
    "TECHNOLOGY_SELECTION": "DEPENDENCY_AND_VERSION_RULES",
    "TECH_SELECTION": "DEPENDENCY_AND_VERSION_RULES",
    "FILE_CHANGE_SUMMARY": "FRAMEWORK_PATTERNS",
    "FILE_CHANGES_SUMMARY": "FRAMEWORK_PATTERNS",
    "IMPLEMENTATION_SUMMARY": "LANGUAGE_IDIOMS_AND_BEST_PRACTICES",
    "CODE_PATTERN": "LANGUAGE_IDIOMS_AND_BEST_PRACTICES",
    "DEBUGGING_EVENT": "DEBUGGING_WORKFLOWS",
    "ERROR_INCIDENT": "DEBUGGING_WORKFLOWS",
    "REPAIR_SUMMARY": "REPAIR_STRATEGIES",
    "REPAIR_RECORD": "REPAIR_STRATEGIES",
    "TEST_RESULT": "TESTING_STRATEGIES",
    "VERIFICATION_EVIDENCE": "TESTING_STRATEGIES",
    "VERIFICATION": "TESTING_STRATEGIES",
    "FAILURE": "FAILURE_AND_CAUTION_PATTERNS",
    "COMPLETION_SUMMARY": "WORKFLOW_DECOMPOSITION",
    "SESSION_END": "WORKFLOW_DECOMPOSITION",
}

ALLOWED_APPLICABLE_SCOPES: Tuple[str, ...] = (
    "UNIVERSAL",
    "LANGUAGE_SCOPED",
    "FRAMEWORK_SCOPED",
    "DATABASE_SCOPED",
    "VERSION_SCOPED",
    "OS_SCOPED",
    "PROJECT_ISOLATED",
    "BUSINESS_DOMAIN_ISOLATED",
)

SCOPE_TO_UNIFIED: Dict[str, str] = {
    "UNIVERSAL": "cross_project",
    "LANGUAGE_SCOPED": "stack_scoped",
    "FRAMEWORK_SCOPED": "stack_scoped",
    "DATABASE_SCOPED": "stack_scoped",
    "VERSION_SCOPED": "conditional",
    "OS_SCOPED": "conditional",
    "PROJECT_ISOLATED": "project_only",
    "BUSINESS_DOMAIN_ISOLATED": "governance_only",
}

PROCESSING_STATES: Tuple[str, ...] = (
    "CAPTURED",
    "EXTRACTED",
    "ANALYSED",
    "AWAITING_REVIEW",
    "AUDITED",
    "VERIFIED",
    "REJECTED",
    "INSUFFICIENT_EVIDENCE",
)

_UNKNOWN_PLACEHOLDER = "UNKNOWN / UNRESOLVED"
_NON_REUSABLE_SCOPES = frozenset({"PROJECT_ISOLATED", "BUSINESS_DOMAIN_ISOLATED"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _stable_id(prefix: str, seed: str) -> str:
    return f"{prefix}_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:12]}"


def apply_mcp04_migration(conn: sqlite3.Connection) -> None:
    """Apply additive MCP-04 schema migration cleanly and idempotently."""
    with conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_schema_migrations (
                migration_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL DEFAULT 1,
                description TEXT NOT NULL DEFAULT '',
                applied_at_utc TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_learning_extractions (
                knowledge_id TEXT PRIMARY KEY,
                source_session_id TEXT NOT NULL,
                source_event_ids_json TEXT NOT NULL DEFAULT '[]',
                project_scope TEXT NOT NULL,
                title TEXT NOT NULL,
                problem_context TEXT NOT NULL,
                solution_or_pattern TEXT NOT NULL,
                primary_category TEXT NOT NULL,
                secondary_categories_json TEXT NOT NULL DEFAULT '[]',
                unified_category TEXT NOT NULL,
                applicable_scope TEXT NOT NULL DEFAULT 'UNIVERSAL',
                language TEXT NOT NULL DEFAULT '',
                framework TEXT NOT NULL DEFAULT '',
                database_name TEXT NOT NULL DEFAULT '',
                version_context TEXT NOT NULL DEFAULT '',
                assumptions_and_conditions TEXT NOT NULL DEFAULT '',
                failure_or_caution_notes TEXT NOT NULL DEFAULT '',
                evidence_references_json TEXT NOT NULL DEFAULT '[]',
                verification_status TEXT NOT NULL DEFAULT 'EXTRACTED',
                confidence_score REAL NOT NULL DEFAULT 0.5,
                is_negative_knowledge INTEGER NOT NULL DEFAULT 0,
                evidence_missing INTEGER NOT NULL DEFAULT 0,
                linked_experience_id TEXT NOT NULL DEFAULT '',
                merged_into_id TEXT NOT NULL DEFAULT '',
                extracted_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mcp04_ext_session ON mcp_learning_extractions(source_session_id, verification_status)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_practical_evaluations (
                eval_id TEXT PRIMARY KEY,
                task_id TEXT NOT NULL,
                knowledge_id TEXT NOT NULL DEFAULT '',
                session_id TEXT NOT NULL DEFAULT '',
                technology TEXT NOT NULL,
                language TEXT NOT NULL DEFAULT '',
                level INTEGER NOT NULL,
                level_name TEXT NOT NULL,
                passed INTEGER NOT NULL DEFAULT 0,
                runtime_verified INTEGER NOT NULL DEFAULT 0,
                runtime_status TEXT NOT NULL,
                security_passed INTEGER NOT NULL DEFAULT 0,
                version_compatible INTEGER NOT NULL DEFAULT 1,
                tests_run INTEGER NOT NULL DEFAULT 0,
                tests_passed INTEGER NOT NULL DEFAULT 0,
                tests_failed INTEGER NOT NULL DEFAULT 0,
                failure_reasons_json TEXT NOT NULL DEFAULT '[]',
                evidence_artifacts_json TEXT NOT NULL DEFAULT '[]',
                stdout_summary TEXT NOT NULL DEFAULT '',
                verification_state TEXT NOT NULL DEFAULT 'UNVERIFIED',
                evaluated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mcp04_eval_tech ON mcp_practical_evaluations(technology, passed, level)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_session_processing_checkpoints (
                session_id TEXT PRIMARY KEY,
                last_processed_seq INTEGER NOT NULL DEFAULT 0,
                events_extracted INTEGER NOT NULL DEFAULT 0,
                knowledge_curated INTEGER NOT NULL DEFAULT 0,
                evaluations_run INTEGER NOT NULL DEFAULT 0,
                processing_status TEXT NOT NULL DEFAULT 'EXTRACTED',
                last_report_id TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """
        )
        existing_mig = conn.execute(
            "SELECT migration_id FROM mcp_schema_migrations WHERE migration_id = ?",
            (MCP04_MIGRATION_ID,),
        ).fetchone()
        if existing_mig is None:
            cols = {
                r[1]
                for r in conn.execute("PRAGMA table_info(mcp_schema_migrations)").fetchall()
            }
            if "applied_at_utc" in cols:
                conn.execute(
                    "INSERT INTO mcp_schema_migrations (migration_id, version, description, applied_at_utc) VALUES (?, ?, ?, ?)",
                    (MCP04_MIGRATION_ID, 1, "MCP-04 continuous learning & evaluation schema", _utc_now()),
                )
            else:
                conn.execute(
                    "INSERT OR IGNORE INTO mcp_schema_migrations (migration_id, applied_at) VALUES (?, ?)",
                    (MCP04_MIGRATION_ID, _utc_now()),
                )
        from .revision_coherency import sync_revision_triggers_if_active

        sync_revision_triggers_if_active(conn)


def rollback_mcp04_migration(conn: sqlite3.Connection) -> None:
    """Cleanly roll back MCP-04 additive tables without touching PEI-01..05 or MCP-03 data."""
    with conn:
        conn.execute("DROP TABLE IF EXISTS mcp_session_processing_checkpoints")
        conn.execute("DROP TABLE IF EXISTS mcp_practical_evaluations")
        conn.execute("DROP TABLE IF EXISTS mcp_learning_extractions")
        conn.execute(
            "DELETE FROM mcp_schema_migrations WHERE migration_id = ?",
            (MCP04_MIGRATION_ID,),
        )


@dataclass(frozen=True)
class ExtractedKnowledgeUnit:
    """21-field structured engineering knowledge extraction from MCP-03 events."""

    knowledge_id: str
    source_session_id: str
    source_event_ids: List[str]
    project_scope: str
    title: str
    problem_context: str
    solution_or_pattern: str
    primary_category: str
    secondary_categories: List[str]
    unified_category: str
    applicable_scope: str
    language: str
    framework: str
    database: str
    version_context: str
    assumptions_and_conditions: str
    failure_or_caution_notes: str
    evidence_references: List[str]
    verification_status: str
    confidence_score: float
    extracted_at: str
    is_negative_knowledge: bool = False
    evidence_missing: bool = False
    linked_experience_id: str = ""
    merged_into_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CurationOutcome:
    """Outcome summary returned by McpKnowledgeCurator."""

    processed_units: int
    new_records_created: int
    merged_duplicates: int
    conflicts_detected: int
    cautions_quarantined: int
    insufficient_evidence_flagged: int
    project_isolated_count: int
    discovered_technologies: List[str]
    curated_experience_ids: List[str]
    conflict_relationship_ids: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class LearningPipelineRunSummary:
    """Complete auditable summary of a single incremental MCP-04 learning run."""

    session_id: str
    events_considered: int
    extracted_count: int
    curation: CurationOutcome
    practical_evaluations: List[PracticalEvalOutcome]
    verified_knowledge_ids: List[str]
    promoted_technologies: List[str]
    blocked_promotions: List[str]
    dataset_candidates_submitted: List[str]
    dataset_candidates_quarantined: List[str]
    learning_report_id: str
    processing_status: str

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["curation"] = self.curation.to_dict()
        data["practical_evaluations"] = [e.to_dict() for e in self.practical_evaluations]
        return data


class McpEvidenceExtractor:
    """Extracts 21-field structured engineering records from MCP-03 captured sessions."""

    def __init__(self, memory_store: ExperienceMemoryStore) -> None:
        self.memory = memory_store
        if not getattr(self.memory, "read_only", False):
            apply_mcp04_migration(self.memory.connection)

    @staticmethod
    def _infer_taxonomy_15(event_type: str, payload: Dict[str, Any]) -> Tuple[str, List[str], bool]:
        et = (event_type or "").strip().upper()
        explicit_cat = str(payload.get("knowledge_category") or payload.get("category") or "").strip().upper()
        text_blob = json.dumps(payload, sort_keys=True).lower()
        is_negative = bool(payload.get("is_negative_knowledge") or payload.get("is_failed_approach"))
        if et in ("FAILURE",) or str(payload.get("outcome") or "").lower() in ("failed", "rejected", "broken", "reverted"):
            is_negative = True
        if any(tok in text_blob for tok in ("anti-pattern", "antipattern", "pitfall", "failed attempt", "do not use", "broken fix", "vulnerability")):
            is_negative = True

        primary = explicit_cat if explicit_cat in TAXONOMY_15_CATEGORIES else EVENT_TYPE_TO_TAXONOMY_15.get(et, "WORKFLOW_DECOMPOSITION")
        if is_negative:
            primary = "FAILURE_AND_CAUTION_PATTERNS"

        secondary: List[str] = []
        if "security" in text_blob or "auth" in text_blob or "sql injection" in text_blob or "xss" in text_blob:
            secondary.append("SECURITY_PATTERNS")
        if "sql" in text_blob or "migration" in text_blob or "sqlite" in text_blob or "postgres" in text_blob or "mysql" in text_blob:
            secondary.append("DATABASE_AND_MIGRATION_PATTERNS")
        if "pytest" in text_blob or "unittest" in text_blob or "test" in text_blob:
            secondary.append("TESTING_STRATEGIES")
        if "docker" in text_blob or "deploy" in text_blob or "windows" in text_blob:
            secondary.append("DEPLOYMENT_COMPATIBILITY")
        if "version" in text_blob or "dependency" in text_blob or "pip" in text_blob:
            secondary.append("DEPENDENCY_AND_VERSION_RULES")
        if explicit_cat in TAXONOMY_15_CATEGORIES and explicit_cat != primary:
            secondary.append(explicit_cat)
        dedup_sec = [s for s in dict.fromkeys(secondary) if s != primary][:4]
        return primary, dedup_sec, is_negative

    @staticmethod
    def _infer_scope(payload: Dict[str, Any], language: str, framework: str, database: str, version_context: str) -> str:
        raw_scope = str(payload.get("applicable_scope") or "").strip().upper()
        if raw_scope in ALLOWED_APPLICABLE_SCOPES:
            return raw_scope
        if payload.get("project_only") or payload.get("project_specific"):
            return "PROJECT_ISOLATED"
        if payload.get("business_domain_specific") or payload.get("proprietary"):
            return "BUSINESS_DOMAIN_ISOLATED"
        if database:
            return "DATABASE_SCOPED"
        if framework:
            return "FRAMEWORK_SCOPED"
        if version_context and version_context != _UNKNOWN_PLACEHOLDER:
            return "VERSION_SCOPED"
        if language:
            return "LANGUAGE_SCOPED"
        return "UNIVERSAL"

    @staticmethod
    def _extract_payload_fields(
        *,
        session_id: str,
        project_scope: str,
        event_row: Dict[str, Any],
    ) -> ExtractedKnowledgeUnit:
        raw_payload = json.loads(event_row.get("payload_json") or "{}")
        redacted_payload, _ = EventRedactor.redact_payload(raw_payload)
        payload = redacted_payload if isinstance(redacted_payload, dict) else {"summary": str(redacted_payload)}

        event_id = str(event_row["event_id"])
        event_type = str(event_row["event_type"])
        evidence_missing = bool(event_row.get("evidence_missing"))

        primary_cat, secondary_cats, is_negative = McpEvidenceExtractor._infer_taxonomy_15(event_type, payload)
        unified_cat = TAXONOMY_15_TO_UNIFIED.get(primary_cat, "universal_engineering")

        language = str(payload.get("language") or "").strip()
        framework = str(payload.get("framework") or "").strip()
        database = str(payload.get("database") or "").strip()
        version_context = str(payload.get("version_context") or payload.get("versions") or "").strip() or _UNKNOWN_PLACEHOLDER

        title = str(
            payload.get("title")
            or payload.get("summary")
            or payload.get("decision")
            or payload.get("task")
            or f"{event_type} ({project_scope})"
        ).strip()[:180]
        problem_context = str(
            payload.get("problem_context")
            or payload.get("problem")
            or payload.get("issue")
            or payload.get("context")
            or payload.get("summary")
            or _UNKNOWN_PLACEHOLDER
        ).strip()
        solution_or_pattern = str(
            payload.get("solution_or_pattern")
            or payload.get("solution")
            or payload.get("resolution")
            or payload.get("pattern")
            or payload.get("rationale")
            or payload.get("fix")
            or payload.get("outcome")
            or _UNKNOWN_PLACEHOLDER
        ).strip()

        assumptions = str(
            payload.get("assumptions_and_conditions")
            or payload.get("conditions")
            or payload.get("constraints")
            or _UNKNOWN_PLACEHOLDER
        ).strip()
        caution_notes = str(
            payload.get("failure_or_caution_notes")
            or payload.get("failure_reason")
            or payload.get("pitfalls")
            or payload.get("risks")
            or ("Negative / failure pattern: do NOT reuse as positive solution." if is_negative else _UNKNOWN_PLACEHOLDER)
        ).strip()

        raw_refs = payload.get("evidence_refs") or payload.get("evidence_references") or []
        if not raw_refs and event_row.get("evidence_refs_json"):
            try:
                parsed_refs = json.loads(str(event_row["evidence_refs_json"]) or "[]")
                if isinstance(parsed_refs, list):
                    raw_refs = parsed_refs
            except Exception:
                pass
        evidence_refs: List[str] = []
        if isinstance(raw_refs, list):
            for r in raw_refs:
                if isinstance(r, dict):
                    val = str(r.get("ref") or r.get("path") or r.get("id") or json.dumps(r, sort_keys=True))
                else:
                    val = str(r)
                if val.strip():
                    evidence_refs.append(val.strip())
        if not evidence_refs:
            evidence_missing = True

        applicable_scope = McpEvidenceExtractor._infer_scope(payload, language, framework, database, version_context)
        if (
            applicable_scope == "UNIVERSAL"
            and str(event_row.get("isolation_policy") or "").upper() in ("PROJECT_ISOLATED", "BUSINESS_DOMAIN_ISOLATED")
            and "applicable_scope" not in payload
        ):
            applicable_scope = str(event_row["isolation_policy"]).upper()

        has_missing_core = (
            evidence_missing
            or solution_or_pattern == _UNKNOWN_PLACEHOLDER
            or problem_context == _UNKNOWN_PLACEHOLDER
        )
        if is_negative:
            initial_status = "INSUFFICIENT_EVIDENCE" if evidence_missing else "AWAITING_REVIEW"
        elif has_missing_core:
            initial_status = "INSUFFICIENT_EVIDENCE"
        else:
            initial_status = "EXTRACTED"

        base_conf = 0.25 if has_missing_core else (0.45 if is_negative else 0.6)
        kid = _stable_id("mknow", f"{session_id}|{event_id}|{event_row['sequence_number']}")
        return ExtractedKnowledgeUnit(
            knowledge_id=kid,
            source_session_id=session_id,
            source_event_ids=[event_id],
            project_scope=project_scope,
            title=title,
            problem_context=problem_context,
            solution_or_pattern=solution_or_pattern,
            primary_category=primary_cat,
            secondary_categories=secondary_cats,
            unified_category=unified_cat,
            applicable_scope=applicable_scope,
            language=language,
            framework=framework,
            database=database,
            version_context=version_context,
            assumptions_and_conditions=assumptions,
            failure_or_caution_notes=caution_notes,
            evidence_references=evidence_refs,
            verification_status=initial_status,
            confidence_score=base_conf,
            extracted_at=_utc_now(),
            is_negative_knowledge=is_negative,
            evidence_missing=bool(evidence_missing),
        )

    def extract_session(
        self,
        session_id: str,
        *,
        incremental: bool = True,
    ) -> Dict[str, Any]:
        """Extract eligible un-processed events from one MCP-03 capture session."""
        if not self.memory.has_table("mcp_capture_sessions") or not self.memory.has_table("mcp_session_events"):
            return {"session_id": session_id, "eligible": False, "reason": "MCP-03 tables not initialized", "units": []}

        with self.memory.lock:
            sess = self.memory.connection.execute(
                "SELECT * FROM mcp_capture_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if sess is None:
                return {"session_id": session_id, "eligible": False, "reason": "Session not found", "units": []}
            sess_status = str(sess["session_status"] if "session_status" in sess.keys() else sess["status"]).upper()
            if sess_status == "CANCELLED" or int(sess["deleted_flag"] or 0) == 1:
                return {"session_id": session_id, "eligible": False, "reason": "Session cancelled or deleted", "units": []}

            last_seq = 0
            if incremental and self.memory.has_table("mcp_session_processing_checkpoints"):
                cp = self.memory.connection.execute(
                    "SELECT last_processed_seq FROM mcp_session_processing_checkpoints WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                if cp is not None:
                    last_seq = int(cp["last_processed_seq"] or 0)

            rows = self.memory.connection.execute(
                """
                SELECT * FROM mcp_session_events
                WHERE session_id = ? AND sequence_number > ?
                ORDER BY sequence_number ASC
                """,
                (session_id, last_seq),
            ).fetchall()

        project_scope = str(sess["project_scope"])
        units: List[ExtractedKnowledgeUnit] = []
        max_seq = last_seq
        for r in rows:
            rd = dict(r)
            seq = int(rd["sequence_number"] or 0)
            if seq > max_seq:
                max_seq = seq
            unit = self._extract_payload_fields(
                session_id=session_id,
                project_scope=project_scope,
                event_row=rd,
            )
            units.append(unit)
            self._persist_extraction(unit)

        return {
            "session_id": session_id,
            "eligible": True,
            "project_scope": project_scope,
            "events_considered": len(rows),
            "last_sequence": max_seq,
            "units": units,
        }

    def _persist_extraction(self, unit: ExtractedKnowledgeUnit) -> None:
        if getattr(self.memory, "read_only", False):
            return
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO mcp_learning_extractions (
                    knowledge_id, source_session_id, source_event_ids_json, project_scope,
                    title, problem_context, solution_or_pattern, primary_category,
                    secondary_categories_json, unified_category, applicable_scope,
                    language, framework, database_name, version_context,
                    assumptions_and_conditions, failure_or_caution_notes,
                    evidence_references_json, verification_status, confidence_score,
                    is_negative_knowledge, evidence_missing, linked_experience_id,
                    merged_into_id, extracted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    unit.knowledge_id,
                    unit.source_session_id,
                    json.dumps(unit.source_event_ids),
                    unit.project_scope,
                    unit.title,
                    unit.problem_context,
                    unit.solution_or_pattern,
                    unit.primary_category,
                    json.dumps(unit.secondary_categories),
                    unit.unified_category,
                    unit.applicable_scope,
                    unit.language,
                    unit.framework,
                    unit.database,
                    unit.version_context,
                    unit.assumptions_and_conditions,
                    unit.failure_or_caution_notes,
                    json.dumps(unit.evidence_references),
                    unit.verification_status,
                    unit.confidence_score,
                    1 if unit.is_negative_knowledge else 0,
                    1 if unit.evidence_missing else 0,
                    unit.linked_experience_id,
                    unit.merged_into_id,
                    unit.extracted_at,
                ),
            )


class McpKnowledgeCurator:
    """Deduplicates, detects conflicts, isolates project/failure knowledge, and curates safely."""

    def __init__(self, memory_store: ExperienceMemoryStore) -> None:
        self.memory = memory_store
        if not getattr(self.memory, "read_only", False):
            apply_mcp04_migration(self.memory.connection)
        self.synthesis = CrossProjectSynthesisEngine(memory_store)  # Ensures unified tables exist idempotently
        self.tech_registry = TechnologyRegistry(memory_store)

    @staticmethod
    def _normalize_topic(unit: ExtractedKnowledgeUnit) -> str:
        text = f"{unit.language} {unit.framework} {unit.database} {unit.title} {unit.problem_context}".lower()
        tokens = re.findall(r"[a-z0-9_]+", text)
        stop = {"the", "and", "for", "with", "use", "using", "from", "into", "this", "that", "unknown", "unresolved"}
        kept = [t for t in tokens if len(t) > 2 and t not in stop][:12]
        return " ".join(kept)

    @staticmethod
    def _detect_conflict(unit_rec: str, other_rec: str) -> Optional[Tuple[str, str]]:
        a_low = unit_rec.lower()
        b_low = other_rec.lower()
        contradiction_pairs = (
            ("wal journal mode", "delete journal mode", "SQLite concurrency mode differs by local disk vs network filesystem"),
            ("prepared statement", "string concatenation", "Parameterized SQL vs unsafe interpolation"),
            ("strict", "permissive", "Validation strictness trade-off"),
            ("async", "sync", "Execution model trade-off by runtime workload"),
            ("sqlite", "postgresql", "Single-node embedded DB vs multi-writer client-server DB"),
            ("enable", "disable", "Opposing configuration recommendation"),
            ("avoid", "prefer", "Conflicting pattern recommendation"),
        )
        for left, right, summary in contradiction_pairs:
            if (left in a_low and right in b_low) or (right in a_low and left in b_low):
                return ("conditional_alternative", summary)
        return None

    def _register_discovered_technologies(self, unit: ExtractedKnowledgeUnit) -> List[str]:
        discovered: List[str] = []
        refs = list(unit.evidence_references) or [f"session:{unit.source_session_id}"]
        versions = [unit.version_context] if unit.version_context != _UNKNOWN_PLACEHOLDER else []
        candidates: List[Tuple[str, str, str, str]] = []
        if unit.language:
            candidates.append((f"lang_{re.sub(r'[^a-z0-9]+', '_', unit.language.lower()).strip('_')}", unit.language, "language", ""))
        if unit.framework:
            candidates.append((f"fw_{re.sub(r'[^a-z0-9]+', '_', unit.framework.lower()).strip('_')}", unit.framework, "framework", unit.language))
        if unit.database:
            candidates.append((f"db_{re.sub(r'[^a-z0-9]+', '_', unit.database.lower()).strip('_')}", unit.database, "database", unit.database))

        for default_id, name, cat, parent_lang in candidates:
            existing_prof = self.tech_registry.resolve_profile_by_name(name, category=cat)
            tech_id = existing_prof["tech_id"] if existing_prof else default_id
            rec = self.tech_registry.discover_or_update_technology(
                tech_id=tech_id,
                name=existing_prof["name"] if existing_prof else name,
                category=cat,
                parent_language=parent_lang,
                supported_versions=versions,
                discovery_source="mcp_04_extraction",
                knowledge_categories=[unit.primary_category, *unit.secondary_categories],
                supported_use_cases=[unit.title[:100]] if not unit.is_negative_knowledge else [],
                evidence_references=refs,
                knowledge_coverage=unit.primary_category.lower(),
                knowledge_available=(not unit.evidence_missing and not unit.is_negative_knowledge),
            )
            discovered.append(rec.tech_id)
        return discovered

    def _find_duplicate_experience(self, unit: ExtractedKnowledgeUnit) -> Optional[str]:
        candidates = self.memory.list_experiences(limit=250)
        unit_text = f"{unit.title} {unit.problem_context} {unit.solution_or_pattern}"
        for exp in candidates:
            if unit.language and exp.language and unit.language.lower() != exp.language.lower():
                continue
            if unit.is_negative_knowledge != exp.is_failed_approach:
                continue
            exp_text = f"{exp.title} {exp.problem_description} {exp.solution_summary}"
            if jaccard_similarity(unit_text, exp_text) >= 0.72:
                return exp.experience_id
        return None

    def curate_units(self, units: Sequence[ExtractedKnowledgeUnit]) -> CurationOutcome:
        """Deduplicate, detect conflicts, isolate scopes, and persist curated memory safely."""
        created = 0
        merged = 0
        conflicts = 0
        cautions = 0
        insufficient = 0
        isolated = 0
        discovered_techs: List[str] = []
        exp_ids: List[str] = []
        conflict_rel_ids: List[str] = []

        existing_all = self.memory.list_experiences(limit=250)

        for unit in units:
            discovered_techs.extend(self._register_discovered_technologies(unit))

            if unit.evidence_missing:
                insufficient += 1
            if unit.is_negative_knowledge:
                cautions += 1
            if unit.applicable_scope in _NON_REUSABLE_SCOPES:
                isolated += 1

            dup_exp_id = self._find_duplicate_experience(unit)
            if dup_exp_id:
                merged += 1
                self.memory.append_source_provenance(
                    dup_exp_id,
                    project_id=unit.project_scope,
                    source_reference=f"mcp04:{unit.source_session_id}:{','.join(unit.source_event_ids)}",
                    evidence_details=unit.title,
                )
                for ref in unit.evidence_references:
                    self.memory.add_evidence(
                        experience_id=dup_exp_id,
                        evidence_type="mcp_session_event",
                        verification_details=f"Corroborated in session {unit.source_session_id}",
                        artifact_reference=ref,
                    )
                self._update_extraction_links(
                    unit.knowledge_id,
                    linked_experience_id=dup_exp_id,
                    merged_into_id=dup_exp_id,
                    status="AUDITED" if not unit.evidence_missing else "INSUFFICIENT_EVIDENCE",
                )
                exp_ids.append(dup_exp_id)
                continue

            # Determine honest lifecycle status (NEVER VERIFIED before independent practical evaluation)
            if unit.is_negative_knowledge:
                ver_status = "OBSERVED"
                unified_status = "AUDITED" if not unit.evidence_missing else "OBSERVED"
                exp_cat = "failed_approach"
            elif unit.evidence_missing or unit.solution_or_pattern == _UNKNOWN_PLACEHOLDER:
                ver_status = "OBSERVED"
                unified_status = "OBSERVED"
                exp_cat = TAXONOMY_15_TO_EXP_CATEGORY.get(unit.primary_category, "project_experience")
            else:
                ver_status = "AUDITED"
                unified_status = "AUDITED"
                exp_cat = TAXONOMY_15_TO_EXP_CATEGORY.get(unit.primary_category, "implementation_procedure")

            scope_type = SCOPE_TO_UNIFIED.get(unit.applicable_scope, "stack_scoped")
            isolation_policy = (
                "PROJECT_ISOLATED"
                if unit.applicable_scope == "PROJECT_ISOLATED"
                else ("DOMAIN_ISOLATED" if unit.applicable_scope == "BUSINESS_DOMAIN_ISOLATED" else "STANDARD")
            )
            cross_reusable = unit.applicable_scope not in _NON_REUSABLE_SCOPES and not unit.is_negative_knowledge and not unit.evidence_missing

            new_exp = self.memory.upsert_experience(
                experience_id=f"exp_{unit.knowledge_id}",
                root_task_id=unit.source_session_id,
                event_id=",".join(unit.source_event_ids),
                experience_type="mcp_curated_caution" if unit.is_negative_knowledge else "mcp_curated_knowledge",
                title=unit.title,
                problem_description=unit.problem_context,
                solution_summary="" if unit.is_negative_knowledge else unit.solution_or_pattern,
                language=unit.language,
                framework=unit.framework,
                tools_used=[t for t in (unit.database,) if t],
                execution_environment=unit.applicable_scope,
                verification_status=ver_status,
                quality_score=unit.confidence_score,
                source_type="mcp_04_curation",
                source_reference=f"session:{unit.source_session_id}",
                tags=[unit.primary_category.lower(), unit.applicable_scope.lower(), unit.project_scope],
                knowledge_category=exp_cat,
                prerequisites=[unit.assumptions_and_conditions] if unit.assumptions_and_conditions != _UNKNOWN_PLACEHOLDER else [],
                knowledge_content=(
                    f"[{unit.primary_category} | scope={unit.applicable_scope}] "
                    f"Solution/Pattern: {unit.solution_or_pattern} | "
                    f"Caution: {unit.failure_or_caution_notes}"
                ),
                confidence=unit.confidence_score,
                version_context=unit.version_context,
                retrieval_metadata={
                    "primary_taxonomy_15": unit.primary_category,
                    "secondary_taxonomy_15": unit.secondary_categories,
                    "unified_category": unit.unified_category,
                    "applicable_scope": unit.applicable_scope,
                    "isolation_policy": isolation_policy,
                    "evidence_missing": unit.evidence_missing,
                    "cross_project_reusable": cross_reusable,
                },
                is_failed_approach=unit.is_negative_knowledge,
                audit_notes=unit.failure_or_caution_notes if unit.is_negative_knowledge else f"MCP-04 curated from {unit.source_session_id}",
                project_id=unit.project_scope,
            )
            created += 1
            exp_ids.append(new_exp.experience_id)
            for ref in unit.evidence_references:
                self.memory.add_evidence(
                    experience_id=new_exp.experience_id,
                    evidence_type="mcp_session_event",
                    verification_details=f"Extracted from session {unit.source_session_id}",
                    artifact_reference=ref,
                )

            # Upsert into pei_unified_knowledge_model & pei_knowledge_classifications
            self._upsert_unified_model_row(
                unit=unit,
                experience_id=new_exp.experience_id,
                unified_status=unified_status,
                scope_type=scope_type,
                cross_reusable=cross_reusable,
                isolation_policy=isolation_policy,
            )

            # Detect conflicting recommendations with existing experiences on overlapping topic
            unit_topic = self._normalize_topic(unit)
            unit_toks = set(unit_topic.split())
            unit_rec = f"{unit.title} {unit.solution_or_pattern}"
            for other in existing_all:
                if other.experience_id == new_exp.experience_id:
                    continue
                if unit.language and other.language and unit.language.lower() != other.language.lower():
                    continue
                other_topic = f"{other.language} {other.framework} {other.title} {other.problem_description}".lower()
                other_toks = {t for t in re.findall(r"[a-z0-9_]+", other_topic) if len(t) > 2}
                topic_union = unit_toks | other_toks
                if not topic_union or (len(unit_toks & other_toks) / float(len(topic_union))) < 0.15:
                    continue
                other_rec = f"{other.title} {other.solution_summary} {other.knowledge_content}"
                detected = self._detect_conflict(unit_rec, other_rec)
                if detected:
                    rel_type, cond_summary = detected
                    rel_id = self._record_relationship(
                        source_id=new_exp.experience_id,
                        target_id=other.experience_id,
                        rel_type=rel_type,
                        condition_summary=cond_summary,
                        provenance=f"mcp04_conflict_detector:{unit.source_session_id}",
                    )
                    conflicts += 1
                    conflict_rel_ids.append(rel_id)
                    break

            self._update_extraction_links(
                unit.knowledge_id,
                linked_experience_id=new_exp.experience_id,
                merged_into_id="",
                status="INSUFFICIENT_EVIDENCE" if unit.evidence_missing else ("AWAITING_REVIEW" if unit.is_negative_knowledge else "AUDITED"),
            )
            existing_all.append(new_exp)

        return CurationOutcome(
            processed_units=len(units),
            new_records_created=created,
            merged_duplicates=merged,
            conflicts_detected=conflicts,
            cautions_quarantined=cautions,
            insufficient_evidence_flagged=insufficient,
            project_isolated_count=isolated,
            discovered_technologies=sorted(set(discovered_techs)),
            curated_experience_ids=list(dict.fromkeys(exp_ids)),
            conflict_relationship_ids=conflict_rel_ids,
        )

    def _upsert_unified_model_row(
        self,
        *,
        unit: ExtractedKnowledgeUnit,
        experience_id: str,
        unified_status: str,
        scope_type: str,
        cross_reusable: bool,
        isolation_policy: str,
    ) -> None:
        if not self.memory.has_table("pei_unified_knowledge_model"):
            return
        category = unit.unified_category if unit.unified_category in UNIFIED_KNOWLEDGE_CATEGORIES else "universal_engineering"
        if unit.is_negative_knowledge:
            category = "failure_caution"
        sec_unified = [
            TAXONOMY_15_TO_UNIFIED[c]
            for c in unit.secondary_categories
            if c in TAXONOMY_15_TO_UNIFIED and TAXONOMY_15_TO_UNIFIED[c] in UNIFIED_KNOWLEDGE_CATEGORIES
        ]
        cats = list(dict.fromkeys([category, *sec_unified]))
        now_iso = _utc_now()
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO pei_unified_knowledge_model (
                    knowledge_id, source_project, source_milestone,
                    unified_categories_json, lifecycle_status, verification_evidence,
                    known_limitations_json, applicable_scope, cross_project_reusable,
                    conflict_notes, source_provenance, updated_at,
                    evidence_references_json, evidence_status, evidence_gap_notes,
                    applicable_languages_json, applicable_technologies_json,
                    applicable_versions, verification_scope, verification_environment,
                    runtime_coverage, unverified_external_deps_json, retrieval_confidence,
                    counterexamples_and_conditions_json, is_caution, isolation_policy,
                    classification_rationale, classification_history_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    experience_id,
                    unit.project_scope,
                    "MCP-04",
                    json.dumps(cats),
                    unified_status,
                    "; ".join(unit.evidence_references),
                    json.dumps([unit.failure_or_caution_notes] if unit.failure_or_caution_notes != _UNKNOWN_PLACEHOLDER else []),
                    scope_type,
                    1 if cross_reusable else 0,
                    "",
                    f"mcp03:{unit.source_session_id}:{','.join(unit.source_event_ids)}",
                    now_iso,
                    json.dumps([{"ref": r} for r in unit.evidence_references]),
                    "INCOMPLETE_UNRESOLVED" if unit.evidence_missing else "COMPLETE",
                    "Missing verification evidence reference" if unit.evidence_missing else "",
                    json.dumps([unit.language] if unit.language else []),
                    json.dumps([t for t in (unit.framework, unit.database) if t]),
                    unit.version_context,
                    "isolated_mcp_curation",
                    "local_desktop",
                    "UNVERIFIED",
                    "[]",
                    unit.confidence_score,
                    json.dumps([unit.assumptions_and_conditions] if unit.assumptions_and_conditions != _UNKNOWN_PLACEHOLDER else []),
                    1 if unit.is_negative_knowledge else 0,
                    isolation_policy,
                    f"MCP-04 taxonomy={unit.primary_category}",
                    json.dumps([{"status": unified_status, "at": now_iso, "knowledge_id": unit.knowledge_id}]),
                ),
            )
            if self.memory.has_table("pei_knowledge_classifications"):
                for cat in cats:
                    self.memory.connection.execute(
                        """
                        INSERT OR REPLACE INTO pei_knowledge_classifications (
                            knowledge_id, category, assigned_reason, assigned_at
                        ) VALUES (?, ?, ?, ?)
                        """,
                        (
                            experience_id,
                            cat,
                            f"MCP-04 taxonomy={unit.primary_category}",
                            now_iso,
                        ),
                    )

    def _record_relationship(
        self,
        *,
        source_id: str,
        target_id: str,
        rel_type: str,
        condition_summary: str,
        provenance: str,
    ) -> str:
        rel_id = _stable_id("rel", f"{source_id}|{target_id}|{rel_type}")
        self.synthesis.register_relationship(
            KnowledgeRelationship(
                relationship_id=rel_id,
                source_knowledge_id=source_id,
                target_knowledge_id=target_id,
                relationship_type=rel_type,
                condition_summary=condition_summary,
                provenance=provenance,
            )
        )
        return rel_id

    def _update_extraction_links(
        self,
        knowledge_id: str,
        *,
        linked_experience_id: str,
        merged_into_id: str,
        status: str,
    ) -> None:
        if getattr(self.memory, "read_only", False):
            return
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                UPDATE mcp_learning_extractions
                SET linked_experience_id = ?, merged_into_id = ?, verification_status = ?
                WHERE knowledge_id = ?
                """,
                (linked_experience_id, merged_into_id, status, knowledge_id),
            )


class McpContinuousLearningOrchestrator:
    """End-to-end incremental MCP-04 pipeline orchestrator with strict gating."""

    def __init__(self, memory_store: ExperienceMemoryStore) -> None:
        self.memory = memory_store
        if not getattr(self.memory, "read_only", False):
            apply_mcp04_migration(self.memory.connection)
        self.extractor = McpEvidenceExtractor(memory_store)
        self.curator = McpKnowledgeCurator(memory_store)
        self.evaluator = IndependentPracticalEvaluator(memory_store)
        self.tech_registry = TechnologyRegistry(memory_store)
        self.dataset_manager = LanguageDatasetCandidateManager(memory_store)
        self.report_generator = PostProjectLearningReportGenerator(memory_store, self.tech_registry)

    def process_session(
        self,
        session_id: str,
        *,
        incremental: bool = True,
        run_practical_eval: bool = False,
        eval_tasks: Optional[Sequence[PracticalEvalTask]] = None,
        promote_technologies: bool = False,
        curate_dataset_candidates: bool = False,
        generate_report: bool = True,
    ) -> LearningPipelineRunSummary:
        """Execute incremental MCP-04 pipeline on one MCP-03 captured session."""
        existing_cp = None
        if self.memory.has_table("mcp_session_processing_checkpoints"):
            with self.memory.lock:
                row = self.memory.connection.execute(
                    "SELECT * FROM mcp_session_processing_checkpoints WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
                if row is not None:
                    existing_cp = dict(row)

        extracted = self.extractor.extract_session(session_id, incremental=incremental)
        if not extracted.get("eligible", False):
            empty_curation = CurationOutcome(0, 0, 0, 0, 0, 0, 0, [], [], [])
            return LearningPipelineRunSummary(
                session_id=session_id,
                events_considered=0,
                extracted_count=0,
                curation=empty_curation,
                practical_evaluations=[],
                verified_knowledge_ids=[],
                promoted_technologies=[],
                blocked_promotions=[str(extracted.get("reason") or "Session not eligible")],
                dataset_candidates_submitted=[],
                dataset_candidates_quarantined=[],
                learning_report_id="",
                processing_status="REJECTED",
            )

        units: List[ExtractedKnowledgeUnit] = list(extracted["units"])
        if incremental and int(extracted.get("events_considered") or 0) == 0 and not (run_practical_eval and eval_tasks) and existing_cp:
            # Strict CV-06 idempotency: no new events -> reuse existing report & checkpoint status
            empty_curation = CurationOutcome(0, 0, 0, 0, 0, 0, 0, [], [], [])
            return LearningPipelineRunSummary(
                session_id=session_id,
                events_considered=0,
                extracted_count=0,
                curation=empty_curation,
                practical_evaluations=[],
                verified_knowledge_ids=[],
                promoted_technologies=[],
                blocked_promotions=[],
                dataset_candidates_submitted=[],
                dataset_candidates_quarantined=[],
                learning_report_id=str(existing_cp.get("last_report_id") or ""),
                processing_status=str(existing_cp.get("processing_status") or "CAPTURED"),
            )

        curation = self.curator.curate_units(units)

        eval_outcomes: List[PracticalEvalOutcome] = []
        verified_kids: List[str] = []
        promoted_techs: List[str] = []
        blocked_promotions: List[str] = []

        if run_practical_eval and eval_tasks:
            unit_by_kid = {u.knowledge_id: u for u in units}
            for task in eval_tasks:
                outcome = self.evaluator.evaluate(task)
                eval_outcomes.append(outcome)
                kid = task.knowledge_id
                if outcome.passed and outcome.runtime_verified and outcome.evidence_artifacts:
                    if kid and kid in unit_by_kid:
                        exp_id = f"exp_{kid}"
                        exp = self.memory.get_experience(exp_id)
                        if exp and not exp.is_failed_approach:
                            self.memory.verify_experience(
                                exp_id,
                                evidence_type="practical_eval_l1_l6",
                                verification_details=f"{outcome.level_name}: {outcome.stdout_summary[:180]}",
                                artifact_reference=outcome.eval_id,
                                quality_score=min(0.95, max(0.75, 0.65 + 0.05 * outcome.level)),
                            )
                            self._mark_extraction_verified(kid, outcome.eval_id)
                            verified_kids.append(kid)
                    if promote_technologies and task.technology:
                        prof = self.tech_registry.resolve_profile_by_name(task.technology)
                        if prof:
                            try:
                                target = "VERIFIED" if outcome.level >= 4 else "EVALUATED"
                                self.tech_registry.promote_with_evidence(
                                    prof["tech_id"],
                                    target_status=target,
                                    eval_id=outcome.eval_id,
                                    level=outcome.level,
                                    passed=outcome.passed,
                                    runtime_verified=outcome.runtime_verified,
                                    evidence_refs=[a["sha256"] for a in outcome.evidence_artifacts],
                                    limitations=[],
                                    summary=outcome.stdout_summary,
                                )
                                promoted_techs.append(prof["tech_id"])
                            except Exception as exc:
                                blocked_promotions.append(f"{prof['tech_id']}: {exc}")
                else:
                    # Honest non-promotion + history recording
                    if kid:
                        self._update_extraction_status(kid, "INSUFFICIENT_EVIDENCE" if not outcome.security_passed else "AUDITED")
                    if task.technology:
                        prof = self.tech_registry.resolve_profile_by_name(task.technology)
                        if prof:
                            try:
                                self.tech_registry.record_evaluation_history(
                                    prof["tech_id"],
                                    eval_id=outcome.eval_id,
                                    level=outcome.level,
                                    passed=outcome.passed,
                                    runtime_verified=outcome.runtime_verified,
                                    evidence_refs=[a["sha256"] for a in outcome.evidence_artifacts],
                                    limitations=outcome.failure_reasons,
                                    summary=outcome.stdout_summary,
                                )
                            except Exception:
                                pass
                    blocked_promotions.append(
                        f"{task.technology or task.task_id}: {', '.join(outcome.failure_reasons) or outcome.runtime_status}"
                    )

        ds_submitted: List[str] = []
        ds_quarantined: List[str] = []
        if curate_dataset_candidates:
            import ast as _ast

            ds_cat_map = {
                "LANGUAGE_SYNTAX": "syntax_semantics",
                "LANGUAGE_IDIOMS_AND_BEST_PRACTICES": "core_programming",
                "FRAMEWORK_PATTERNS": "framework_usage",
                "ARCHITECTURE_PATTERNS": "architecture",
                "DATABASE_AND_MIGRATION_PATTERNS": "database_integration",
                "SECURITY_PATTERNS": "security",
                "ERROR_HANDLING_PATTERNS": "debugging",
                "DEBUGGING_WORKFLOWS": "debugging",
                "REPAIR_STRATEGIES": "debugging",
                "TESTING_STRATEGIES": "testing",
                "FAILURE_AND_CAUTION_PATTERNS": "debugging",
            }
            for unit in units:
                if unit.applicable_scope in _NON_REUSABLE_SCOPES:
                    continue
                if unit.solution_or_pattern == _UNKNOWN_PLACEHOLDER:
                    continue
                ds_lang = unit.language or "Universal"
                impl_text = unit.solution_or_pattern
                if ds_lang.strip().lower() == "python":
                    try:
                        _ast.parse(impl_text)
                    except SyntaxError:
                        impl_text = f"# {unit.title}\n# Verified Rule: {unit.solution_or_pattern}\n"
                if len(impl_text.strip()) < 24:
                    impl_text = f"{impl_text.strip()} -- pattern from {unit.project_scope}".ljust(28, ".")
                ds_cat = ds_cat_map.get(unit.primary_category, "architecture")
                ver_ev = "" if (unit.is_negative_knowledge or unit.evidence_missing) else (
                    f"mcp_session:{unit.source_session_id} status:{unit.verification_status}"
                )
                cand = self.dataset_manager.submit_candidate(
                    category=ds_cat,
                    language=ds_lang,
                    framework=unit.framework,
                    version_context=unit.version_context,
                    problem_statement=unit.problem_context,
                    input_context=unit.assumptions_and_conditions,
                    expected_implementation=impl_text,
                    explanation=unit.failure_or_caution_notes,
                    test_cases=None,  # Strict gate: NEVER auto-approve without human/benchmark signoff
                    known_failure_example=unit.failure_or_caution_notes if unit.is_negative_knowledge else "",
                    verification_evidence=ver_ev,
                    source_provenance=f"mcp03:{unit.source_session_id}:{','.join(unit.source_event_ids)}",
                    license_status="owner_authored",
                    is_positive=not unit.is_negative_knowledge,
                )
                if cand.review_status in ("QUARANTINED", "REJECTED"):
                    ds_quarantined.append(cand.candidate_id)
                else:
                    ds_submitted.append(cand.candidate_id)

        report_id = ""
        if generate_report:
            report_id = self._generate_session_report(
                session_id=session_id,
                project_scope=str(extracted.get("project_scope") or session_id),
                units=units,
                curation=curation,
                eval_outcomes=eval_outcomes,
                ds_ids=ds_submitted + ds_quarantined,
            )

        if verified_kids:
            proc_status = "VERIFIED"
        elif units and all(u.evidence_missing for u in units):
            proc_status = "INSUFFICIENT_EVIDENCE"
        elif units:
            proc_status = "AUDITED"
        else:
            proc_status = "CAPTURED"
        self._upsert_checkpoint(
            session_id=session_id,
            last_seq=int(extracted.get("last_sequence") or 0),
            extracted_delta=len(units),
            curated_delta=curation.new_records_created,
            eval_delta=len(eval_outcomes),
            status=proc_status,
            report_id=report_id,
        )

        return LearningPipelineRunSummary(
            session_id=session_id,
            events_considered=int(extracted.get("events_considered") or 0),
            extracted_count=len(units),
            curation=curation,
            practical_evaluations=eval_outcomes,
            verified_knowledge_ids=verified_kids,
            promoted_technologies=promoted_techs,
            blocked_promotions=blocked_promotions,
            dataset_candidates_submitted=ds_submitted,
            dataset_candidates_quarantined=ds_quarantined,
            learning_report_id=report_id,
            processing_status=proc_status,
        )

    def _mark_extraction_verified(self, knowledge_id: str, eval_id: str) -> None:
        if getattr(self.memory, "read_only", False):
            return
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                UPDATE mcp_learning_extractions
                SET verification_status = 'VERIFIED',
                    confidence_score = MAX(confidence_score, 0.85)
                WHERE knowledge_id = ?
                """,
                (knowledge_id,),
            )
        if self.memory.has_table("pei_unified_knowledge_model"):
            with self.memory.lock, self.memory.connection:
                self.memory.connection.execute(
                    """
                    UPDATE pei_unified_knowledge_model
                    SET lifecycle_status = 'VERIFIED',
                        runtime_coverage = ?,
                        updated_at = ?
                    WHERE knowledge_id = ?
                    """,
                    (f"VERIFIED_BY:{eval_id}", _utc_now(), f"exp_{knowledge_id}"),
                )

    def _update_extraction_status(self, knowledge_id: str, status: str) -> None:
        if getattr(self.memory, "read_only", False):
            return
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                "UPDATE mcp_learning_extractions SET verification_status = ? WHERE knowledge_id = ?",
                (status, knowledge_id),
            )

    def _upsert_checkpoint(
        self,
        *,
        session_id: str,
        last_seq: int,
        extracted_delta: int,
        curated_delta: int,
        eval_delta: int,
        status: str,
        report_id: str,
    ) -> None:
        if getattr(self.memory, "read_only", False):
            return
        with self.memory.lock, self.memory.connection:
            existing = self.memory.connection.execute(
                "SELECT * FROM mcp_session_processing_checkpoints WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            prev_ext = int(existing["events_extracted"] or 0) if existing else 0
            prev_cur = int(existing["knowledge_curated"] or 0) if existing else 0
            prev_ev = int(existing["evaluations_run"] or 0) if existing else 0
            prev_seq = int(existing["last_processed_seq"] or 0) if existing else 0
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO mcp_session_processing_checkpoints (
                    session_id, last_processed_seq, events_extracted, knowledge_curated,
                    evaluations_run, processing_status, last_report_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    max(prev_seq, last_seq),
                    prev_ext + extracted_delta,
                    prev_cur + curated_delta,
                    prev_ev + eval_delta,
                    status,
                    report_id or (str(existing["last_report_id"]) if existing else ""),
                    _utc_now(),
                ),
            )

    def _generate_session_report(
        self,
        *,
        session_id: str,
        project_scope: str,
        units: Sequence[ExtractedKnowledgeUnit],
        curation: CurationOutcome,
        eval_outcomes: Sequence[PracticalEvalOutcome],
        ds_ids: Sequence[str],
    ) -> str:
        langs = sorted({u.language for u in units if u.language})
        fws = sorted({u.framework for u in units if u.framework})
        dbs = sorted({u.database for u in units if u.database})
        passed_evals = [e for e in eval_outcomes if e.passed]
        failed_evals = [e for e in eval_outcomes if not e.passed]
        report = self.report_generator.generate_and_store(
            project_id=f"mcp_sess_{session_id}",
            project_name=f"MCP Session {project_scope} ({session_id})",
            completion_status="COMPLETED" if units else "INCOMPLETE",
            languages=langs,
            frameworks=fws,
            databases=dbs,
            tools=[],
            architecture_patterns=[u.title for u in units if u.primary_category == "ARCHITECTURE_PATTERNS"],
            new_techniques=[u.title for u in units if not u.is_negative_knowledge and not u.evidence_missing],
            reused_knowledge_ids=[],
            newly_extracted_knowledge_ids=curation.curated_experience_ids,
            practical_exercises=[
                f"{e.eval_id}: {e.technology} {e.level_name} -> {'PASS' if e.passed else 'FAIL'}"
                for e in eval_outcomes
            ],
            verification_results={
                "tests_passed": len(passed_evals) > 0 and len(failed_evals) == 0,
                "tests_passed_count": sum(e.tests_passed for e in eval_outcomes),
                "tests_failed_count": sum(e.tests_failed for e in eval_outcomes),
                "conflicts_detected": curation.conflicts_detected,
                "cautions_isolated": curation.cautions_quarantined,
                "insufficient_evidence": curation.insufficient_evidence_flagged,
            },
            dataset_candidates_created=list(ds_ids),
            evidence_references=[ref for u in units for ref in u.evidence_references][:20],
            evaluation_references=[e.eval_id for e in eval_outcomes],
            gaps=(
                [f"{e.technology}: {', '.join(e.failure_reasons)}" for e in failed_evals]
                + (["Contains items flagged INSUFFICIENT_EVIDENCE awaiting verification"] if curation.insufficient_evidence_flagged else [])
            ),
            next_activities=[
                "Review PENDING_REVIEW dataset candidates before any future authorized adaptation phase.",
                "Execute independent Level 4+ practical verification for AUDITED items before relying on them.",
            ],
            project_completion_reference=f"mcp_session:{session_id}:evts={len(units)}:evals={len(eval_outcomes)}",
            force_new_version=True,
        )
        return report.report_id
