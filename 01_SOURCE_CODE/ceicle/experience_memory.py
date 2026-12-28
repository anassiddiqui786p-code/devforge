"""
DEVFORGE Phase K5 — Persistent SQLite WAL Experience Memory & FTS5 Retrieval Engine

Provides durable, crash-safe experience storage across restarts, Kaggle session
changes, and model/adapter updates, with lightweight SQLite FTS5 search and
transparent verification-aware ranking.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3
import threading
from typing import Any, Dict, List, Optional
import uuid


VALID_VERIFICATION_STATUSES = frozenset({
    "OBSERVED",
    "CAPTURED",
    "NEEDS_REVIEW",
    "AUDITED",
    "VERIFIED",
    "REJECTED",
    "ARCHIVED",
})

KNOWLEDGE_CATEGORIES = frozenset({
    "programming_knowledge",
    "architecture_decision",
    "framework_knowledge",
    "implementation_procedure",
    "debugging_lesson",
    "testing_strategy",
    "security_knowledge",
    "project_experience",
    "failed_approach",
    "verified_reusable_skill",
})

_STATUS_RANK_BONUS: Dict[str, float] = {
    "VERIFIED": 100.0,
    "AUDITED": 50.0,
    "CAPTURED": 10.0,
    "OBSERVED": 5.0,
    "NEEDS_REVIEW": 4.0,
    "ARCHIVED": 1.0,
    "REJECTED": -50.0,
}


def default_ceicle_db_path() -> Path:
    return Path.home() / ".devforge" / "ceicle_memory.db"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _redact_str(val: Optional[str]) -> str:
    if not val:
        return ""
    from redactor import EventRedactor
    scrubbed, _ = EventRedactor.redact_text(str(val))
    return scrubbed


def _fts_sanitize_query(query: str) -> str:
    """Build a safe FTS5 MATCH expression supporting phrases, partial terms, and error strings."""
    cleaned = _redact_str(query).strip()
    if not cleaned:
        return ""
    _reserved = {"AND", "OR", "NOT", "NEAR"}
    tokens = re.findall(r'"[^"]+"|[A-Za-z0-9_]+', cleaned)
    parts: List[str] = []
    for tok in tokens:
        if tok.startswith('"') and tok.endswith('"') and len(tok) > 2:
            inner = re.sub(r'["\x00-\x1f]', " ", tok[1:-1]).strip()
            if inner:
                parts.append(f'"{inner}"')
        else:
            safe = re.sub(r"[^A-Za-z0-9_]", "", tok)
            if not safe or safe.upper() in _reserved:
                continue
            if len(safe) >= 2:
                parts.append(f'"{safe}"*')
            else:
                parts.append(f'"{safe}"')
    return " OR ".join(parts)


@dataclass(frozen=True)
class ExperienceRecord:
    experience_id: str
    root_task_id: str
    workflow_id: Optional[str]
    event_id: Optional[str]
    experience_type: str
    title: str
    problem_description: str
    solution_summary: str
    language: str
    framework: str
    tools_used: List[str]
    execution_environment: str
    verification_status: str
    quality_score: float
    source_type: str
    source_reference: str
    model_id: Optional[str]
    adapter_sha256: Optional[str]
    created_at: str
    updated_at: str
    knowledge_category: str = "project_experience"
    prerequisites: List[str] = field(default_factory=list)
    knowledge_content: str = ""
    confidence: float = 0.5
    version_context: str = ""
    retrieval_metadata: Dict[str, Any] = field(default_factory=dict)
    is_failed_approach: bool = False
    audit_notes: str = ""
    project_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExperienceStepRecord:
    step_id: str
    experience_id: str
    sequence_number: int
    action_type: str
    action_description: str
    input_summary: str
    output_summary: str
    verification_result: str
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExperienceEvidenceRecord:
    evidence_id: str
    experience_id: str
    evidence_type: str
    artifact_reference: str
    checksum: Optional[str]
    verification_details: str
    timestamp: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExperienceFeedbackRecord:
    feedback_id: str
    experience_id: str
    feedback_type: str
    feedback_value: str
    source: str
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ExperienceSearchResult:
    experience: ExperienceRecord
    steps: List[ExperienceStepRecord]
    evidence: List[ExperienceEvidenceRecord]
    tags: List[str]
    score: float
    retrieval_metadata: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "experience": self.experience.to_dict(),
            "steps": [s.to_dict() for s in self.steps],
            "evidence": [e.to_dict() for e in self.evidence],
            "tags": list(self.tags),
            "score": self.score,
            "retrieval_metadata": dict(self.retrieval_metadata),
        }


class ExperienceMemoryStore:
    """Thread-safe SQLite WAL + FTS5 repository for persistent DEVFORGE experiences."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        *,
        read_only: bool = False,
        busy_timeout_ms: int = 10000,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_ceicle_db_path()
        self.read_only = bool(read_only)
        self.busy_timeout_ms = max(0, int(busy_timeout_ms))
        self._lock = threading.RLock()
        if self.read_only:
            if not self.db_path.exists():
                raise FileNotFoundError(f"Read-only database does not exist: {self.db_path}")
            ro_uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
            self._conn = sqlite3.connect(
                ro_uri,
                uri=True,
                timeout=max(1.0, self.busy_timeout_ms / 1000.0),
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms};")
            self._conn.execute("PRAGMA query_only=ON;")
            self._verify_read_only_schema_locked()
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(
                str(self.db_path),
                timeout=max(1.0, self.busy_timeout_ms / 1000.0),
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._init_schema()

    def _verify_read_only_schema_locked(self) -> None:
        """Verify core schema exists on read-only DB without issuing any DDL or writes."""
        with self._lock:
            existing = {
                str(r[0])
                for r in self._conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            for req_tbl in ("experiences", "engineering_knowledge_fts"):
                if req_tbl not in existing:
                    raise sqlite3.DatabaseError(
                        f"Read-only database missing required table {req_tbl!r}: {self.db_path}"
                    )

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute(f"PRAGMA busy_timeout={self.busy_timeout_ms};")
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS experiences (
                    experience_id TEXT PRIMARY KEY,
                    root_task_id TEXT NOT NULL,
                    workflow_id TEXT,
                    event_id TEXT,
                    experience_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    problem_description TEXT NOT NULL,
                    solution_summary TEXT NOT NULL DEFAULT '',
                    language TEXT NOT NULL DEFAULT '',
                    framework TEXT NOT NULL DEFAULT '',
                    tools_used_json TEXT NOT NULL DEFAULT '[]',
                    execution_environment TEXT NOT NULL DEFAULT '',
                    verification_status TEXT NOT NULL DEFAULT 'OBSERVED',
                    quality_score REAL NOT NULL DEFAULT 0.0,
                    source_type TEXT NOT NULL DEFAULT 'desktop',
                    source_reference TEXT NOT NULL DEFAULT '',
                    model_id TEXT,
                    adapter_sha256 TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_exp_status ON experiences(verification_status, updated_at DESC)"
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_exp_root_task ON experiences(root_task_id)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS experience_steps (
                    step_id TEXT PRIMARY KEY,
                    experience_id TEXT NOT NULL REFERENCES experiences(experience_id) ON DELETE CASCADE,
                    sequence_number INTEGER NOT NULL,
                    action_type TEXT NOT NULL,
                    action_description TEXT NOT NULL,
                    input_summary TEXT NOT NULL DEFAULT '',
                    output_summary TEXT NOT NULL DEFAULT '',
                    verification_result TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_exp_steps_exp ON experience_steps(experience_id, sequence_number)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS experience_evidence (
                    evidence_id TEXT PRIMARY KEY,
                    experience_id TEXT NOT NULL REFERENCES experiences(experience_id) ON DELETE CASCADE,
                    evidence_type TEXT NOT NULL,
                    artifact_reference TEXT NOT NULL DEFAULT '',
                    checksum TEXT,
                    verification_details TEXT NOT NULL DEFAULT '',
                    timestamp TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS experience_tags (
                    experience_id TEXT NOT NULL REFERENCES experiences(experience_id) ON DELETE CASCADE,
                    tag TEXT NOT NULL,
                    tag_type TEXT NOT NULL DEFAULT 'general',
                    PRIMARY KEY (experience_id, tag, tag_type)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS experience_feedback (
                    feedback_id TEXT PRIMARY KEY,
                    experience_id TEXT NOT NULL REFERENCES experiences(experience_id) ON DELETE CASCADE,
                    feedback_type TEXT NOT NULL,
                    feedback_value TEXT NOT NULL,
                    source TEXT NOT NULL DEFAULT 'user',
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ingested_events (
                    event_id TEXT PRIMARY KEY,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    event_type TEXT NOT NULL,
                    experience_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS experiences_fts USING fts5(
                    experience_id UNINDEXED,
                    title,
                    problem_description,
                    solution_summary,
                    language,
                    framework,
                    tools_used,
                    tags
                )
                """
            )
            self._conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS engineering_knowledge_fts USING fts5(
                    experience_id UNINDEXED,
                    knowledge_category,
                    title,
                    problem_description,
                    solution_summary,
                    knowledge_content,
                    version_context,
                    prerequisites,
                    language,
                    framework,
                    tags
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS architecture_decision_records (
                    adr_id TEXT PRIMARY KEY,
                    project_context TEXT NOT NULL,
                    decision_title TEXT NOT NULL,
                    category TEXT NOT NULL,
                    selected_technology TEXT NOT NULL,
                    requirements_satisfied_json TEXT NOT NULL DEFAULT '[]',
                    alternatives_json TEXT NOT NULL DEFAULT '[]',
                    tradeoffs_json TEXT NOT NULL DEFAULT '{}',
                    compatibility_concerns_json TEXT NOT NULL DEFAULT '[]',
                    cost_infra_implications TEXT NOT NULL DEFAULT '',
                    risks_json TEXT NOT NULL DEFAULT '[]',
                    rationale TEXT NOT NULL,
                    change_conditions_json TEXT NOT NULL DEFAULT '[]',
                    verification_status TEXT NOT NULL DEFAULT 'AUDITED',
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS debugging_sessions (
                    debug_id TEXT PRIMARY KEY,
                    root_task_id TEXT NOT NULL,
                    experience_id TEXT,
                    current_stage TEXT NOT NULL DEFAULT 'OBSERVE',
                    symptom TEXT NOT NULL,
                    environment_json TEXT NOT NULL DEFAULT '{}',
                    reproduction_steps_json TEXT NOT NULL DEFAULT '[]',
                    evidence_json TEXT NOT NULL DEFAULT '[]',
                    suspected_causes_json TEXT NOT NULL DEFAULT '[]',
                    confirmed_root_cause TEXT NOT NULL DEFAULT '',
                    fix_summary TEXT NOT NULL DEFAULT '',
                    regression_test TEXT NOT NULL DEFAULT '',
                    final_result TEXT NOT NULL DEFAULT 'OPEN',
                    learned_experience_id TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._ensure_additive_columns_locked()
            try:
                from pei.revision_coherency import ensure_revision_schema_and_triggers

                ensure_revision_schema_and_triggers(self._conn)
            except Exception:
                pass

    def get_revisions(self) -> Dict[str, Any]:
        """Read current transactional revision watermarks safely (WAL / read-only compatible)."""
        from pei.revision_coherency import read_revisions

        with self._lock:
            return read_revisions(self._conn)

    def _ensure_additive_columns_locked(self) -> None:
        """Non-destructive additive SQLite column upgrades on existing ceicle_memory.db."""
        cols = {
            str(r["name"])
            for r in self._conn.execute("PRAGMA table_info(experiences)").fetchall()
        }
        migrations = (
            ("project_id", "TEXT NOT NULL DEFAULT ''"),
            ("knowledge_category", "TEXT NOT NULL DEFAULT 'project_experience'"),
            ("prerequisites_json", "TEXT NOT NULL DEFAULT '[]'"),
            ("knowledge_content", "TEXT NOT NULL DEFAULT ''"),
            ("confidence", "REAL NOT NULL DEFAULT 0.5"),
            ("version_context", "TEXT NOT NULL DEFAULT ''"),
            ("retrieval_metadata_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("is_failed_approach", "INTEGER NOT NULL DEFAULT 0"),
            ("audit_notes", "TEXT NOT NULL DEFAULT ''"),
        )
        for col_name, col_def in migrations:
            if col_name not in cols:
                self._conn.execute(f"ALTER TABLE experiences ADD COLUMN {col_name} {col_def}")
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_exp_category ON experiences(knowledge_category, verification_status)"
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_exp_project_id ON experiences(project_id)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS historical_episodes (
                episode_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                conversation_id TEXT,
                title TEXT NOT NULL,
                chronology_start TEXT NOT NULL DEFAULT '',
                chronology_end TEXT NOT NULL DEFAULT '',
                episode_json TEXT NOT NULL,
                verification_status TEXT NOT NULL DEFAULT 'OBSERVED',
                created_at TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_hist_ep_proj ON historical_episodes(project_id, chronology_start)"
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS historical_ingestion_checkpoints (
                source_key TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                source_type TEXT NOT NULL,
                last_line_index INTEGER NOT NULL DEFAULT 0,
                content_sha256 TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'IN_PROGRESS',
                stats_json TEXT NOT NULL DEFAULT '{}',
                updated_at TEXT NOT NULL
            )
            """
        )
        # Non-destructive backfill for pre-PEI-01A experiences into engineering_knowledge_fts
        exp_cnt = int(self._conn.execute("SELECT COUNT(*) FROM experiences").fetchone()[0] or 0)
        fts_cnt = int(self._conn.execute("SELECT COUNT(*) FROM engineering_knowledge_fts").fetchone()[0] or 0)
        if exp_cnt > fts_cnt:
            existing_ids = {
                str(r[0]) for r in self._conn.execute("SELECT experience_id FROM engineering_knowledge_fts").fetchall()
            }
            for er in self._conn.execute("SELECT experience_id FROM experiences").fetchall():
                eid = str(er["experience_id"])
                if eid not in existing_ids:
                    self._sync_fts_locked(eid)

    @property
    def connection(self) -> sqlite3.Connection:
        return self._conn

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    def has_table(self, table_name: str) -> bool:
        """Return True if a table exists in the opened SQLite database."""
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name = ? LIMIT 1",
                (table_name,),
            ).fetchone()
            return row is not None

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    @staticmethod
    def _row_to_experience(row: sqlite3.Row) -> ExperienceRecord:
        keys = set(row.keys())
        try:
            tools = json.loads(row["tools_used_json"] or "[]")
        except Exception:
            tools = []
        try:
            prereqs = json.loads(row["prerequisites_json"] or "[]") if "prerequisites_json" in keys else []
        except Exception:
            prereqs = []
        try:
            rmeta = json.loads(row["retrieval_metadata_json"] or "{}") if "retrieval_metadata_json" in keys else {}
        except Exception:
            rmeta = {}
        return ExperienceRecord(
            experience_id=row["experience_id"],
            root_task_id=row["root_task_id"],
            workflow_id=row["workflow_id"],
            event_id=row["event_id"],
            experience_type=row["experience_type"],
            title=row["title"],
            problem_description=row["problem_description"],
            solution_summary=row["solution_summary"],
            language=row["language"],
            framework=row["framework"],
            tools_used=[str(t) for t in tools],
            execution_environment=row["execution_environment"],
            verification_status=row["verification_status"],
            quality_score=float(row["quality_score"] or 0.0),
            source_type=row["source_type"],
            source_reference=row["source_reference"],
            model_id=row["model_id"],
            adapter_sha256=row["adapter_sha256"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            knowledge_category=str(row["knowledge_category"]) if "knowledge_category" in keys and row["knowledge_category"] else "project_experience",
            prerequisites=[str(p) for p in prereqs] if isinstance(prereqs, list) else [],
            knowledge_content=str(row["knowledge_content"]) if "knowledge_content" in keys and row["knowledge_content"] else "",
            confidence=float(row["confidence"] or 0.5) if "confidence" in keys and row["confidence"] is not None else 0.5,
            version_context=str(row["version_context"]) if "version_context" in keys and row["version_context"] else "",
            retrieval_metadata=rmeta if isinstance(rmeta, dict) else {},
            is_failed_approach=bool(row["is_failed_approach"]) if "is_failed_approach" in keys else False,
            audit_notes=str(row["audit_notes"]) if "audit_notes" in keys and row["audit_notes"] else "",
            project_id=str(row["project_id"]) if "project_id" in keys and row["project_id"] else "",
        )

    def _sync_fts_locked(self, experience_id: str) -> None:
        row = self._conn.execute(
            "SELECT * FROM experiences WHERE experience_id = ?", (experience_id,)
        ).fetchone()
        self._conn.execute("DELETE FROM experiences_fts WHERE experience_id = ?", (experience_id,))
        self._conn.execute("DELETE FROM engineering_knowledge_fts WHERE experience_id = ?", (experience_id,))
        if row is None:
            return
        tag_rows = self._conn.execute(
            "SELECT tag FROM experience_tags WHERE experience_id = ?", (experience_id,)
        ).fetchall()
        tags_txt = " ".join(str(r["tag"]) for r in tag_rows)
        try:
            tools = " ".join(str(t) for t in json.loads(row["tools_used_json"] or "[]"))
        except Exception:
            tools = ""
        self._conn.execute(
            """
            INSERT INTO experiences_fts (
                experience_id, title, problem_description, solution_summary,
                language, framework, tools_used, tags
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row["experience_id"],
                row["title"],
                row["problem_description"],
                row["solution_summary"],
                row["language"],
                row["framework"],
                tools,
                tags_txt,
            ),
        )
        keys = set(row.keys())
        try:
            prereq_txt = " ".join(str(p) for p in json.loads(row["prerequisites_json"] or "[]")) if "prerequisites_json" in keys else ""
        except Exception:
            prereq_txt = ""
        self._conn.execute(
            """
            INSERT INTO engineering_knowledge_fts (
                experience_id, knowledge_category, title, problem_description,
                solution_summary, knowledge_content, version_context, prerequisites,
                language, framework, tags
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row["experience_id"],
                str(row["knowledge_category"]) if "knowledge_category" in keys else "project_experience",
                row["title"],
                row["problem_description"],
                row["solution_summary"],
                str(row["knowledge_content"]) if "knowledge_content" in keys else "",
                str(row["version_context"]) if "version_context" in keys else "",
                prereq_txt,
                row["language"],
                row["framework"],
                tags_txt,
            ),
        )

    def upsert_experience(
        self,
        *,
        experience_id: Optional[str] = None,
        root_task_id: str,
        workflow_id: Optional[str] = None,
        event_id: Optional[str] = None,
        experience_type: str = "coding_task",
        title: str,
        problem_description: str,
        solution_summary: str = "",
        language: str = "",
        framework: str = "",
        tools_used: Optional[List[str]] = None,
        execution_environment: str = "",
        verification_status: str = "OBSERVED",
        quality_score: float = 0.0,
        source_type: str = "desktop",
        source_reference: str = "",
        model_id: Optional[str] = None,
        adapter_sha256: Optional[str] = None,
        tags: Optional[List[str]] = None,
        knowledge_category: str = "project_experience",
        prerequisites: Optional[List[str]] = None,
        knowledge_content: str = "",
        confidence: float = 0.5,
        version_context: str = "",
        retrieval_metadata: Optional[Dict[str, Any]] = None,
        is_failed_approach: bool = False,
        audit_notes: str = "",
        project_id: str = "",
    ) -> ExperienceRecord:
        status = str(verification_status).strip().upper()
        if status not in VALID_VERIFICATION_STATUSES:
            raise ValueError(f"Invalid verification_status: {verification_status!r}")
        kcat = str(knowledge_category or "project_experience").strip().lower()
        if kcat not in KNOWLEDGE_CATEGORIES:
            raise ValueError(f"Invalid knowledge_category: {knowledge_category!r}")
        failed_flag = 1 if (is_failed_approach or kcat == "failed_approach") else 0

        eid = experience_id or f"exp_{uuid.uuid4().hex[:12]}"
        now_iso = _utc_now_iso()
        clean_tools = [_redact_str(t) for t in (tools_used or [])]
        clean_prereqs = [_redact_str(p) for p in (prerequisites or [])]
        clean_rmeta = retrieval_metadata if isinstance(retrieval_metadata, dict) else {}

        with self._lock:
            with self._conn:
                existing = self._conn.execute(
                    "SELECT * FROM experiences WHERE experience_id = ?", (eid,)
                ).fetchone()
                if existing is None:
                    self._conn.execute(
                        """
                        INSERT INTO experiences (
                            experience_id, root_task_id, workflow_id, event_id, experience_type,
                            title, problem_description, solution_summary, language, framework,
                            tools_used_json, execution_environment, verification_status, quality_score,
                            source_type, source_reference, model_id, adapter_sha256, created_at, updated_at,
                            knowledge_category, prerequisites_json, knowledge_content, confidence,
                            version_context, retrieval_metadata_json, is_failed_approach, audit_notes, project_id
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            eid,
                            _redact_str(root_task_id),
                            _redact_str(workflow_id) or None,
                            _redact_str(event_id) or None,
                            _redact_str(experience_type),
                            _redact_str(title),
                            _redact_str(problem_description),
                            _redact_str(solution_summary),
                            _redact_str(language),
                            _redact_str(framework),
                            json.dumps(clean_tools),
                            _redact_str(execution_environment),
                            status,
                            float(quality_score),
                            _redact_str(source_type),
                            _redact_str(source_reference),
                            _redact_str(model_id) or None,
                            _redact_str(adapter_sha256) or None,
                            now_iso,
                            now_iso,
                            kcat,
                            json.dumps(clean_prereqs),
                            _redact_str(knowledge_content),
                            max(0.0, min(1.0, float(confidence))),
                            _redact_str(version_context),
                            json.dumps(clean_rmeta),
                            failed_flag,
                            _redact_str(audit_notes),
                            _redact_str(project_id),
                        ),
                    )
                else:
                    merged_tools = sorted(set(json.loads(existing["tools_used_json"] or "[]") + clean_tools))
                    existing_prereqs = json.loads(existing["prerequisites_json"] or "[]")
                    merged_prereqs = sorted(set(existing_prereqs + clean_prereqs))
                    existing_rmeta = json.loads(existing["retrieval_metadata_json"] or "{}")
                    merged_rmeta = {**(existing_rmeta if isinstance(existing_rmeta, dict) else {}), **clean_rmeta}
                    self._conn.execute(
                        """
                        UPDATE experiences
                        SET workflow_id = COALESCE(?, workflow_id),
                            event_id = COALESCE(?, event_id),
                            title = CASE WHEN ? != '' THEN ? ELSE title END,
                            problem_description = CASE WHEN ? != '' THEN ? ELSE problem_description END,
                            solution_summary = CASE WHEN ? != '' THEN ? ELSE solution_summary END,
                            language = CASE WHEN ? != '' THEN ? ELSE language END,
                            framework = CASE WHEN ? != '' THEN ? ELSE framework END,
                            tools_used_json = ?,
                            execution_environment = CASE WHEN ? != '' THEN ? ELSE execution_environment END,
                            verification_status = ?,
                            quality_score = MAX(quality_score, ?),
                            model_id = COALESCE(?, model_id),
                            adapter_sha256 = COALESCE(?, adapter_sha256),
                            updated_at = ?,
                            knowledge_category = CASE WHEN ? != 'project_experience' THEN ? ELSE knowledge_category END,
                            prerequisites_json = ?,
                            knowledge_content = CASE WHEN ? != '' THEN ? ELSE knowledge_content END,
                            confidence = ?,
                            version_context = CASE WHEN ? != '' THEN ? ELSE version_context END,
                            retrieval_metadata_json = ?,
                            is_failed_approach = ?,
                            audit_notes = CASE WHEN ? != '' THEN ? ELSE audit_notes END,
                            project_id = CASE WHEN ? != '' THEN ? ELSE project_id END
                        WHERE experience_id = ?
                        """,
                        (
                            _redact_str(workflow_id) or None,
                            _redact_str(event_id) or None,
                            _redact_str(title), _redact_str(title),
                            _redact_str(problem_description), _redact_str(problem_description),
                            _redact_str(solution_summary), _redact_str(solution_summary),
                            _redact_str(language), _redact_str(language),
                            _redact_str(framework), _redact_str(framework),
                            json.dumps(merged_tools),
                            _redact_str(execution_environment), _redact_str(execution_environment),
                            status,
                            float(quality_score),
                            _redact_str(model_id) or None,
                            _redact_str(adapter_sha256) or None,
                            now_iso,
                            kcat, kcat,
                            json.dumps(merged_prereqs),
                            _redact_str(knowledge_content), _redact_str(knowledge_content),
                            max(0.0, min(1.0, float(confidence))),
                            _redact_str(version_context), _redact_str(version_context),
                            json.dumps(merged_rmeta),
                            failed_flag,
                            _redact_str(audit_notes), _redact_str(audit_notes),
                            _redact_str(project_id), _redact_str(project_id),
                            eid,
                        ),
                    )
                for tag in tags or []:
                    ctag = _redact_str(tag).strip()
                    if ctag:
                        self._conn.execute(
                            "INSERT OR IGNORE INTO experience_tags (experience_id, tag, tag_type) VALUES (?, ?, 'general')",
                            (eid, ctag),
                        )
                self._sync_fts_locked(eid)
            rec = self.get_experience(eid)
            assert rec is not None
            return rec

    def audit_experience(
        self,
        experience_id: str,
        *,
        audit_notes: str,
        confidence: Optional[float] = None,
    ) -> ExperienceRecord:
        """Promote OBSERVED/CAPTURED/NEEDS_REVIEW item to AUDITED state with audit notes."""
        cur = self.get_experience(experience_id)
        if cur is None:
            raise KeyError(f"Experience not found: {experience_id}")
        if cur.verification_status == "VERIFIED":
            return cur
        if cur.verification_status == "REJECTED":
            raise ValueError(f"Cannot audit REJECTED experience {experience_id}")
        with self._lock, self._conn:
            now_iso = _utc_now_iso()
            conf = max(0.0, min(1.0, float(confidence))) if confidence is not None else max(cur.confidence, 0.65)
            self._conn.execute(
                """
                UPDATE experiences
                SET verification_status = 'AUDITED',
                    audit_notes = ?,
                    confidence = ?,
                    updated_at = ?
                WHERE experience_id = ?
                """,
                (_redact_str(audit_notes), conf, now_iso, experience_id),
            )
            self._sync_fts_locked(experience_id)
        rec = self.get_experience(experience_id)
        assert rec is not None
        return rec

    def reject_experience(self, experience_id: str, *, reason: str) -> ExperienceRecord:
        """Mark an experience or failed claim REJECTED so it never serves as proven competency."""
        cur = self.get_experience(experience_id)
        if cur is None:
            raise KeyError(f"Experience not found: {experience_id}")
        with self._lock, self._conn:
            self._conn.execute(
                """
                UPDATE experiences
                SET verification_status = 'REJECTED',
                    audit_notes = ?,
                    confidence = 0.0,
                    updated_at = ?
                WHERE experience_id = ?
                """,
                (_redact_str(reason), _utc_now_iso(), experience_id),
            )
            self._sync_fts_locked(experience_id)
        rec = self.get_experience(experience_id)
        assert rec is not None
        return rec

    def save_adr(self, adr: Dict[str, Any]) -> str:
        """Persist a Module E Architecture Decision Record into ceicle_memory.db."""
        adr_id = str(adr.get("adr_id") or f"adr_{uuid.uuid4().hex[:12]}")
        now_iso = str(adr.get("created_at") or _utc_now_iso())
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO architecture_decision_records (
                    adr_id, project_context, decision_title, category, selected_technology,
                    requirements_satisfied_json, alternatives_json, tradeoffs_json,
                    compatibility_concerns_json, cost_infra_implications, risks_json,
                    rationale, change_conditions_json, verification_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    adr_id,
                    _redact_str(str(adr.get("project_context") or "")),
                    _redact_str(str(adr.get("decision_title") or "")),
                    _redact_str(str(adr.get("category") or "full_stack")),
                    _redact_str(str(adr.get("selected_technology") or "")),
                    json.dumps(adr.get("requirements_satisfied") or []),
                    json.dumps(adr.get("alternatives") or []),
                    json.dumps(adr.get("tradeoffs") or {}),
                    json.dumps(adr.get("compatibility_concerns") or []),
                    _redact_str(str(adr.get("cost_infra_implications") or "")),
                    json.dumps(adr.get("risks") or []),
                    _redact_str(str(adr.get("rationale") or "")),
                    json.dumps(adr.get("change_conditions") or []),
                    str(adr.get("verification_status") or "AUDITED"),
                    now_iso,
                ),
            )
        return adr_id

    def list_adrs(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM architecture_decision_records ORDER BY created_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                out.append({
                    "adr_id": r["adr_id"],
                    "project_context": r["project_context"],
                    "decision_title": r["decision_title"],
                    "category": r["category"],
                    "selected_technology": r["selected_technology"],
                    "requirements_satisfied": json.loads(r["requirements_satisfied_json"] or "[]"),
                    "alternatives": json.loads(r["alternatives_json"] or "[]"),
                    "tradeoffs": json.loads(r["tradeoffs_json"] or "{}"),
                    "compatibility_concerns": json.loads(r["compatibility_concerns_json"] or "[]"),
                    "cost_infra_implications": r["cost_infra_implications"],
                    "risks": json.loads(r["risks_json"] or "[]"),
                    "rationale": r["rationale"],
                    "change_conditions": json.loads(r["change_conditions_json"] or "[]"),
                    "verification_status": r["verification_status"],
                    "created_at": r["created_at"],
                })
            return out

    def save_debug_session(self, record: Dict[str, Any]) -> str:
        """Persist a Module G systematic debugging cycle record."""
        did = str(record.get("debug_id") or f"dbg_{uuid.uuid4().hex[:12]}")
        now_iso = _utc_now_iso()
        created = str(record.get("created_at") or now_iso)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO debugging_sessions (
                    debug_id, root_task_id, experience_id, current_stage, symptom,
                    environment_json, reproduction_steps_json, evidence_json,
                    suspected_causes_json, confirmed_root_cause, fix_summary,
                    regression_test, final_result, learned_experience_id,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    did,
                    _redact_str(str(record.get("root_task_id") or did)),
                    record.get("experience_id"),
                    str(record.get("current_stage") or "OBSERVE"),
                    _redact_str(str(record.get("symptom") or "")),
                    json.dumps(record.get("environment") or {}),
                    json.dumps(record.get("reproduction_steps") or []),
                    json.dumps(record.get("evidence") or []),
                    json.dumps(record.get("suspected_causes") or []),
                    _redact_str(str(record.get("confirmed_root_cause") or "")),
                    _redact_str(str(record.get("fix_summary") or "")),
                    _redact_str(str(record.get("regression_test") or "")),
                    str(record.get("final_result") or "OPEN"),
                    record.get("learned_experience_id"),
                    created,
                    now_iso,
                ),
            )
        return did

    def list_debug_sessions(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM debugging_sessions ORDER BY updated_at DESC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                out.append({
                    "debug_id": r["debug_id"],
                    "root_task_id": r["root_task_id"],
                    "experience_id": r["experience_id"],
                    "current_stage": r["current_stage"],
                    "symptom": r["symptom"],
                    "environment": json.loads(r["environment_json"] or "{}"),
                    "reproduction_steps": json.loads(r["reproduction_steps_json"] or "[]"),
                    "evidence": json.loads(r["evidence_json"] or "[]"),
                    "suspected_causes": json.loads(r["suspected_causes_json"] or "[]"),
                    "confirmed_root_cause": r["confirmed_root_cause"],
                    "fix_summary": r["fix_summary"],
                    "regression_test": r["regression_test"],
                    "final_result": r["final_result"],
                    "learned_experience_id": r["learned_experience_id"],
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                })
            return out

    def add_step(
        self,
        experience_id: str,
        *,
        action_type: str,
        action_description: str,
        input_summary: str = "",
        output_summary: str = "",
        verification_result: str = "",
    ) -> ExperienceStepRecord:
        sid = f"step_{uuid.uuid4().hex[:12]}"
        now_iso = _utc_now_iso()
        with self._lock:
            with self._conn:
                row = self._conn.execute(
                    "SELECT COALESCE(MAX(sequence_number), 0) AS m FROM experience_steps WHERE experience_id = ?",
                    (experience_id,),
                ).fetchone()
                seq = int(row["m"] or 0) + 1
                self._conn.execute(
                    """
                    INSERT INTO experience_steps (
                        step_id, experience_id, sequence_number, action_type,
                        action_description, input_summary, output_summary,
                        verification_result, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sid,
                        experience_id,
                        seq,
                        _redact_str(action_type),
                        _redact_str(action_description),
                        _redact_str(input_summary),
                        _redact_str(output_summary),
                        _redact_str(verification_result),
                        now_iso,
                    ),
                )
            r = self._conn.execute("SELECT * FROM experience_steps WHERE step_id = ?", (sid,)).fetchone()
            assert r is not None
            return ExperienceStepRecord(**dict(r))

    def add_evidence(
        self,
        experience_id: str,
        *,
        evidence_type: str,
        artifact_reference: str = "",
        checksum: Optional[str] = None,
        verification_details: str = "",
    ) -> ExperienceEvidenceRecord:
        ev_id = f"ev_{uuid.uuid4().hex[:12]}"
        now_iso = _utc_now_iso()
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO experience_evidence (
                        evidence_id, experience_id, evidence_type,
                        artifact_reference, checksum, verification_details, timestamp
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev_id,
                        experience_id,
                        _redact_str(evidence_type),
                        _redact_str(artifact_reference),
                        _redact_str(checksum) or None,
                        _redact_str(verification_details),
                        now_iso,
                    ),
                )
            r = self._conn.execute("SELECT * FROM experience_evidence WHERE evidence_id = ?", (ev_id,)).fetchone()
            assert r is not None
            return ExperienceEvidenceRecord(**dict(r))

    def add_feedback(
        self,
        experience_id: str,
        *,
        feedback_type: str,
        feedback_value: str,
        source: str = "user",
    ) -> ExperienceFeedbackRecord:
        fid = f"fb_{uuid.uuid4().hex[:12]}"
        now_iso = _utc_now_iso()
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO experience_feedback (
                        feedback_id, experience_id, feedback_type, feedback_value, source, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (fid, experience_id, _redact_str(feedback_type), _redact_str(feedback_value), _redact_str(source), now_iso),
                )
            r = self._conn.execute("SELECT * FROM experience_feedback WHERE feedback_id = ?", (fid,)).fetchone()
            assert r is not None
            return ExperienceFeedbackRecord(**dict(r))

    def verify_experience(
        self,
        experience_id: str,
        *,
        evidence_type: str,
        verification_details: str,
        artifact_reference: str = "",
        checksum: Optional[str] = None,
        quality_score: float = 0.85,
        solution_summary: Optional[str] = None,
    ) -> ExperienceRecord:
        """
        Mark an experience VERIFIED ONLY alongside concrete verification evidence.
        """
        if not evidence_type or not verification_details:
            raise ValueError("Concrete evidence_type and verification_details are required to mark VERIFIED.")
        self.add_evidence(
            experience_id,
            evidence_type=evidence_type,
            artifact_reference=artifact_reference,
            checksum=checksum,
            verification_details=verification_details,
        )
        with self._lock:
            with self._conn:
                now_iso = _utc_now_iso()
                if solution_summary is not None:
                    self._conn.execute(
                        """
                        UPDATE experiences
                        SET verification_status = 'VERIFIED',
                            quality_score = MAX(quality_score, ?),
                            solution_summary = ?,
                            updated_at = ?
                        WHERE experience_id = ?
                        """,
                        (float(quality_score), _redact_str(solution_summary), now_iso, experience_id),
                    )
                else:
                    self._conn.execute(
                        """
                        UPDATE experiences
                        SET verification_status = 'VERIFIED',
                            quality_score = MAX(quality_score, ?),
                            updated_at = ?
                        WHERE experience_id = ?
                        """,
                        (float(quality_score), now_iso, experience_id),
                    )
                self._sync_fts_locked(experience_id)
            rec = self.get_experience(experience_id)
            assert rec is not None
            return rec

    def get_experience(self, experience_id: str) -> Optional[ExperienceRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM experiences WHERE experience_id = ?", (experience_id,)
            ).fetchone()
            return self._row_to_experience(row) if row else None

    def get_steps(self, experience_id: str) -> List[ExperienceStepRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM experience_steps WHERE experience_id = ? ORDER BY sequence_number ASC",
                (experience_id,),
            ).fetchall()
            return [ExperienceStepRecord(**dict(r)) for r in rows]

    def get_evidence(self, experience_id: str) -> List[ExperienceEvidenceRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM experience_evidence WHERE experience_id = ? ORDER BY timestamp ASC",
                (experience_id,),
            ).fetchall()
            return [ExperienceEvidenceRecord(**dict(r)) for r in rows]

    def get_tags(self, experience_id: str) -> List[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT tag FROM experience_tags WHERE experience_id = ? ORDER BY tag ASC",
                (experience_id,),
            ).fetchall()
            return [str(r["tag"]) for r in rows]

    def list_experiences(
        self,
        *,
        verification_status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[ExperienceRecord]:
        with self._lock:
            if verification_status:
                rows = self._conn.execute(
                    "SELECT * FROM experiences WHERE verification_status = ? ORDER BY updated_at DESC LIMIT ? OFFSET ?",
                    (verification_status.upper(), max(1, int(limit)), max(0, int(offset))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM experiences ORDER BY updated_at DESC LIMIT ? OFFSET ?",
                    (max(1, int(limit)), max(0, int(offset))),
                ).fetchall()
            return [self._row_to_experience(r) for r in rows]

    def get_counts(self) -> Dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT verification_status, COUNT(*) AS c FROM experiences GROUP BY verification_status"
            ).fetchall()
            counts = {s: 0 for s in VALID_VERIFICATION_STATUSES}
            total = 0
            for r in rows:
                st = str(r["verification_status"])
                c = int(r["c"] or 0)
                counts[st] = c
                total += c
            counts["TOTAL"] = total
            counts["EVENTS_INGESTED"] = int(
                self._conn.execute("SELECT COUNT(*) AS c FROM ingested_events").fetchone()["c"] or 0
            )
            return counts

    def search(
        self,
        query: str = "",
        *,
        language: Optional[str] = None,
        framework: Optional[str] = None,
        experience_type: Optional[str] = None,
        knowledge_category: Optional[str] = None,
        verification_status: Optional[str] = None,
        verified_only: bool = False,
        exclude_failed: bool = False,
        limit: int = 10,
    ) -> List[ExperienceSearchResult]:
        """
        Lightweight FTS5 search with transparent verification-aware ranking.
        Verified experiences always outrank unverified ones.
        """
        fts_expr = _fts_sanitize_query(query)
        where_clauses: List[str] = []
        params: List[Any] = []

        if verified_only:
            where_clauses.append("e.verification_status = 'VERIFIED'")
        elif verification_status:
            where_clauses.append("e.verification_status = ?")
            params.append(verification_status.strip().upper())

        if exclude_failed:
            where_clauses.append("e.is_failed_approach = 0 AND e.verification_status != 'REJECTED'")

        if language:
            where_clauses.append("LOWER(e.language) = LOWER(?)")
            params.append(language.strip())
        if framework:
            where_clauses.append("LOWER(e.framework) = LOWER(?)")
            params.append(framework.strip())
        if experience_type:
            where_clauses.append("LOWER(e.experience_type) = LOWER(?)")
            params.append(experience_type.strip())
        if knowledge_category:
            where_clauses.append("LOWER(e.knowledge_category) = LOWER(?)")
            params.append(knowledge_category.strip())

        where_sql = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""

        with self._lock:
            if fts_expr:
                sql = f"""
                    SELECT e.*, bm25(engineering_knowledge_fts) AS bm25_rank
                    FROM engineering_knowledge_fts f
                    JOIN experiences e ON e.experience_id = f.experience_id
                    {where_sql + (" AND " if where_sql else "WHERE ")} engineering_knowledge_fts MATCH ?
                    LIMIT ?
                """
                try:
                    rows = self._conn.execute(sql, (*params, fts_expr, max(1, int(limit)) * 3)).fetchall()
                except sqlite3.OperationalError:
                    rows = []
            else:
                sql = f"""
                    SELECT e.*, 0.0 AS bm25_rank
                    FROM experiences e
                    {where_sql}
                    ORDER BY e.updated_at DESC
                    LIMIT ?
                """
                rows = self._conn.execute(sql, (*params, max(1, int(limit)) * 3)).fetchall()

            results: List[ExperienceSearchResult] = []
            for r in rows:
                exp = self._row_to_experience(r)
                bm25_raw = float(r["bm25_rank"] or 0.0)
                text_rel = max(0.0, -bm25_raw) if bm25_raw < 0 else (1.0 if fts_expr else 0.0)
                status_bonus = _STATUS_RANK_BONUS.get(exp.verification_status, 0.0)
                qual_bonus = exp.quality_score * 10.0
                final_score = round(status_bonus + text_rel * 5.0 + qual_bonus, 4)
                results.append(
                    ExperienceSearchResult(
                        experience=exp,
                        steps=self.get_steps(exp.experience_id),
                        evidence=self.get_evidence(exp.experience_id),
                        tags=self.get_tags(exp.experience_id),
                        score=final_score,
                        retrieval_metadata={
                            "fts_query": fts_expr or None,
                            "bm25_raw": round(bm25_raw, 4),
                            "text_relevance": round(text_rel, 4),
                            "status_bonus": status_bonus,
                            "quality_bonus": round(qual_bonus, 4),
                            "verification_status": exp.verification_status,
                            "knowledge_category": exp.knowledge_category,
                        },
                    )
                )

        results.sort(key=lambda item: (item.score, item.experience.updated_at), reverse=True)
        return results[: max(1, int(limit))]

    def append_source_provenance(
        self,
        experience_id: str,
        *,
        project_id: str,
        source_reference: str,
        evidence_details: str = "",
    ) -> Optional[ExperienceRecord]:
        """Preserve multiple source references and project provenance when deduplicating lessons."""
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT project_id, retrieval_metadata_json FROM experiences WHERE experience_id = ?",
                (experience_id,),
            ).fetchone()
            if row is None:
                return None
            try:
                rmeta = json.loads(row["retrieval_metadata_json"] or "{}")
            except Exception:
                rmeta = {}
            if not isinstance(rmeta, dict):
                rmeta = {}
            refs = list(rmeta.get("source_references") or [])
            clean_ref = _redact_str(source_reference)
            if clean_ref and clean_ref not in refs:
                refs.append(clean_ref)
            projs = list(rmeta.get("project_ids") or [])
            clean_proj = _redact_str(project_id)
            if clean_proj and clean_proj not in projs:
                projs.append(clean_proj)
            rmeta["source_references"] = refs
            rmeta["project_ids"] = projs
            eff_proj = str(row["project_id"] or "") or clean_proj
            if len(projs) > 1:
                rmeta["cross_project"] = True
            self._conn.execute(
                """
                UPDATE experiences
                SET project_id = ?,
                    retrieval_metadata_json = ?,
                    updated_at = ?
                WHERE experience_id = ?
                """,
                (eff_proj, json.dumps(rmeta), _utc_now_iso(), experience_id),
            )
            if evidence_details:
                self.add_evidence(
                    experience_id,
                    evidence_type="additional_provenance",
                    artifact_reference=clean_ref,
                    verification_details=evidence_details,
                )
        return self.get_experience(experience_id)

    def save_historical_episode(self, episode: Dict[str, Any]) -> str:
        """Persist a structured engineering journey episode inside ceicle_memory.db."""
        ep_id = str(episode.get("episode_id") or f"ep_{uuid.uuid4().hex[:12]}")
        now_iso = _utc_now_iso()
        redacted_json = _redact_str(json.dumps(episode, ensure_ascii=False))
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO historical_episodes (
                    episode_id, project_id, conversation_id, title,
                    chronology_start, chronology_end, episode_json,
                    verification_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ep_id,
                    _redact_str(str(episode.get("project_id") or "unknown")),
                    _redact_str(str(episode.get("conversation_id") or "")) or None,
                    _redact_str(str(episode.get("title") or ep_id)),
                    str(episode.get("chronology_start") or ""),
                    str(episode.get("chronology_end") or ""),
                    redacted_json,
                    str(episode.get("verification_status") or "OBSERVED"),
                    now_iso,
                ),
            )
        return ep_id

    def list_historical_episodes(self, *, project_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            if project_id:
                rows = self._conn.execute(
                    "SELECT * FROM historical_episodes WHERE project_id = ? ORDER BY chronology_start ASC LIMIT ?",
                    (project_id, max(1, int(limit))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM historical_episodes ORDER BY chronology_start ASC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                try:
                    parsed = json.loads(r["episode_json"] or "{}")
                except Exception:
                    parsed = {}
                parsed["episode_id"] = r["episode_id"]
                parsed["project_id"] = r["project_id"]
                parsed["verification_status"] = r["verification_status"]
                out.append(parsed)
            return out

    def save_ingestion_checkpoint(
        self,
        *,
        source_key: str,
        project_id: str,
        source_type: str,
        last_line_index: int,
        content_sha256: str = "",
        status: str = "COMPLETED",
        stats: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO historical_ingestion_checkpoints (
                    source_key, project_id, source_type, last_line_index,
                    content_sha256, status, stats_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _redact_str(source_key),
                    project_id,
                    source_type,
                    int(last_line_index),
                    content_sha256,
                    status,
                    json.dumps(stats or {}),
                    _utc_now_iso(),
                ),
            )

    def get_ingestion_checkpoint(self, source_key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM historical_ingestion_checkpoints WHERE source_key = ?",
                (_redact_str(source_key),),
            ).fetchone()
            if r is None:
                return None
            return {
                "source_key": r["source_key"],
                "project_id": r["project_id"],
                "source_type": r["source_type"],
                "last_line_index": int(r["last_line_index"]),
                "content_sha256": r["content_sha256"],
                "status": r["status"],
                "stats": json.loads(r["stats_json"] or "{}"),
                "updated_at": r["updated_at"],
            }
