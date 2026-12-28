"""
DEVFORGE PEI-02 — Phase 5: Persistent Technology Registry

Tracks discovered & evaluated programming languages, frameworks, databases, and tools
inside `ceicle_memory.db` (`technology_registry`) with strict evidence-based statuses so the
Engineering Tab reflects real capabilities instead of hardcoded placeholders.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional

from ceicle.experience_memory import ExperienceMemoryStore


TECH_STATUSES = (
    "DISCOVERED",
    "ANALYSED",
    "KNOWLEDGE_AVAILABLE",
    "PRACTICED",
    "EVALUATED",
    "VERIFIED",
    "ADAPTED",
    "DEPRECATED",
)

_STATUS_ORDER: Dict[str, int] = {st: idx for idx, st in enumerate(TECH_STATUSES)}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_major_version(raw_version: Optional[str]) -> str:
    """Normalize a version string to its major token, returning 'UNKNOWN' if absent."""
    import re as _re

    txt = str(raw_version or "").strip()
    if not txt or txt.upper() in ("UNKNOWN", "AUTO", "ANY", "NONE", "N/A"):
        return "UNKNOWN"
    m = _re.search(r"(\d+)", txt)
    return m.group(1) if m else txt


def apply_mcp05e_versioned_competence(conn: Any) -> Dict[str, Any]:
    """Idempotent additive migration creating tech_version_competence table & index."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tech_version_competence (
            version_key TEXT PRIMARY KEY,
            tech_id TEXT NOT NULL,
            major_version TEXT NOT NULL,
            competence_level INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'DISCOVERED',
            runtime_verified INTEGER NOT NULL DEFAULT 0,
            oracle_sha256 TEXT NOT NULL DEFAULT '',
            eval_id TEXT NOT NULL DEFAULT '',
            regression_warning INTEGER NOT NULL DEFAULT 0,
            regression_notes TEXT NOT NULL DEFAULT '',
            evidence_refs_json TEXT NOT NULL DEFAULT '[]',
            limitations_json TEXT NOT NULL DEFAULT '[]',
            updated_at TEXT NOT NULL DEFAULT ''
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_tech_ver_comp_tid ON tech_version_competence(tech_id, major_version)"
    )
    has_mig = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='mcp_schema_migrations'"
    ).fetchone()
    if has_mig:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(mcp_schema_migrations)").fetchall()}
        if {"migration_id", "version", "description", "applied_at_utc"}.issubset(cols):
            conn.execute(
                """
                INSERT OR IGNORE INTO mcp_schema_migrations (migration_id, version, description, applied_at_utc)
                VALUES (?, ?, ?, ?)
                """,
                (
                    "mcp05e_v1_versioned_competence",
                    1,
                    "MCP-05E version-scoped L0-L6 competence table and regression warnings",
                    _utc_now(),
                ),
            )
    from .revision_coherency import sync_revision_triggers_if_active

    sync_revision_triggers_if_active(conn)
    return {"migration_id": "mcp05e_v1_versioned_competence", "applied": True}


def rollback_mcp05e_versioned_competence(conn: Any) -> Dict[str, Any]:
    """Reverse mcp05e_v1_versioned_competence safely without altering base technology_registry."""
    conn.execute("DROP INDEX IF EXISTS idx_tech_ver_comp_tid")
    conn.execute("DROP TABLE IF EXISTS tech_version_competence")
    has_mig = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='mcp_schema_migrations'"
    ).fetchone()
    if has_mig:
        conn.execute(
            "DELETE FROM mcp_schema_migrations WHERE migration_id = ?",
            ("mcp05e_v1_versioned_competence",),
        )
    return {"migration_id": "mcp05e_v1_versioned_competence", "rolled_back": True}


@dataclass(frozen=True)
class TechnologyRecord:
    tech_id: str
    name: str
    category: str  # "language" | "framework" | "database" | "tool"
    parent_language: str
    supported_versions: List[str]
    discovery_source: str
    knowledge_coverage: str
    retrieval_available: bool
    practical_eval_status: str
    model_adaptation_status: str
    known_limitations: List[str]
    status: str
    last_verified_at: str
    competence_level: int = 0
    knowledge_categories: List[str] = field(default_factory=list)
    evaluation_history: List[Dict[str, Any]] = field(default_factory=list)
    supported_use_cases: List[str] = field(default_factory=list)
    evidence_references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _default_competence_for_status(status: str) -> int:
    """Conservative baseline L0-L6 mapping. Never inflates VERIFIED beyond L4 without L5/L6 eval."""
    mapping = {
        "DISCOVERED": 0,
        "ANALYSED": 1,
        "KNOWLEDGE_AVAILABLE": 2,
        "PRACTICED": 3,
        "EVALUATED": 4,
        "VERIFIED": 4,
        "ADAPTED": 6,
        "DEPRECATED": 0,
    }
    return mapping.get((status or "").strip().upper(), 0)


_COMPETENCE_LEVEL_LABELS: Dict[int, str] = {
    0: "L0: Unknown",
    1: "L1: Recognition demonstrated",
    2: "L2: Conceptual understanding demonstrated",
    3: "L3: Guided implementation demonstrated",
    4: "L4: Independent implementation demonstrated",
    5: "L5: Transfer demonstrated",
    6: "L6: Independent verification demonstrated",
}


def _row_col(r: Any, key: str, default: Any = None) -> Any:
    try:
        keys = r.keys() if hasattr(r, "keys") else ()
        if key in keys:
            val = r[key]
            return default if val is None else val
    except Exception:
        pass
    return default


class TechnologyRegistry:
    """SQLite-backed Technology Registry integrated directly into ceicle_memory.db."""

    def __init__(self, memory_store: ExperienceMemoryStore) -> None:
        self.memory = memory_store
        if not getattr(self.memory, "read_only", False):
            self._init_schema()
            self.ensure_default_catalog()

    def _init_schema(self) -> None:
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                CREATE TABLE IF NOT EXISTS technology_registry (
                    tech_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    parent_language TEXT NOT NULL DEFAULT '',
                    supported_versions_json TEXT NOT NULL DEFAULT '[]',
                    discovery_source TEXT NOT NULL DEFAULT '',
                    knowledge_coverage TEXT NOT NULL DEFAULT 'none',
                    retrieval_available INTEGER NOT NULL DEFAULT 0,
                    practical_eval_status TEXT NOT NULL DEFAULT 'NOT_EVALUATED',
                    model_adaptation_status TEXT NOT NULL DEFAULT 'BASE_OR_STAGE14B5_UNADAPTED',
                    known_limitations_json TEXT NOT NULL DEFAULT '[]',
                    status TEXT NOT NULL DEFAULT 'DISCOVERED',
                    last_verified_at TEXT NOT NULL DEFAULT '',
                    competence_level INTEGER NOT NULL DEFAULT 0,
                    knowledge_categories_json TEXT NOT NULL DEFAULT '[]',
                    evaluation_history_json TEXT NOT NULL DEFAULT '[]',
                    supported_use_cases_json TEXT NOT NULL DEFAULT '[]',
                    evidence_references_json TEXT NOT NULL DEFAULT '[]'
                )
                """
            )
            existing_cols = {
                row[1]
                for row in self.memory.connection.execute(
                    "PRAGMA table_info(technology_registry)"
                ).fetchall()
            }
            additive_cols = (
                ("competence_level", "INTEGER NOT NULL DEFAULT 0"),
                ("knowledge_categories_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("evaluation_history_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("supported_use_cases_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("evidence_references_json", "TEXT NOT NULL DEFAULT '[]'"),
            )
            for col_name, col_def in additive_cols:
                if col_name not in existing_cols:
                    self.memory.connection.execute(
                        f"ALTER TABLE technology_registry ADD COLUMN {col_name} {col_def}"
                    )
            self.memory.connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_tech_cat_status ON technology_registry(category, status)"
            )
            self.memory.connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pei_selected_stack_state (
                    pref_key TEXT PRIMARY KEY,
                    language TEXT NOT NULL DEFAULT 'Auto',
                    framework TEXT NOT NULL DEFAULT 'Auto',
                    database TEXT NOT NULL DEFAULT 'Auto',
                    tool TEXT NOT NULL DEFAULT 'Auto',
                    allow_constrained INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                )
                """
            )
            apply_mcp05e_versioned_competence(self.memory.connection)
            try:
                from .revision_coherency import ensure_revision_schema_and_triggers

                ensure_revision_schema_and_triggers(self.memory.connection)
            except Exception:
                pass

    @staticmethod
    def _row_to_rec(r: Any) -> TechnologyRecord:
        st = r["status"]
        raw_level = _row_col(r, "competence_level", 0)
        level = int(raw_level or 0) or _default_competence_for_status(st)
        return TechnologyRecord(
            tech_id=r["tech_id"],
            name=r["name"],
            category=r["category"],
            parent_language=r["parent_language"],
            supported_versions=json.loads(r["supported_versions_json"] or "[]"),
            discovery_source=r["discovery_source"],
            knowledge_coverage=r["knowledge_coverage"],
            retrieval_available=bool(r["retrieval_available"]),
            practical_eval_status=r["practical_eval_status"],
            model_adaptation_status=r["model_adaptation_status"],
            known_limitations=json.loads(r["known_limitations_json"] or "[]"),
            status=st,
            last_verified_at=r["last_verified_at"],
            competence_level=level,
            knowledge_categories=json.loads(_row_col(r, "knowledge_categories_json", "[]") or "[]"),
            evaluation_history=json.loads(_row_col(r, "evaluation_history_json", "[]") or "[]"),
            supported_use_cases=json.loads(_row_col(r, "supported_use_cases_json", "[]") or "[]"),
            evidence_references=json.loads(_row_col(r, "evidence_references_json", "[]") or "[]"),
        )

    def register(
        self,
        *,
        tech_id: str,
        name: str,
        category: str,
        parent_language: str = "",
        supported_versions: Optional[List[str]] = None,
        discovery_source: str = "",
        knowledge_coverage: str = "partial",
        retrieval_available: bool = True,
        practical_eval_status: str = "NOT_EVALUATED",
        model_adaptation_status: str = "NOT_ADAPTED",
        known_limitations: Optional[List[str]] = None,
        status: str = "DISCOVERED",
        last_verified_at: Optional[str] = None,
        competence_level: Optional[int] = None,
        knowledge_categories: Optional[List[str]] = None,
        evaluation_history: Optional[List[Dict[str, Any]]] = None,
        supported_use_cases: Optional[List[str]] = None,
        evidence_references: Optional[List[str]] = None,
    ) -> TechnologyRecord:
        st = status.strip().upper()
        if st not in TECH_STATUSES:
            raise ValueError(f"Invalid technology status: {status!r}")
        now_iso = last_verified_at if last_verified_at is not None else (_utc_now() if st in ("EVALUATED", "VERIFIED", "ADAPTED") else "")
        level = int(competence_level) if competence_level is not None else _default_competence_for_status(st)
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO technology_registry (
                    tech_id, name, category, parent_language, supported_versions_json,
                    discovery_source, knowledge_coverage, retrieval_available,
                    practical_eval_status, model_adaptation_status, known_limitations_json,
                    status, last_verified_at,
                    competence_level, knowledge_categories_json, evaluation_history_json,
                    supported_use_cases_json, evidence_references_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tech_id, name, category.lower(), parent_language,
                    json.dumps(list(supported_versions or [])),
                    discovery_source, knowledge_coverage,
                    1 if retrieval_available else 0,
                    practical_eval_status, model_adaptation_status,
                    json.dumps(list(known_limitations or [])),
                    st, now_iso,
                    level,
                    json.dumps(list(knowledge_categories or [])),
                    json.dumps(list(evaluation_history or [])),
                    json.dumps(list(supported_use_cases or [])),
                    json.dumps(list(evidence_references or [])),
                ),
            )
        rec = self.get(tech_id)
        assert rec is not None
        return rec

    def discover_or_update_technology(
        self,
        *,
        tech_id: str,
        name: str,
        category: str,
        parent_language: str = "",
        supported_versions: Optional[List[str]] = None,
        discovery_source: str = "mcp_04_extraction",
        knowledge_categories: Optional[List[str]] = None,
        supported_use_cases: Optional[List[str]] = None,
        known_limitations: Optional[List[str]] = None,
        evidence_references: Optional[List[str]] = None,
        knowledge_coverage: str = "",
        knowledge_available: bool = False,
    ) -> TechnologyRecord:
        """Discover or enrich a technology WITHOUT promoting it to EVALUATED/VERIFIED."""
        if getattr(self.memory, "read_only", False):
            raise PermissionError("Cannot modify technology_registry in read-only mode.")
        existing = self.get(tech_id)
        target_status = "KNOWLEDGE_AVAILABLE" if knowledge_available else "DISCOVERED"
        if existing is None:
            return self.register(
                tech_id=tech_id,
                name=name,
                category=category,
                parent_language=parent_language,
                supported_versions=supported_versions or [],
                discovery_source=discovery_source,
                knowledge_coverage=knowledge_coverage or "observed_from_session",
                retrieval_available=bool(knowledge_available),
                practical_eval_status="NOT_EVALUATED",
                model_adaptation_status="BASE_OR_STAGE14B5_UNADAPTED",
                known_limitations=known_limitations or ["Not yet independently verified via practical evaluation"],
                status=target_status,
                last_verified_at="",
                competence_level=2 if knowledge_available else 1,
                knowledge_categories=sorted(set(knowledge_categories or [])),
                evaluation_history=[],
                supported_use_cases=sorted(set(supported_use_cases or [])),
                evidence_references=sorted(set(evidence_references or [])),
            )
        # Preserve higher existing status and never downgrade or falsely promote.
        cur_order = _STATUS_ORDER.get(existing.status, 0)
        new_order = _STATUS_ORDER.get(target_status, 0)
        preserved_status = existing.status if cur_order >= new_order else target_status
        merged_versions = sorted(set(existing.supported_versions) | set(supported_versions or []))
        merged_cats = sorted(set(existing.knowledge_categories) | set(knowledge_categories or []))
        merged_uses = sorted(set(existing.supported_use_cases) | set(supported_use_cases or []))
        merged_lims = list(dict.fromkeys([*existing.known_limitations, *(known_limitations or [])]))
        merged_refs = sorted(set(existing.evidence_references) | set(evidence_references or []))
        merged_src = existing.discovery_source
        if discovery_source and discovery_source not in merged_src:
            merged_src = f"{merged_src}+{discovery_source}".strip("+")
        merged_cov = existing.knowledge_coverage
        if knowledge_coverage and knowledge_coverage not in merged_cov:
            merged_cov = f"{merged_cov}, {knowledge_coverage}".strip(", ")
        return self.register(
            tech_id=existing.tech_id,
            name=existing.name,
            category=existing.category,
            parent_language=existing.parent_language or parent_language,
            supported_versions=merged_versions,
            discovery_source=merged_src,
            knowledge_coverage=merged_cov,
            retrieval_available=bool(existing.retrieval_available or knowledge_available),
            practical_eval_status=existing.practical_eval_status,
            model_adaptation_status=existing.model_adaptation_status,
            known_limitations=merged_lims,
            status=preserved_status,
            last_verified_at=existing.last_verified_at,
            competence_level=max(existing.competence_level, 2 if knowledge_available else 1),
            knowledge_categories=merged_cats,
            evaluation_history=existing.evaluation_history,
            supported_use_cases=merged_uses,
            evidence_references=merged_refs,
        )

    def record_evaluation_history(
        self,
        tech_id: str,
        *,
        eval_id: str,
        level: int,
        passed: bool,
        runtime_verified: bool,
        evidence_refs: Optional[List[str]] = None,
        limitations: Optional[List[str]] = None,
        summary: str = "",
    ) -> TechnologyRecord:
        """Append an independent evaluation attempt without falsely promoting failures."""
        if getattr(self.memory, "read_only", False):
            raise PermissionError("Cannot modify technology_registry in read-only mode.")
        rec = self.get(tech_id)
        if rec is None:
            raise KeyError(f"Unknown technology: {tech_id}")
        entry = {
            "eval_id": eval_id,
            "level": int(level),
            "passed": bool(passed),
            "runtime_verified": bool(runtime_verified),
            "evidence_refs": list(evidence_refs or []),
            "limitations": list(limitations or []),
            "summary": summary,
            "evaluated_at": _utc_now(),
        }
        history = [*rec.evaluation_history, entry]
        merged_refs = sorted(set(rec.evidence_references) | set(evidence_refs or []))
        merged_lims = list(dict.fromkeys([*rec.known_limitations, *(limitations or [])]))
        practical_status = (
            f"EVAL_{eval_id}_L{int(level)}_{'PASSED' if passed else 'FAILED'}"
        )
        return self.register(
            tech_id=rec.tech_id,
            name=rec.name,
            category=rec.category,
            parent_language=rec.parent_language,
            supported_versions=rec.supported_versions,
            discovery_source=rec.discovery_source,
            knowledge_coverage=rec.knowledge_coverage,
            retrieval_available=rec.retrieval_available,
            practical_eval_status=practical_status,
            model_adaptation_status=rec.model_adaptation_status,
            known_limitations=merged_lims,
            status=rec.status,
            last_verified_at=rec.last_verified_at,
            competence_level=rec.competence_level,
            knowledge_categories=rec.knowledge_categories,
            evaluation_history=history,
            supported_use_cases=rec.supported_use_cases,
            evidence_references=merged_refs,
        )

    def promote_with_evidence(
        self,
        tech_id: str,
        *,
        target_status: str,
        eval_id: str,
        level: int,
        passed: bool,
        runtime_verified: bool,
        evidence_refs: List[str],
        limitations: Optional[List[str]] = None,
        summary: str = "",
    ) -> TechnologyRecord:
        """Evidence-gated technology promotion. Blocks promotion without passed eval & artifacts."""
        if getattr(self.memory, "read_only", False):
            raise PermissionError("Cannot promote technology in read-only mode.")
        st = target_status.strip().upper()
        if st not in TECH_STATUSES:
            raise ValueError(f"Invalid target_status: {target_status!r}")
        # Always record the evaluation attempt first for complete auditability.
        rec = self.record_evaluation_history(
            tech_id,
            eval_id=eval_id,
            level=level,
            passed=passed,
            runtime_verified=runtime_verified,
            evidence_refs=evidence_refs,
            limitations=limitations,
            summary=summary,
        )
        if not passed or not evidence_refs:
            raise ValueError(
                f"Evidence gate rejected promotion of {tech_id} to {st}: "
                f"passed={passed}, evidence_count={len(evidence_refs)}"
            )
        if st in ("EVALUATED", "VERIFIED", "ADAPTED") and not runtime_verified:
            raise ValueError(
                f"Evidence gate rejected promotion of {tech_id} to {st}: "
                "runtime_verified=False (unavailable or static-only runtime cannot become EVALUATED/VERIFIED)"
            )
        if st == "VERIFIED" and int(level) < 4:
            raise ValueError(
                f"Evidence gate rejected promotion of {tech_id} to VERIFIED at level {level}: requires level >= 4"
            )
        # Never downgrade existing higher status and never inflate L4 pass to L5/L6
        cur_order = _STATUS_ORDER.get(rec.status, 0)
        new_order = _STATUS_ORDER.get(st, 0)
        final_status = st if new_order >= cur_order else rec.status
        eval_lvl = max(0, min(6, int(level)))
        final_level = max(rec.competence_level, eval_lvl)
        return self.register(
            tech_id=rec.tech_id,
            name=rec.name,
            category=rec.category,
            parent_language=rec.parent_language,
            supported_versions=rec.supported_versions,
            discovery_source=rec.discovery_source,
            knowledge_coverage=rec.knowledge_coverage,
            retrieval_available=True,
            practical_eval_status=f"VERIFIED_BY_{eval_id}_L{int(level)}",
            model_adaptation_status=rec.model_adaptation_status,
            known_limitations=rec.known_limitations,
            status=final_status,
            last_verified_at=_utc_now(),
            competence_level=final_level,
            knowledge_categories=rec.knowledge_categories,
            evaluation_history=rec.evaluation_history,
            supported_use_cases=rec.supported_use_cases,
            evidence_references=rec.evidence_references,
        )

    def record_versioned_evaluation(
        self,
        tech_id: str,
        *,
        version: Optional[str],
        eval_id: str,
        level: int,
        passed: bool,
        runtime_verified: bool,
        oracle_sha256: str = "",
        evidence_refs: Optional[List[str]] = None,
        limitations: Optional[List[str]] = None,
        target_status: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Track technology competence per normalized major version, preventing untested-version
        extrapolation and downgrading + warning on verified regressions.
        """
        if getattr(self.memory, "read_only", False):
            raise PermissionError("Cannot update versioned competence in read-only mode.")
        rec = self.get(tech_id)
        if rec is None:
            raise KeyError(f"Unknown technology: {tech_id}")

        maj = normalize_major_version(version)
        vkey = f"{tech_id}::{maj}"
        refs = sorted(set(evidence_refs or []))
        lims = list(dict.fromkeys(limitations or []))
        eval_lvl = max(0, min(6, int(level)))

        self.record_evaluation_history(
            tech_id,
            eval_id=eval_id,
            level=eval_lvl,
            passed=passed,
            runtime_verified=runtime_verified,
            evidence_refs=refs,
            limitations=lims,
            summary=f"major_version={maj} oracle={oracle_sha256[:12]}",
        )

        with self.memory.lock:
            prev = self.memory.connection.execute(
                "SELECT * FROM tech_version_competence WHERE version_key = ?", (vkey,)
            ).fetchone()

        prev_lvl = int(prev["competence_level"]) if prev else 0
        prev_st = str(prev["status"]) if prev else "DISCOVERED"
        reg_warn = 0
        reg_notes = ""

        if passed:
            if eval_lvl >= 4 and (not runtime_verified or not refs):
                raise ValueError(
                    f"Versioned promotion for {vkey} at L{eval_lvl} requires runtime_verified=True and non-empty evidence_refs."
                )
            new_lvl = max(prev_lvl, eval_lvl)
            inferred_st = (target_status or ("VERIFIED" if eval_lvl >= 4 and runtime_verified else ("EVALUATED" if runtime_verified else "PRACTICED"))).upper()
            if inferred_st not in TECH_STATUSES:
                raise ValueError(f"Invalid target_status: {inferred_st!r}")
            new_st = inferred_st if _STATUS_ORDER.get(inferred_st, 0) >= _STATUS_ORDER.get(prev_st, 0) else prev_st
            new_rt = 1 if (runtime_verified or (prev and prev["runtime_verified"])) else 0
            # Keep parent catalog updated only if parent was lower; never extrapolate across untested majors
            rec_fresh = self.get(tech_id)
            if rec_fresh and eval_lvl > rec_fresh.competence_level and runtime_verified:
                self.register(
                    tech_id=rec_fresh.tech_id,
                    name=rec_fresh.name,
                    category=rec_fresh.category,
                    parent_language=rec_fresh.parent_language,
                    supported_versions=sorted(set([*rec_fresh.supported_versions, str(version or maj)])) if maj != "UNKNOWN" else rec_fresh.supported_versions,
                    discovery_source=rec_fresh.discovery_source,
                    knowledge_coverage=rec_fresh.knowledge_coverage,
                    retrieval_available=rec_fresh.retrieval_available,
                    practical_eval_status=f"VERIFIED_V{maj}_BY_{eval_id}_L{eval_lvl}",
                    model_adaptation_status=rec_fresh.model_adaptation_status,
                    known_limitations=rec_fresh.known_limitations,
                    status=(new_st if _STATUS_ORDER.get(new_st, 0) > _STATUS_ORDER.get(rec_fresh.status, 0) else rec_fresh.status),
                    last_verified_at=_utc_now(),
                    competence_level=max(rec_fresh.competence_level, eval_lvl),
                    knowledge_categories=rec_fresh.knowledge_categories,
                    evaluation_history=rec_fresh.evaluation_history,
                    supported_use_cases=rec_fresh.supported_use_cases,
                    evidence_references=sorted(set([*rec_fresh.evidence_references, *refs])),
                )
        else:
            # Regression detection: failing eval on previously evaluated/verified version downgrades & warns
            if prev_lvl >= 3 or prev_st in ("PRACTICED", "EVALUATED", "VERIFIED", "ADAPTED"):
                reg_warn = 1
                new_lvl = min(prev_lvl, 2)
                new_st = "KNOWLEDGE_AVAILABLE"
                new_rt = 0
                reg_notes = f"REGRESSION_DOWNGRADE from {prev_st}/L{prev_lvl} on eval {eval_id} (L{eval_lvl})"
                warn_lim = f"Regression detected on v{maj}: downgraded from {prev_st}/L{prev_lvl} ({eval_id})"
                if warn_lim not in lims:
                    lims.append(warn_lim)
                rec_fresh = self.get(tech_id)
                if rec_fresh is not None:
                    merged_lims = list(dict.fromkeys([warn_lim, *rec_fresh.known_limitations]))
                    self.register(
                        tech_id=rec_fresh.tech_id,
                        name=rec_fresh.name,
                        category=rec_fresh.category,
                        parent_language=rec_fresh.parent_language,
                        supported_versions=rec_fresh.supported_versions,
                        discovery_source=rec_fresh.discovery_source,
                        knowledge_coverage=rec_fresh.knowledge_coverage,
                        retrieval_available=rec_fresh.retrieval_available,
                        practical_eval_status=f"REGRESSION_V{maj}_{eval_id}_FAILED",
                        model_adaptation_status=rec_fresh.model_adaptation_status,
                        known_limitations=merged_lims,
                        status=("KNOWLEDGE_AVAILABLE" if _STATUS_ORDER.get(rec_fresh.status, 0) > _STATUS_ORDER["KNOWLEDGE_AVAILABLE"] else rec_fresh.status),
                        last_verified_at=rec_fresh.last_verified_at,
                        competence_level=min(rec_fresh.competence_level, new_lvl),
                        knowledge_categories=rec_fresh.knowledge_categories,
                        evaluation_history=rec_fresh.evaluation_history,
                        supported_use_cases=rec_fresh.supported_use_cases,
                        evidence_references=rec_fresh.evidence_references,
                    )
            else:
                new_lvl = prev_lvl
                new_st = prev_st if prev else "ANALYSED"
                new_rt = 0
                reg_notes = f"Evaluation {eval_id} failed at L{eval_lvl}"

        merged_ev_refs = sorted(set(json.loads(prev["evidence_refs_json"] or "[]") if prev else []) | set(refs))
        merged_lims_ver = list(dict.fromkeys([*(json.loads(prev["limitations_json"] or "[]") if prev else []), *lims]))
        now_iso = _utc_now()
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO tech_version_competence (
                    version_key, tech_id, major_version, competence_level, status,
                    runtime_verified, oracle_sha256, eval_id, regression_warning,
                    regression_notes, evidence_refs_json, limitations_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vkey, tech_id, maj, new_lvl, new_st,
                    new_rt, oracle_sha256, eval_id, reg_warn,
                    reg_notes, json.dumps(merged_ev_refs), json.dumps(merged_lims_ver), now_iso,
                ),
            )
        rows = self.get_versioned_competence(tech_id, version=maj)
        return rows[0]

    def get_versioned_competence(self, tech_id: str, *, version: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self.memory.has_table("tech_version_competence"):
            return []
        with self.memory.lock:
            if version is not None:
                maj = normalize_major_version(version)
                rows = self.memory.connection.execute(
                    "SELECT * FROM tech_version_competence WHERE tech_id = ? AND major_version = ?",
                    (tech_id, maj),
                ).fetchall()
            else:
                rows = self.memory.connection.execute(
                    "SELECT * FROM tech_version_competence WHERE tech_id = ? ORDER BY major_version ASC",
                    (tech_id,),
                ).fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                out.append({
                    "version_key": r["version_key"],
                    "tech_id": r["tech_id"],
                    "major_version": r["major_version"],
                    "competence_level": int(r["competence_level"]),
                    "status": r["status"],
                    "runtime_verified": bool(r["runtime_verified"]),
                    "oracle_sha256": r["oracle_sha256"],
                    "eval_id": r["eval_id"],
                    "regression_warning": bool(r["regression_warning"]),
                    "regression_notes": r["regression_notes"],
                    "evidence_refs": json.loads(r["evidence_refs_json"] or "[]"),
                    "limitations": json.loads(r["limitations_json"] or "[]"),
                    "updated_at": r["updated_at"],
                })
            return out

    def get(self, tech_id: str) -> Optional[TechnologyRecord]:
        if not self.memory.has_table("technology_registry"):
            return None
        with self.memory.lock:
            r = self.memory.connection.execute(
                "SELECT * FROM technology_registry WHERE tech_id = ?", (tech_id,)
            ).fetchone()
            return self._row_to_rec(r) if r else None

    def list_technologies(
        self,
        *,
        category: Optional[str] = None,
        parent_language: Optional[str] = None,
    ) -> List[TechnologyRecord]:
        if not self.memory.has_table("technology_registry"):
            return []
        clauses: List[str] = []
        params: List[Any] = []
        if category:
            clauses.append("category = ?")
            params.append(category.lower())
        if parent_language:
            clauses.append("(LOWER(parent_language) = LOWER(?) OR parent_language = '')")
            params.append(parent_language)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.memory.lock:
            rows = self.memory.connection.execute(
                f"SELECT * FROM technology_registry {where_sql} ORDER BY category ASC, name ASC",
                tuple(params),
            ).fetchall()
            return [self._row_to_rec(r) for r in rows]

    @staticmethod
    def _capability_profile(rec: TechnologyRecord) -> Dict[str, Any]:
        """Compute honest UI-selectable capability tier and missing verification criteria."""
        st = rec.status
        if st in ("VERIFIED", "ADAPTED"):
            tier = "FULL_VERIFIED"
            avail = ["planning", "retrieval", "code_generation", "local_runtime_verification"]
            unavail = list(rec.known_limitations)
            next_req = "Maintain regression pass across holdouts."
            runtime_verified = True
            safe_for_impl = True
            eligible_constrained = True
            selection_policy = "FULL"
        elif st == "EVALUATED":
            tier = "PRACTICAL_EVALUATED"
            avail = ["planning", "retrieval", "code_generation", "isolated_contract_or_transfer_tests"]
            unavail = list(rec.known_limitations)
            next_req = "Run broader full-stack runtime verification suite."
            runtime_verified = True
            safe_for_impl = True
            eligible_constrained = True
            selection_policy = "EVALUATED"
        elif st in ("PRACTICED", "KNOWLEDGE_AVAILABLE", "ANALYSED"):
            tier = "LIMITED_KNOWLEDGE_ONLY"
            avail = ["static_analysis", "architectural_advisory"]
            if rec.retrieval_available:
                avail.append("retrieval")
            unavail = ["local_runtime_compilation_and_execution"] + list(rec.known_limitations)
            next_req = "Provision missing host toolchain/server and run independent practical holdout verification."
            runtime_verified = False
            safe_for_impl = False
            eligible_constrained = True
            selection_policy = "CONSTRAINED_ADVISORY_ONLY"
        else:
            tier = "DISCOVERY_ONLY"
            avail = ["catalog_discovery_only"]
            unavail = ["retrieval", "verified_generation", "runtime_execution"] + list(rec.known_limitations)
            next_req = "Curate verified language intelligence, retrieval examples, and practical execution tests."
            runtime_verified = False
            safe_for_impl = False
            eligible_constrained = False
            selection_policy = "CATALOG_INFO_ONLY_BLOCKED"
        return {
            **rec.to_dict(),
            "competence_level_label": _COMPETENCE_LEVEL_LABELS.get(int(rec.competence_level or 0), f"L{int(rec.competence_level or 0)}"),
            "ui_selectable_tier": tier,
            "available_capabilities": avail,
            "unavailable_capabilities": unavail,
            "next_verification_requirements": next_req,
            "source_projects": [p.strip() for p in rec.discovery_source.split("+") if p.strip()],
            "runtime_verified": runtime_verified,
            "safe_for_implementation": safe_for_impl,
            "eligible_for_constrained_mode": eligible_constrained,
            "selection_policy": selection_policy,
        }

    def get_capability_profile(self, tech_id: str) -> Optional[Dict[str, Any]]:
        rec = self.get(tech_id)
        if not rec:
            return None
        prof = self._capability_profile(rec)
        v_comps = self.get_versioned_competence(tech_id)
        prof["versioned_competences"] = v_comps
        prof["regression_warnings"] = [
            f"v{v['major_version']}: {v['regression_notes']}"
            for v in v_comps
            if v.get("regression_warning") and v.get("regression_notes")
        ]
        return prof

    def get_all_capability_profiles(self, *, category: Optional[str] = None) -> List[Dict[str, Any]]:
        profiles: List[Dict[str, Any]] = []
        for r in self.list_technologies(category=category):
            p = self._capability_profile(r)
            v_comps = self.get_versioned_competence(r.tech_id)
            p["versioned_competences"] = v_comps
            p["regression_warnings"] = [
                f"v{v['major_version']}: {v['regression_notes']}"
                for v in v_comps
                if v.get("regression_warning") and v.get("regression_notes")
            ]
            profiles.append(p)
        return profiles

    @staticmethod
    def _merge_official_and_personal_profile(
        *,
        official_profile: Optional[Dict[str, Any]],
        personal_profile: Optional[Dict[str, Any]],
        official_release_version: str = "",
    ) -> Optional[Dict[str, Any]]:
        if official_profile is None and personal_profile is None:
            return None
        if official_profile is None and personal_profile is not None:
            out = dict(personal_profile)
            out["knowledge_layer"] = "PERSONAL"
            out["source_layers"] = ["PERSONAL"]
            return out
        if personal_profile is None and official_profile is not None:
            out = dict(official_profile)
            out["knowledge_layer"] = "OFFICIAL"
            out["source_layers"] = ["OFFICIAL"]
            out["official_release_version"] = official_release_version
            return out

        # Both exist: keep Personal local progress & evaluations intact, annotate Official baseline & advisories.
        assert official_profile is not None and personal_profile is not None
        out = dict(personal_profile)
        merged_lims: List[str] = []
        for lim in list(official_profile.get("known_limitations") or []) + list(personal_profile.get("known_limitations") or []):
            if lim not in merged_lims:
                merged_lims.append(lim)
        merged_reg_warns: List[str] = []
        for rw in list(official_profile.get("regression_warnings") or []) + list(personal_profile.get("regression_warnings") or []):
            if rw not in merged_reg_warns:
                merged_reg_warns.append(rw)
        out["known_limitations"] = merged_lims
        out["regression_warnings"] = merged_reg_warns
        out["knowledge_layer"] = "MERGED"
        out["source_layers"] = ["OFFICIAL", "PERSONAL"]
        out["official_release_version"] = official_release_version
        out["official_baseline"] = {
            "status": official_profile.get("status"),
            "competence_level": official_profile.get("competence_level"),
            "competence_level_label": official_profile.get("competence_level_label"),
            "ui_selectable_tier": official_profile.get("ui_selectable_tier"),
            "known_limitations": list(official_profile.get("known_limitations") or []),
            "versioned_competences": list(official_profile.get("versioned_competences") or []),
        }
        out["personal_local"] = {
            "status": personal_profile.get("status"),
            "competence_level": personal_profile.get("competence_level"),
            "ui_selectable_tier": personal_profile.get("ui_selectable_tier"),
            "practical_eval_status": personal_profile.get("practical_eval_status"),
        }
        if str(official_profile.get("status") or "").upper() == "DEPRECATED" or official_profile.get("regression_warnings"):
            out["official_advisory_warning"] = (
                f"OFFICIAL ({official_release_version or 'signed'}): technology has deprecation or regression warning."
            )
        return out

    def merge_with_official_profiles(
        self,
        official_registry: Optional["TechnologyRegistry"],
        *,
        official_release_version: str = "",
        category: Optional[str] = None,
        parent_language: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Non-destructive union of Layer-A Official baselines and Layer-B Personal profiles."""
        personal_list = self.list_technologies(category=category, parent_language=parent_language)
        personal_map = {p.tech_id: self.get_capability_profile(p.tech_id) for p in personal_list}

        official_map: Dict[str, Optional[Dict[str, Any]]] = {}
        if official_registry is not None and official_registry.memory.has_table("technology_registry"):
            off_list = official_registry.list_technologies(category=category, parent_language=parent_language)
            official_map = {o.tech_id: official_registry.get_capability_profile(o.tech_id) for o in off_list}

        all_ids = sorted(set(personal_map.keys()) | set(official_map.keys()))
        merged: List[Dict[str, Any]] = []
        for tid in all_ids:
            prof = self._merge_official_and_personal_profile(
                official_profile=official_map.get(tid),
                personal_profile=personal_map.get(tid),
                official_release_version=official_release_version,
            )
            if prof is not None:
                merged.append(prof)
        return merged

    def get_effective_capability_profile(
        self,
        tech_name_or_id: str,
        *,
        official_registry: Optional["TechnologyRegistry"],
        official_release_version: str = "",
        category: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """Return effective merged capability profile for a single technology ID or name."""
        pers = self.get_capability_profile(tech_name_or_id) or self.resolve_profile_by_name(tech_name_or_id, category=category)
        off: Optional[Dict[str, Any]] = None
        if official_registry is not None and official_registry.memory.has_table("technology_registry"):
            off = official_registry.get_capability_profile(tech_name_or_id) or official_registry.resolve_profile_by_name(
                tech_name_or_id, category=category
            )
        return self._merge_official_and_personal_profile(
            official_profile=off,
            personal_profile=pers,
            official_release_version=official_release_version,
        )

    def get_dynamic_selector_catalog(self) -> Dict[str, List[Dict[str, Any]]]:
        """Return all registry-backed entries grouped dynamically by selector category."""
        return {
            cat: self.get_all_capability_profiles(category=cat)
            for cat in ("language", "framework", "database", "tool")
        }

    def resolve_profile_by_name(self, name_or_id: str, *, category: Optional[str] = None) -> Optional[Dict[str, Any]]:
        import re as _re
        clean = (name_or_id or "").strip().lower()
        if not clean or clean in ("auto", "(auto)", "none"):
            return None
        profiles = self.get_all_capability_profiles(category=category)
        for p in profiles:
            if p["name"].lower() == clean or p["tech_id"].lower() == clean:
                return p
        for p in profiles:
            if _re.search(rf"\b{_re.escape(clean)}\b", p["name"].lower()):
                return p
        return None

    def validate_stack_selection(
        self,
        *,
        language: str = "",
        framework: str = "",
        database: str = "",
        tool: str = "",
        allow_constrained_advisory: bool = False,
    ) -> Dict[str, Any]:
        """Evaluate whether selected technologies are safe for execution, constrained, or blocked."""
        selections = {
            "language": self.resolve_profile_by_name(language, category="language"),
            "framework": self.resolve_profile_by_name(framework, category="framework"),
            "database": self.resolve_profile_by_name(database, category="database"),
            "tool": self.resolve_profile_by_name(tool, category="tool"),
        }
        blocked_items: List[str] = []
        constrained_items: List[str] = []
        warnings: List[str] = []
        versions: List[str] = []
        runtime_verified_cnt = 0

        for cat, prof in selections.items():
            if not prof:
                continue
            tier = prof["ui_selectable_tier"]
            if prof["runtime_verified"]:
                runtime_verified_cnt += 1
            if prof.get("supported_versions"):
                versions.append(f"{prof['name']}: {', '.join(prof['supported_versions'][:2])}")
            if tier == "DISCOVERY_ONLY":
                blocked_items.append(prof["name"])
                warnings.append(
                    f"BLOCKED ({cat}): {prof['name']} is DISCOVERY_ONLY ({prof['status']}); runtime execution & unrestricted implementation are disabled."
                )
            elif tier == "LIMITED_KNOWLEDGE_ONLY":
                constrained_items.append(prof["name"])
                lim0 = prof["known_limitations"][0] if prof.get("known_limitations") else "Missing local runtime."
                if not allow_constrained_advisory:
                    warnings.append(
                        f"CONSTRAINED ({cat}): {prof['name']} is LIMITED_KNOWLEDGE_ONLY ({prof['status']}) — {lim0}"
                    )

        if blocked_items:
            gate = "BLOCKED_DISCOVERY_ONLY"
        elif constrained_items and not allow_constrained_advisory:
            gate = "CONSTRAINED_REQUIRES_ACK"
        elif constrained_items:
            gate = "CONSTRAINED_ADVISORY_ALLOWED"
        else:
            gate = "ALLOWED"

        return {
            "overall_gate": gate,
            "blocked_items": blocked_items,
            "constrained_items": constrained_items,
            "warnings": warnings,
            "supported_versions": versions,
            "runtime_verified_count": runtime_verified_cnt,
            "selections": selections,
        }

    def save_selected_stack(
        self,
        *,
        language: str = "Auto",
        framework: str = "Auto",
        database: str = "Auto",
        tool: str = "Auto",
        allow_constrained: bool = False,
    ) -> Dict[str, Any]:
        now_iso = _utc_now()
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO pei_selected_stack_state (
                    pref_key, language, framework, database, tool, allow_constrained, updated_at
                ) VALUES ('active_engineering_stack', ?, ?, ?, ?, ?, ?)
                """,
                (
                    language or "Auto",
                    framework or "Auto",
                    database or "Auto",
                    tool or "Auto",
                    1 if allow_constrained else 0,
                    now_iso,
                ),
            )
        return self.get_selected_stack()

    def get_selected_stack(self) -> Dict[str, Any]:
        if not self.memory.has_table("pei_selected_stack_state"):
            return {
                "language": "Auto",
                "framework": "Auto",
                "database": "Auto",
                "tool": "Auto",
                "allow_constrained": False,
                "updated_at": "",
            }
        with self.memory.lock:
            row = self.memory.connection.execute(
                "SELECT * FROM pei_selected_stack_state WHERE pref_key = 'active_engineering_stack'"
            ).fetchone()
            if row is None:
                return {
                    "language": "Auto",
                    "framework": "Auto",
                    "database": "Auto",
                    "tool": "Auto",
                    "allow_constrained": False,
                    "updated_at": "",
                }
            return {
                "language": row["language"],
                "framework": row["framework"],
                "database": row["database"],
                "tool": row["tool"],
                "allow_constrained": bool(row["allow_constrained"]),
                "updated_at": row["updated_at"],
            }

    def ensure_default_catalog(self) -> None:
        """Seed honest evidence-grounded catalog entries only when each entry is missing."""
        with self.memory.lock:
            existing_ids = {
                r[0]
                for r in self.memory.connection.execute("SELECT tech_id FROM technology_registry").fetchall()
            }
        baseline = [
            # Languages (honest verified statuses based on executed tests!)
            dict(
                tech_id="lang_python", name="Python", category="language",
                supported_versions=["3.10", "3.11", "3.12", "3.13"],
                discovery_source="devforge+hovira+pei_lr_04",
                knowledge_coverage="ast, stdlib, fastapi, sqlite, pytest, binary_protocols",
                retrieval_available=True, practical_eval_status="PASSED_HOLDOUT_AND_MULTI_PROJECT",
                model_adaptation_status="STAGE14B5_BASELINE_ONLY",
                known_limitations=["Python 3.13 lacks PyPI MediaPipe wheels (use ONNX fallback)"],
                status="VERIFIED",
            ),
            dict(
                tech_id="lang_php", name="PHP", category="language",
                supported_versions=["8.1", "8.2"],
                discovery_source="skillsync+studhive+pei_01b",
                knowledge_coverage="pdo, session_auth, csrf_hash_equals, hosting_parity",
                retrieval_available=True, practical_eval_status="PASSED_PHP_CLI_TRANSFER",
                model_adaptation_status="NOT_ADAPTED",
                known_limitations=["Local CLI verified (8.1.25); live Apache+InfinityFree hosting offline"],
                status="VERIFIED",
            ),
            dict(
                tech_id="lang_javascript", name="JavaScript", category="language",
                supported_versions=["ES2022 / Node 20+"],
                discovery_source="pei_lr_02+pei_lr_04",
                knowledge_coverage="node_express, dom, async_fetch, contract_checks",
                retrieval_available=True, practical_eval_status="EVALUATED_NODE_CONTRACT",
                model_adaptation_status="NOT_ADAPTED",
                known_limitations=["Verified on Node CLI contract & syntax checks; full Jest/Vitest suite not run locally"],
                status="EVALUATED",
            ),
            dict(
                tech_id="lang_typescript", name="TypeScript", category="language",
                supported_versions=["5.x"],
                discovery_source="pei_lr_02+pei_lr_04",
                knowledge_coverage="interfaces, react_tsx, strict_typing",
                retrieval_available=True, practical_eval_status="PRACTICED_CONTRACT",
                model_adaptation_status="NOT_ADAPTED",
                known_limitations=["`tsc` compiler binary is not installed on host; parsed via static TSX intelligence"],
                status="PRACTICED",
            ),
            dict(
                tech_id="lang_kotlin", name="Kotlin", category="language",
                supported_versions=["1.9 / Android API 24-34 / JVM 17"],
                discovery_source="hovira+pei_lr_02+pei_02",
                knowledge_coverage="camerax, coroutines, stateflow, accessibility_service",
                retrieval_available=True, practical_eval_status="STRUCTURAL_AND_AUDIT_ONLY",
                model_adaptation_status="NOT_ADAPTED",
                known_limitations=["`kotlinc` & Android SDK/emulator not present on host; runtime execution NOT_VERIFIED"],
                status="KNOWLEDGE_AVAILABLE",
            ),
            dict(
                tech_id="lang_java", name="Java", category="language",
                supported_versions=["17", "21"],
                discovery_source="pei_lr_02+jdk21",
                knowledge_coverage="spring_boot_annotations, jdbc_jpa_sqli_guards",
                retrieval_available=True, practical_eval_status="PARSER_AND_ISOLATION_ONLY",
                model_adaptation_status="NOT_ADAPTED",
                known_limitations=["Parsed via static analyzer; Spring runtime project not executed locally"],
                status="ANALYSED",
            ),
            dict(
                tech_id="lang_sql", name="SQL", category="language",
                supported_versions=["SQLite 3", "MySQL/MariaDB 10.4+", "PostgreSQL DDL"],
                discovery_source="skillsync+studhive+pei_lr_03",
                knowledge_coverage="idempotent_ddl, migrations, prepared_queries, dialect_rules",
                retrieval_available=True, practical_eval_status="VERIFIED_SQLITE_ONLY",
                model_adaptation_status="NOT_ADAPTED",
                known_limitations=["MySQL & PostgreSQL verified via DDL/dialect checks only (live daemons not running)"],
                status="EVALUATED",
            ),
            dict(
                tech_id="lang_html_css", name="HTML / CSS", category="language",
                supported_versions=["HTML5", "CSS3"],
                discovery_source="skillsync+studhive+14b_project_mode",
                knowledge_coverage="semantic_markup, responsive_grid, csrf_forms",
                retrieval_available=True, practical_eval_status="EVALUATED_STRUCTURAL",
                model_adaptation_status="STAGE14B5_BASELINE_ONLY",
                known_limitations=["Browser DOM visual execution validated only when local server/browser invoked"],
                status="EVALUATED",
            ),
            # Frameworks
            dict(
                tech_id="fw_fastapi", name="FastAPI", category="framework", parent_language="Python",
                supported_versions=["0.115+"],
                discovery_source="devforge+pei_lr_04",
                knowledge_coverage="routers, pydantic_models, http_exceptions, testclient",
                retrieval_available=True, practical_eval_status="PASSED_MULTI_MODULE_API",
                known_limitations=["Requires ASGI server in deployment"],
                status="VERIFIED",
            ),
            dict(
                tech_id="fw_react", name="React", category="framework", parent_language="TypeScript",
                supported_versions=["18", "19"],
                discovery_source="pei_lr_02+pei_lr_04",
                knowledge_coverage="hooks, abort_controller, typed_contracts",
                retrieval_available=True, practical_eval_status="PRACTICED_CONTRACT",
                known_limitations=["No Vite/npm browser bundle executed in offline PEI suite"],
                status="PRACTICED",
            ),
            dict(
                tech_id="fw_android_kotlin", name="Android Jetpack / CameraX", category="framework", parent_language="Kotlin",
                supported_versions=["API 24-34", "CameraX 1.3.4", "MediaPipe 0.10.14"],
                discovery_source="hovira",
                knowledge_coverage="accessibility_service, play_protect_scope, stateflow",
                retrieval_available=True, practical_eval_status="STATIC_AUDIT_ONLY",
                known_limitations=["Requires Android SDK / Gradle host to compile APK"],
                status="KNOWLEDGE_AVAILABLE",
            ),
            dict(
                tech_id="fw_onnx", name="ONNX Runtime", category="framework", parent_language="Python",
                supported_versions=["1.20+"],
                discovery_source="hovira",
                knowledge_coverage="cpu_fallback_probing, fp16_quantized_vision",
                retrieval_available=True, practical_eval_status="ANALYSED_ONLY",
                known_limitations=["Hardware runtime inference benchmarks unverified on this host"],
                status="ANALYSED",
            ),
            dict(
                tech_id="fw_spring", name="Spring Boot", category="framework", parent_language="Java",
                supported_versions=["3.x"],
                discovery_source="pei_lr_02",
                knowledge_coverage="security_filter_chain, jpa, annotations",
                retrieval_available=True, practical_eval_status="PARSER_ISOLATION_ONLY",
                known_limitations=["Maven/Gradle Spring server not executed"],
                status="ANALYSED",
            ),
            # Databases
            dict(
                tech_id="db_sqlite", name="SQLite", category="database", parent_language="",
                supported_versions=["3.x (WAL + FTS5)"],
                discovery_source="devforge+pei_01a+pei_lr_03",
                knowledge_coverage="wal, fts5, transactions, rollback, fk_cascade",
                retrieval_available=True, practical_eval_status="PASSED_SUITE_A_CONCURRENCY_ROLLBACK",
                known_limitations=["Single-writer model limits multi-instance horizontal writes"],
                status="VERIFIED",
            ),
            dict(
                tech_id="db_mysql", name="MySQL / MariaDB", category="database", parent_language="",
                supported_versions=["8.0", "MariaDB 10.4+"],
                discovery_source="skillsync+studhive+pei_lr_03",
                knowledge_coverage="innodb_utf8mb4, fulltext, information_schema_migrations",
                retrieval_available=True, practical_eval_status="MYSQL_COMPATIBILITY_IMPLEMENTED_BUT_NOT_INTEGRATION_VERIFIED",
                known_limitations=["Live MySQL integration UNVERIFIED (TCP 3306 offline)"],
                status="KNOWLEDGE_AVAILABLE",
            ),
            dict(
                tech_id="db_postgresql", name="PostgreSQL", category="database", parent_language="",
                supported_versions=["15", "16"],
                discovery_source="pei_lr_02+architecture_catalog",
                knowledge_coverage="serial, jsonb, dialect_detection",
                retrieval_available=False, practical_eval_status="NOT_EVALUATED",
                known_limitations=["PostgreSQL runtime & pg driver NOT installed or verified (dialect detection only)"],
                status="DISCOVERED",
            ),
            # SellerPilot-discovered ORMs / migrations / security / styling tools
            dict(
                tech_id="fw_sqlalchemy", name="SQLAlchemy", category="framework", parent_language="Python",
                supported_versions=["2.0+"],
                discovery_source="sellerpilot+pei_03",
                knowledge_coverage="wal_connect_pragmas, orm_sessions, scoped_transactions",
                retrieval_available=True, practical_eval_status="PASSED_VAULT_TRANSFER_AND_CONCURRENCY",
                known_limitations=["Local SQLite dialect only; PostgreSQL/MySQL ORM engines not live-verified"],
                status="EVALUATED",
            ),
            dict(
                tech_id="fw_alembic", name="Alembic", category="framework", parent_language="Python",
                supported_versions=["1.14+"],
                discovery_source="sellerpilot+pei_03",
                knowledge_coverage="render_as_batch, sqlite_schema_evolution, idempotent_alters",
                retrieval_available=True, practical_eval_status="ANALYSED_STATIC",
                known_limitations=["Requires explicit offline/batch SQLite mode for column alters"],
                status="ANALYSED",
            ),
            dict(
                tech_id="tool_cryptography_vault", name="Cryptography (PBKDF2 / Fernet)", category="tool", parent_language="Python",
                supported_versions=["44.0+"],
                discovery_source="sellerpilot+hovira+pei_03",
                knowledge_coverage="pbkdf2_600k_sha256, fernet_byok_vault, constant_time_compare",
                retrieval_available=True, practical_eval_status="PASSED_VAULT_TRANSFER_AUTH_HARDENING",
                known_limitations=["Local Windows key permissions rely on user-home isolation / DPAPI"],
                status="EVALUATED",
            ),
            dict(
                tech_id="fw_tailwind", name="Tailwind CSS", category="framework", parent_language="TypeScript",
                supported_versions=["4.x"],
                discovery_source="sellerpilot+biznexus+pei_03",
                knowledge_coverage="postcss_plugin, utility_classes",
                retrieval_available=False, practical_eval_status="NOT_EXECUTED_LOCALLY",
                known_limitations=["npm/Vite CSS pipeline blocked by local PowerShell execution policy & missing global tsc"],
                status="DISCOVERED",
            ),
            # BizNexus Phases 0-8 discovered TypeScript/PostgreSQL stack (kept honest non-VERIFIED offline)
            dict(
                tech_id="fw_nestjs", name="NestJS", category="framework", parent_language="TypeScript",
                supported_versions=["12.7.0 + Fastify 5.12.9"],
                discovery_source="biznexus_p0_p8+pei_04",
                knowledge_coverage="portal_auth_guard, zod_body_pipe, pg_protocol_p1, maker_checker",
                retrieval_available=True, practical_eval_status="ANALYSED_AND_PATTERNS_TRANSFERRED_VIA_PYTHON_EQUIV",
                known_limitations=["Node NestJS runtime tests executed historically in GitHub CI Run #103, not on local host (no PG17/tsc)"],
                status="KNOWLEDGE_AVAILABLE",
            ),
            dict(
                tech_id="fw_nextjs", name="Next.js", category="framework", parent_language="TypeScript",
                supported_versions=["16.3.8+ (16.5.1)"],
                discovery_source="biznexus_p0_p8+pei_04",
                knowledge_coverage="multi_portal_app_router, bundle_isolation, static_public_web",
                retrieval_available=True, practical_eval_status="OBSERVED_CI_RUN_103_STATIC_LOCAL",
                known_limitations=["Local Next.js build & Playwright E2E not re-run locally"],
                status="OBSERVED" if False else "KNOWLEDGE_AVAILABLE",
            ),
            dict(
                tech_id="fw_drizzle_orm", name="Drizzle ORM", category="framework", parent_language="TypeScript",
                supported_versions=["0.45.4"],
                discovery_source="biznexus_p0_p8+pei_04",
                knowledge_coverage="pg_schema, sql_migrations_0000_0011, peer_opentelemetry_pinning",
                retrieval_available=True, practical_eval_status="ANALYSED_STATIC",
                known_limitations=["Local PostgreSQL 17 daemon absent; SQLite trigger transfer used locally"],
                status="ANALYSED",
            ),
            dict(
                tech_id="tool_better_auth", name="Better Auth", category="tool", parent_language="TypeScript",
                supported_versions=["1.7.30"],
                discovery_source="biznexus_p0_p8+pei_04",
                knowledge_coverage="drizzle_pg_adapter, mfa_totp, session_trigger_p0001",
                retrieval_available=True, practical_eval_status="ANALYSED_STATIC",
                known_limitations=["Auth HTTP session tests require live PG17 backend runtime"],
                status="ANALYSED",
            ),
            dict(
                tech_id="tool_pg_boss", name="pg-boss", category="tool", parent_language="TypeScript",
                supported_versions=["12.42.1"],
                discovery_source="biznexus_p0_p8+pei_04",
                knowledge_coverage="pg_skip_locked_outbox, exponential_backoff, dlq",
                retrieval_available=True, practical_eval_status="ANALYSED_STATIC",
                known_limitations=["Queue execution requires PostgreSQL 17 server"],
                status="ANALYSED",
            ),
        ]
        for item in baseline:
            if item["tech_id"] not in existing_ids:
                self.register(**item)
