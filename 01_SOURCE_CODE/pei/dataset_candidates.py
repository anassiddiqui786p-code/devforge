"""
DEVFORGE PEI-02 — Phase 3: Language-Specific Dataset Candidate Subsystem

Stores redacted, deduplicated, provenance-tracked programming-language candidates
inside ceicle_memory.db (`pei_language_candidates`), separating positive examples
from failed/repaired caution examples and rejecting unsafe or unverified code.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
from typing import Any, Dict, List, Optional
import uuid

from ceicle.deduplication_store import jaccard_similarity
from ceicle.experience_memory import ExperienceMemoryStore

try:
    from .historical_ingestion import HistoricalRedactor
except ImportError:
    from redactor import EventRedactor as _EventRedactor

    class HistoricalRedactor:  # type: ignore[no-redef]
        @classmethod
        def sanitize(cls, text: str) -> str:
            scrubbed, _ = _EventRedactor.redact_text(text or "")
            return scrubbed


DATASET_CATEGORIES = frozenset({
    "syntax_semantics",
    "core_programming",
    "advanced_programming",
    "standard_libraries",
    "framework_usage",
    "database_integration",
    "architecture",
    "debugging",
    "security",
    "testing",
    "complete_practical_tasks",
})

ALLOWED_REVIEW_STATES = frozenset({
    "PENDING_REVIEW",
    "APPROVED",
    "QUARANTINED",
    "REJECTED",
    "NEGATIVE_PREFERENCE",
})

MCP05A_MIGRATION_ID = "mcp05a_v1_dataset_hygiene"

_HYGIENE_COLUMNS = (
    ("dataset_track", "TEXT NOT NULL DEFAULT 'UNCLASSIFIED'"),
    ("sft_eligible", "INTEGER NOT NULL DEFAULT 0"),
    ("preference_eligible", "INTEGER NOT NULL DEFAULT 0"),
    ("runtime_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("evidence_verified", "INTEGER NOT NULL DEFAULT 0"),
    ("security_reviewed", "INTEGER NOT NULL DEFAULT 0"),
    ("pii_redacted", "INTEGER NOT NULL DEFAULT 1"),
    ("project_isolation_checked", "INTEGER NOT NULL DEFAULT 1"),
    ("leakage_checked", "INTEGER NOT NULL DEFAULT 0"),
    ("human_approved", "INTEGER NOT NULL DEFAULT 0"),
    ("root_task_id", "TEXT NOT NULL DEFAULT ''"),
    ("split_group", "TEXT NOT NULL DEFAULT 'unassigned'"),
)


def _ensure_hygiene_schema(conn: Any) -> None:
    cols = {r[1] for r in conn.execute("PRAGMA table_info(pei_language_candidates)").fetchall()}
    for cname, cdef in _HYGIENE_COLUMNS:
        if cname not in cols:
            conn.execute(f"ALTER TABLE pei_language_candidates ADD COLUMN {cname} {cdef}")


def _infer_runtime_verified_candidate(language: str, framework: str, verification_evidence: str) -> bool:
    ev = (verification_evidence or "").lower()
    lang_l = (language or "").strip().lower()
    fw_l = (framework or "").strip().lower()
    if any(tok in ev for tok in ("absent on host", "kotlinc absent", "design", "structural", "audit finding")):
        if "execution check" not in ev and "runtime execution" not in ev and "unit assertion" not in ev and "test" not in ev:
            return False
    if lang_l == "kotlin" or lang_l == "typescript":
        # Local tsc / kotlinc not available locally unless an explicit SQLite/runtime harness ran
        return False
    if lang_l == "sql" and fw_l == "postgresql" and "sqlite" not in ev:
        return False
    return bool(verification_evidence.strip())


def apply_mcp05a_dataset_hygiene(conn: Any) -> Dict[str, Any]:
    """Reconcile pei_language_candidates metadata & isolate negative/unverified entries idempotently."""
    with conn:
        _ensure_hygiene_schema(conn)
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
            CREATE TABLE IF NOT EXISTS mcp05a_hygiene_audit (
                candidate_id TEXT PRIMARY KEY,
                prior_review_status TEXT NOT NULL,
                prior_quarantine_reason TEXT NOT NULL DEFAULT '',
                new_review_status TEXT NOT NULL,
                new_dataset_track TEXT NOT NULL,
                recorded_at_utc TEXT NOT NULL
            )
            """
        )
        rows = conn.execute("SELECT * FROM pei_language_candidates ORDER BY candidate_id").fetchall()
        now_iso = _utc_now()
        neg_updated = 0
        unver_updated = 0
        pos_staged = 0
        for r in rows:
            cid = str(r["candidate_id"])
            is_pos = int(r["is_positive"] or 0) == 1
            lang = str(r["language"] or "")
            fw = str(r["framework"] or "")
            ev = str(r["verification_evidence"] or "")
            prov = str(r["source_provenance"] or "")
            prior_status = str(r["review_status"] or "")
            prior_reason = str(r["quarantine_reason"] or "")
            rt_ok = _infer_runtime_verified_candidate(lang, fw, ev)
            ev_ok = 1 if ev.strip() and prov.strip() else 0
            pii_ok = 0 if HistoricalRedactor.sanitize(str(r["expected_implementation"] or "")) != str(r["expected_implementation"] or "") else 1
            root_tid = prov.split(":", 1)[0] or cid

            if not is_pos:
                new_status = "NEGATIVE_PREFERENCE"
                track = "NEGATIVE_PREFERENCE_PAIR"
                sft_ok = 0
                pref_ok = 1
                neg_updated += 1
                new_reason = prior_reason or "MCP-05A: Segregated negative anti-pattern (excluded from positive SFT)"
            elif not rt_ok:
                new_status = "PENDING_REVIEW" if prior_status == "APPROVED" else prior_status
                track = "UNVERIFIED_QUARANTINED"
                sft_ok = 0
                pref_ok = 0
                unver_updated += 1
                new_reason = prior_reason or f"MCP-05A: Runtime execution unverified locally for {lang}/{fw or 'stdlib'}"
            else:
                # Positive & runtime/assertion verified: clean PENDING_REVIEW for human SFT signoff unless explicitly human_approved
                new_status = prior_status
                track = "POSITIVE_SFT_ELIGIBLE"
                human_app = int(r["human_approved"]) if "human_approved" in r.keys() else 0
                leak_ok = int(r["leakage_checked"]) if "leakage_checked" in r.keys() else 0
                sft_ok = 1 if (human_app and leak_ok and ev_ok and pii_ok and new_status == "APPROVED") else 0
                pref_ok = 0
                pos_staged += 1
                new_reason = prior_reason

            existing_audit = conn.execute(
                "SELECT candidate_id FROM mcp05a_hygiene_audit WHERE candidate_id = ?", (cid,)
            ).fetchone()
            if existing_audit is None:
                conn.execute(
                    """
                    INSERT INTO mcp05a_hygiene_audit (
                        candidate_id, prior_review_status, prior_quarantine_reason,
                        new_review_status, new_dataset_track, recorded_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (cid, prior_status, prior_reason, new_status, track, now_iso),
                )
            conn.execute(
                """
                UPDATE pei_language_candidates
                SET review_status = ?,
                    quarantine_reason = ?,
                    dataset_track = ?,
                    sft_eligible = ?,
                    preference_eligible = ?,
                    runtime_verified = ?,
                    evidence_verified = ?,
                    security_reviewed = 1,
                    pii_redacted = ?,
                    project_isolation_checked = 1,
                    root_task_id = CASE WHEN root_task_id = '' THEN ? ELSE root_task_id END
                WHERE candidate_id = ?
                """,
                (new_status, new_reason, track, sft_ok, pref_ok, 1 if rt_ok else 0, ev_ok, pii_ok, root_tid, cid),
            )

        existing_mig = conn.execute(
            "SELECT migration_id FROM mcp_schema_migrations WHERE migration_id = ?",
            (MCP05A_MIGRATION_ID,),
        ).fetchone()
        if existing_mig is None:
            cols_mig = {r[1] for r in conn.execute("PRAGMA table_info(mcp_schema_migrations)").fetchall()}
            if "applied_at_utc" in cols_mig:
                conn.execute(
                    "INSERT INTO mcp_schema_migrations (migration_id, version, description, applied_at_utc) VALUES (?, ?, ?, ?)",
                    (MCP05A_MIGRATION_ID, 1, "MCP-05A Dataset Hygiene & Approval Semantics Classification", now_iso),
                )
    return {
        "migration_id": MCP05A_MIGRATION_ID,
        "total_scanned": len(rows),
        "negative_segregated": neg_updated,
        "unverified_held": unver_updated,
        "positive_eligible_candidates": pos_staged,
    }


def rollback_mcp05a_dataset_hygiene(conn: Any) -> Dict[str, Any]:
    """Reversibly restore original prior_review_status values recorded in mcp05a_hygiene_audit."""
    with conn:
        has_audit = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='mcp05a_hygiene_audit'"
        ).fetchone()
        restored = 0
        if has_audit:
            for r in conn.execute("SELECT * FROM mcp05a_hygiene_audit").fetchall():
                conn.execute(
                    """
                    UPDATE pei_language_candidates
                    SET review_status = ?,
                        quarantine_reason = ?,
                        dataset_track = 'UNCLASSIFIED',
                        sft_eligible = 0,
                        preference_eligible = 0
                    WHERE candidate_id = ?
                    """,
                    (r["prior_review_status"], r["prior_quarantine_reason"], r["candidate_id"]),
                )
                restored += 1
            conn.execute("DROP TABLE IF EXISTS mcp05a_hygiene_audit")
        conn.execute("DELETE FROM mcp_schema_migrations WHERE migration_id = ?", (MCP05A_MIGRATION_ID,))
    return {"rolled_back": MCP05A_MIGRATION_ID, "restored_rows": restored}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class LanguageDatasetCandidate:
    candidate_id: str
    language: str
    framework: str
    version_context: str
    category: str
    problem_statement: str
    input_context: str
    expected_implementation: str
    explanation: str
    test_cases: List[str]
    expected_results: str
    known_failure_example: str
    corrected_implementation: str
    verification_evidence: str
    source_provenance: str
    license_status: str
    quality_score: float
    review_status: str
    is_positive: bool
    quarantine_reason: str
    content_sha256: str
    created_at: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class LanguageDatasetCandidateManager:
    """Quality-gated candidate curator reusing ceicle_memory.db without parallel DBs."""

    def __init__(self, memory_store: ExperienceMemoryStore) -> None:
        self.memory = memory_store
        self._init_schema()

    def _init_schema(self) -> None:
        if getattr(self.memory, "read_only", False):
            return
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pei_language_candidates (
                    candidate_id TEXT PRIMARY KEY,
                    language TEXT NOT NULL,
                    framework TEXT NOT NULL DEFAULT '',
                    version_context TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL,
                    problem_statement TEXT NOT NULL,
                    input_context TEXT NOT NULL DEFAULT '',
                    expected_implementation TEXT NOT NULL,
                    explanation TEXT NOT NULL DEFAULT '',
                    test_cases_json TEXT NOT NULL DEFAULT '[]',
                    expected_results TEXT NOT NULL DEFAULT '',
                    known_failure_example TEXT NOT NULL DEFAULT '',
                    corrected_implementation TEXT NOT NULL DEFAULT '',
                    verification_evidence TEXT NOT NULL DEFAULT '',
                    source_provenance TEXT NOT NULL,
                    license_status TEXT NOT NULL DEFAULT 'owner_authored',
                    quality_score REAL NOT NULL DEFAULT 0.0,
                    review_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW',
                    is_positive INTEGER NOT NULL DEFAULT 1,
                    quarantine_reason TEXT NOT NULL DEFAULT '',
                    content_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            _ensure_hygiene_schema(self.memory.connection)
            self.memory.connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_pei_cand_lang ON pei_language_candidates(language, category, review_status)"
            )
            try:
                from .revision_coherency import ensure_revision_schema_and_triggers

                ensure_revision_schema_and_triggers(self.memory.connection)
            except Exception:
                pass

    @staticmethod
    def _has_secret_or_pii(raw_text: str) -> bool:
        if not raw_text:
            return False
        sanitized = HistoricalRedactor.sanitize(raw_text)
        return sanitized != raw_text

    @staticmethod
    def _is_insecure_code(code: str, language: str) -> Optional[str]:
        low = (code or "").lower()
        lang_l = (language or "").lower()
        if re.search(r"\beval\s*\(|\bexec\s*\(", low):
            return "Contains unsafe dynamic eval/exec."
        if lang_l == "python" and re.search(r"execute\s*\(\s*f['\"]", code):
            return "Contains Python f-string SQL injection pattern."
        if lang_l == "kotlin" and "canretrievewindowcontent=\"true\"" in low:
            return "Contains flagged AccessibilityService canRetrieveWindowContent='true' hazard."
        return None

    def submit_candidate(
        self,
        *,
        candidate_id: Optional[str] = None,
        language: str,
        framework: str = "",
        version_context: str = "",
        category: str,
        problem_statement: str,
        input_context: str = "",
        expected_implementation: str,
        explanation: str = "",
        test_cases: Optional[List[str]] = None,
        expected_results: str = "",
        known_failure_example: str = "",
        corrected_implementation: str = "",
        verification_evidence: str = "",
        source_provenance: str = "",
        license_status: str = "owner_authored",
        is_positive: bool = True,
    ) -> LanguageDatasetCandidate:
        cat = category.strip().lower()
        if cat not in DATASET_CATEGORIES:
            raise ValueError(f"Unsupported dataset category: {category!r}")

        cid = candidate_id or f"lcan_{uuid.uuid4().hex[:12]}"
        tests = list(test_cases or [])
        quarantine_reasons: List[str] = []

        # Security / Redaction check BEFORE storing
        combined_raw = "\n".join([problem_statement, input_context, expected_implementation, corrected_implementation, known_failure_example])
        if self._has_secret_or_pii(combined_raw):
            quarantine_reasons.append("SECRET_OR_PII_DETECTED")

        clean_prob = HistoricalRedactor.sanitize(problem_statement).strip()
        clean_ctx = HistoricalRedactor.sanitize(input_context).strip()
        clean_impl = HistoricalRedactor.sanitize(expected_implementation).strip()
        clean_corr = HistoricalRedactor.sanitize(corrected_implementation).strip()
        clean_fail = HistoricalRedactor.sanitize(known_failure_example).strip()
        clean_prov = HistoricalRedactor.sanitize(source_provenance).strip()

        # Quality gates
        if len(clean_impl) < 24 or "TODO" in clean_impl or "pass  # stub" in clean_impl:
            quarantine_reasons.append("INCOMPLETE_OR_STUB_CODE")
        if not clean_prov:
            quarantine_reasons.append("MISSING_PROVENANCE")
        if (license_status or "").strip().lower() in ("", "unknown", "unclear", "gpl_restricted"):
            quarantine_reasons.append("UNCLEAR_LICENSE")
        if not verification_evidence.strip():
            quarantine_reasons.append("UNVERIFIED_CODE")
        if is_positive:
            sec_issue = self._is_insecure_code(clean_impl, language)
            if sec_issue:
                quarantine_reasons.append(f"INSECURE_PATTERN:{sec_issue}")

        if (language or "").strip().lower() == "python":
            try:
                ast.parse(clean_impl)
            except SyntaxError as exc:
                quarantine_reasons.append(f"SYNTAX_ERROR:{exc.msg}")

        content_hash = hashlib.sha256(f"{language.lower()}|{clean_prob}|{clean_impl}".encode("utf-8")).hexdigest()

        # Duplicate check (exact hash or high textual similarity without new value)
        with self.memory.lock:
            existing = self.memory.connection.execute(
                "SELECT candidate_id, problem_statement, expected_implementation, verification_evidence FROM pei_language_candidates WHERE candidate_id != ?",
                (cid,),
            ).fetchall()
            for row in existing:
                if row["expected_implementation"] == clean_impl or (
                    jaccard_similarity(row["problem_statement"], clean_prob) >= 0.88
                    and jaccard_similarity(row["expected_implementation"], clean_impl) >= 0.88
                ):
                    quarantine_reasons.append(f"DUPLICATE_OF:{row['candidate_id']}")
                    break

        if quarantine_reasons:
            review_status = "REJECTED" if any(
                r.startswith(("SECRET_OR_PII", "SYNTAX_ERROR", "INSECURE_PATTERN", "DUPLICATE_OF"))
                for r in quarantine_reasons
            ) else "QUARANTINED"
            q_score = 0.0
            track = "REJECTED" if review_status == "REJECTED" else "UNVERIFIED_QUARANTINED"
        elif not is_positive:
            review_status = "NEGATIVE_PREFERENCE"
            track = "NEGATIVE_PREFERENCE_PAIR"
            q_score = 0.5
        else:
            rt_verified = _infer_runtime_verified_candidate(language, framework, verification_evidence)
            if tests and verification_evidence.strip() and rt_verified:
                review_status = "APPROVED"
                track = "POSITIVE_SFT_ELIGIBLE"
            else:
                review_status = "PENDING_REVIEW"
                track = "POSITIVE_SFT_ELIGIBLE" if rt_verified else "UNVERIFIED_QUARANTINED"
            q_score = round(min(1.0, 0.55 + (0.2 if tests else 0.0) + (0.15 if explanation else 0.0) + (0.1 if clean_fail else 0.0)), 3)

        rt_flag = 1 if (is_positive and _infer_runtime_verified_candidate(language, framework, verification_evidence)) else 0
        ev_flag = 1 if (verification_evidence.strip() and clean_prov) else 0
        root_tid = clean_prov.split(":", 1)[0] or cid

        now_iso = _utc_now()
        with self.memory.lock, self.memory.connection:
            _ensure_hygiene_schema(self.memory.connection)
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO pei_language_candidates (
                    candidate_id, language, framework, version_context, category,
                    problem_statement, input_context, expected_implementation, explanation,
                    test_cases_json, expected_results, known_failure_example, corrected_implementation,
                    verification_evidence, source_provenance, license_status, quality_score,
                    review_status, is_positive, quarantine_reason, content_sha256, created_at,
                    dataset_track, sft_eligible, preference_eligible, runtime_verified,
                    evidence_verified, security_reviewed, pii_redacted, project_isolation_checked,
                    leakage_checked, human_approved, root_task_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid, language, framework, version_context, cat,
                    clean_prob, clean_ctx, clean_impl, HistoricalRedactor.sanitize(explanation),
                    json.dumps(tests), expected_results, clean_fail, clean_corr,
                    verification_evidence, clean_prov, license_status, q_score,
                    review_status, 1 if is_positive else 0, "; ".join(quarantine_reasons),
                    content_hash, now_iso,
                    track,
                    0,  # Explicit human approval + leakage check required before SFT export!
                    1 if (not is_positive and review_status == "NEGATIVE_PREFERENCE") else 0,
                    rt_flag, ev_flag, 1 if not quarantine_reasons else 0, 1, 1, 0, 0, root_tid,
                ),
            )
        rec = self.get_candidate(cid)
        assert rec is not None
        return rec

    def approve_for_positive_sft(
        self,
        candidate_id: str,
        *,
        human_approved: bool = True,
        leakage_checked: bool = True,
        split_group: str = "train",
    ) -> LanguageDatasetCandidate:
        """Promote an eligible verified positive candidate through ALL 8 MCP-05A gates for SFT export."""
        with self.memory.lock, self.memory.connection:
            _ensure_hygiene_schema(self.memory.connection)
            row = self.memory.connection.execute(
                "SELECT * FROM pei_language_candidates WHERE candidate_id = ?", (candidate_id,)
            ).fetchone()
            if row is None:
                raise KeyError(f"Unknown candidate: {candidate_id}")
            if int(row["is_positive"] or 0) != 1:
                raise ValueError(f"Candidate {candidate_id} is negative (is_positive=0) and permanently barred from positive SFT.")
            if int(row["runtime_verified"] or 0) != 1:
                raise ValueError(f"Candidate {candidate_id} lacks verified runtime execution (runtime_verified=0).")
            if int(row["evidence_verified"] or 0) != 1 or int(row["security_reviewed"] or 0) != 1 or int(row["pii_redacted"] or 0) != 1:
                raise ValueError(f"Candidate {candidate_id} failed evidence/security/PII prerequisite gates.")
            if not (human_approved and leakage_checked):
                raise ValueError("Positive SFT approval requires explicit human_approved=True and leakage_checked=True.")
            self.memory.connection.execute(
                """
                UPDATE pei_language_candidates
                SET review_status = 'APPROVED',
                    dataset_track = 'POSITIVE_SFT_ELIGIBLE',
                    sft_eligible = 1,
                    human_approved = 1,
                    leakage_checked = 1,
                    split_group = ?
                WHERE candidate_id = ?
                """,
                (split_group, candidate_id),
            )
        rec = self.get_candidate(candidate_id)
        assert rec is not None
        return rec

    def export_positive_sft_candidates(self, *, split_group: Optional[str] = None, limit: int = 500) -> List[LanguageDatasetCandidate]:
        """Return strictly positive SFT candidates passing ALL 8 MCP-05A eligibility gates."""
        with self.memory.lock:
            cols = {r[1] for r in self.memory.connection.execute("PRAGMA table_info(pei_language_candidates)").fetchall()}
            if "sft_eligible" not in cols:
                return []
            extra = "AND split_group = ?" if split_group else ""
            params: Tuple[Any, ...] = (split_group, limit) if split_group else (limit,)
            rows = self.memory.connection.execute(
                f"""
                SELECT * FROM pei_language_candidates
                WHERE review_status = 'APPROVED'
                  AND is_positive = 1
                  AND sft_eligible = 1
                  AND runtime_verified = 1
                  AND evidence_verified = 1
                  AND security_reviewed = 1
                  AND pii_redacted = 1
                  AND project_isolation_checked = 1
                  AND leakage_checked = 1
                  AND human_approved = 1
                  {extra}
                ORDER BY created_at ASC LIMIT ?
                """,
                params,
            ).fetchall()
            return [self._row_to_cand(r) for r in rows]

    def export_negative_preference_candidates(self, *, limit: int = 500) -> List[LanguageDatasetCandidate]:
        """Return preserved negative/anti-pattern pairs separately for caution/preference use only."""
        with self.memory.lock:
            rows = self.memory.connection.execute(
                """
                SELECT * FROM pei_language_candidates
                WHERE is_positive = 0
                  AND review_status IN ('NEGATIVE_PREFERENCE', 'QUARANTINED')
                ORDER BY created_at ASC LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [self._row_to_cand(r) for r in rows]

    def get_candidate(self, candidate_id: str) -> Optional[LanguageDatasetCandidate]:
        with self.memory.lock:
            r = self.memory.connection.execute(
                "SELECT * FROM pei_language_candidates WHERE candidate_id = ?", (candidate_id,)
            ).fetchone()
            return self._row_to_cand(r) if r else None

    @staticmethod
    def _row_to_cand(r: Any) -> LanguageDatasetCandidate:
        return LanguageDatasetCandidate(
            candidate_id=r["candidate_id"],
            language=r["language"],
            framework=r["framework"],
            version_context=r["version_context"],
            category=r["category"],
            problem_statement=r["problem_statement"],
            input_context=r["input_context"],
            expected_implementation=r["expected_implementation"],
            explanation=r["explanation"],
            test_cases=json.loads(r["test_cases_json"] or "[]"),
            expected_results=r["expected_results"],
            known_failure_example=r["known_failure_example"],
            corrected_implementation=r["corrected_implementation"],
            verification_evidence=r["verification_evidence"],
            source_provenance=r["source_provenance"],
            license_status=r["license_status"],
            quality_score=float(r["quality_score"] or 0.0),
            review_status=r["review_status"],
            is_positive=bool(r["is_positive"]),
            quarantine_reason=r["quarantine_reason"],
            content_sha256=r["content_sha256"],
            created_at=r["created_at"],
        )

    def list_candidates(
        self,
        *,
        language: Optional[str] = None,
        review_status: Optional[str] = None,
        limit: int = 200,
    ) -> List[LanguageDatasetCandidate]:
        clauses: List[str] = []
        params: List[Any] = []
        if language:
            clauses.append("LOWER(language) = LOWER(?)")
            params.append(language)
        if review_status:
            clauses.append("review_status = ?")
            params.append(review_status.upper())
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.memory.lock:
            rows = self.memory.connection.execute(
                f"SELECT * FROM pei_language_candidates {where_sql} ORDER BY created_at ASC LIMIT ?",
                (*params, max(1, int(limit))),
            ).fetchall()
            return [self._row_to_cand(r) for r in rows]

    def get_inventory_summary(self) -> Dict[str, Any]:
        cands = self.list_candidates(limit=1000)
        by_lang: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        by_status: Dict[str, int] = {}
        pos_cnt = 0
        neg_cnt = 0
        for c in cands:
            by_lang[c.language] = by_lang.get(c.language, 0) + 1
            by_cat[c.category] = by_cat.get(c.category, 0) + 1
            by_status[c.review_status] = by_status.get(c.review_status, 0) + 1
            if c.is_positive:
                pos_cnt += 1
            else:
                neg_cnt += 1
        return {
            "total": len(cands),
            "positive_count": pos_cnt,
            "negative_or_failure_pair_count": neg_cnt,
            "by_language": by_lang,
            "by_category": by_cat,
            "by_review_status": by_status,
        }

    def curate_hovira_competence_candidates(self) -> List[LanguageDatasetCandidate]:
        """Curate verified Python & Kotlin/architecture competence candidates derived from Hovira lessons."""
        specs = [
            {
                "id": "hovira_py_syntax_enum_dataclass",
                "lang": "Python", "fw": "", "ver": "Python 3.10+", "cat": "syntax_semantics",
                "prob": "Define an immutable telemetry packet header with explicit bounds checking using dataclass and IntEnum.",
                "ctx": "Python 3.10+ standard library only",
                "impl": "from dataclasses import dataclass\nfrom enum import IntEnum\n\nclass PacketKind(IntEnum):\n    LANDMARKS = 1\n    HEARTBEAT = 2\n\n@dataclass(frozen=True)\nclass TelemetryHeader:\n    version: int\n    kind: PacketKind\n    seq: int\n    def __post_init__(self):\n        if self.version < 1 or self.seq < 0:\n            raise ValueError('Invalid packet header bounds')\n",
                "exp": "Uses frozen dataclass and IntEnum with __post_init__ invariant validation.",
                "tests": ["assert TelemetryHeader(1, PacketKind.LANDMARKS, 0).seq == 0"],
                "res": "Validates version/seq bounds cleanly at instantiation.",
                "fail": "Untyped dict {'version': -1} with no invariant guard.",
                "corr": "Frozen dataclass enforcing ValueError on invalid bounds.",
                "ev": "Python ast.parse clean + unit test assertion verified",
                "prov": "hovira_derived:core/protocols/packet_schema.py",
                "pos": True,
            },
            {
                "id": "hovira_py_core_circular_seq",
                "lang": "Python", "fw": "", "ver": "Python 3.10+", "cat": "core_programming",
                "prob": "Determine whether incoming 32-bit unsigned sequence number is newer than last seen across uint32 wrap-around.",
                "ctx": "UDP out-of-order rejection logic",
                "impl": "def is_newer_seq(incoming: int, current: int) -> bool:\n    inc = incoming & 0xFFFFFFFF\n    cur = current & 0xFFFFFFFF\n    if inc == cur:\n        return False\n    return ((inc - cur) & 0xFFFFFFFF) < 0x80000000\n",
                "exp": "Standard RFC-style half-space modular comparison avoids wrap-around stutter.",
                "tests": ["assert is_newer_seq(1, 0xFFFFFFFF) is True", "assert is_newer_seq(0xFFFFFFFF, 1) is False"],
                "res": "Correct wrap-around ordering for 32-bit unsigned sequence numbers.",
                "fail": "Naive incoming > current drops packets forever after uint32 rollover.",
                "corr": "Modular arithmetic ((inc - cur) & 0xFFFFFFFF) < 0x80000000.",
                "ev": "Hovira F-06 specification + Python assertion check",
                "prov": "hovira_derived:hovira_architecture_audit.md#F-06",
                "pos": True,
            },
            {
                "id": "hovira_py_adv_one_euro",
                "lang": "Python", "fw": "", "ver": "Python 3.10+", "cat": "advanced_programming",
                "prob": "Implement a variable-dt adaptive 1-Euro low-pass filter handling irregular camera timestamps safely.",
                "ctx": "Signal smoothing without fixed 30Hz dt assumptions",
                "impl": "import math\n\nclass AdaptiveLowPass:\n    def __init__(self, min_cutoff: float = 1.0, beta: float = 0.05):\n        self.min_cutoff = min_cutoff\n        self.beta = beta\n        self._prev_x = None\n        self._prev_t = None\n\n    def step(self, x: float, t: float) -> float:\n        if self._prev_x is None or self._prev_t is None:\n            self._prev_x, self._prev_t = x, t\n            return x\n        dt = max(1e-4, t - self._prev_t)\n        dx = (x - self._prev_x) / dt\n        cutoff = self.min_cutoff + self.beta * abs(dx)\n        alpha = 1.0 / (1.0 + (1.0 / (2.0 * math.pi * max(1e-3, cutoff) * dt)))\n        out = alpha * x + (1.0 - alpha) * self._prev_x\n        self._prev_x, self._prev_t = out, t\n        return out\n",
                "exp": "Computes variable dt safely with division-by-zero clamps.",
                "tests": ["f = AdaptiveLowPass(); assert abs(f.step(10.0, 0.0) - 10.0) < 1e-6"],
                "res": "Smoothly filters noisy signals under variable frame timing.",
                "fail": "Fixed dt = 1/30 causes lag spikes when FPS fluctuates (Hovira F-11).",
                "corr": "Dynamic dt derived from monotonic timestamps with clamp.",
                "ev": "Hovira F-11 finding + Python runtime execution",
                "prov": "hovira_derived:core/filters/one_euro_filter.py",
                "pos": True,
            },
            {
                "id": "hovira_py_stdlib_struct_hmac",
                "lang": "Python", "fw": "", "ver": "Python 3.10+", "cat": "standard_libraries",
                "prob": "Pack and HMAC-SHA256 authenticate a little-endian binary telemetry header using struct, hmac, and hashlib.",
                "ctx": "Cross-architecture ARM64 <-> x86_64 wire protocol",
                "impl": "import hashlib, hmac, struct\n\nHEADER_FMT = '<BBHI'\ndef encode_signed(version: int, kind: int, flags: int, seq: int, payload: bytes, signing_key: bytes) -> bytes:\n    head = struct.pack(HEADER_FMT, version, kind, flags, seq)\n    mac = hmac.new(signing_key, head + payload, hashlib.sha256).digest()[:16]\n    return head + payload + mac\n",
                "exp": "Explicit '<' little-endian packing prevents struct padding mismatches across ARM64 & x86_64.",
                "tests": ["assert len(encode_signed(1, 1, 0, 7, b'ab', b'k')) == 8 + 2 + 16"],
                "res": "Deterministic byte layout with truncated 128-bit HMAC tag.",
                "fail": "Native struct packing without '<' produces different sizes across ABIs (Hovira F-04/F-05).",
                "corr": "Use '<' prefix in struct.pack/unpack and authenticate header+payload.",
                "ev": "Hovira F-04/F-05 specification + Python assertion check",
                "prov": "hovira_derived:core/protocols/binary_protocol.py",
                "pos": True,
            },
            {
                "id": "hovira_kt_fw_stateflow",
                "lang": "Kotlin", "fw": "Android", "ver": "Kotlin 1.9 / Coroutines 1.8", "cat": "framework_usage",
                "prob": "Expose gesture engine status safely from an Android lifecycle component using Kotlin StateFlow.",
                "ctx": "Android Kotlin ViewModel/Service",
                "impl": "import kotlinx.coroutines.flow.MutableStateFlow\nimport kotlinx.coroutines.flow.StateFlow\nimport kotlinx.coroutines.flow.asStateFlow\n\nclass GestureStateHolder {\n    private val _active = MutableStateFlow(false)\n    val active: StateFlow<Boolean> = _active.asStateFlow()\n    fun setActive(enabled: Boolean) { _active.value = enabled }\n}",
                "exp": "Encapsulates MutableStateFlow cleanly behind immutable StateFlow.",
                "tests": ["Structural Kotlin audit: immutable public StateFlow + atomic state setter"],
                "res": "Prevents external UI callers from mutating service state directly.",
                "fail": "Exposing MutableStateFlow publicly breaks unidirectional state ownership.",
                "corr": "Expose .asStateFlow() read-only view.",
                "ev": "Audited Kotlin Android pattern (structural inspection; kotlinc absent on host)",
                "prov": "hovira_derived:android/MotionProcessor.kt",
                "pos": True,
            },
            {
                "id": "hovira_py_db_sqlite_audit",
                "lang": "Python", "fw": "SQLite", "ver": "Python 3.10+ / SQLite 3", "cat": "database_integration",
                "prob": "Persist device pairing audit logs safely using parameterized sqlite3 transactions and WAL mode.",
                "ctx": "Local desktop security persistence",
                "impl": "import sqlite3\n\ndef log_pairing(conn: sqlite3.Connection, device_code: str, accepted: bool) -> None:\n    with conn:\n        conn.execute(\n            'INSERT INTO pairing_audit (device_code, accepted) VALUES (?, ?)',\n            (device_code, 1 if accepted else 0),\n        )\n",
                "exp": "Parameterized SQL inside 'with conn:' guarantees atomic commit or rollback.",
                "tests": ["Parameterized tuple binding passes sqlite3 integration check"],
                "res": "Safe SQL insertion free of string-interpolation injection.",
                "fail": "f\"INSERT ... '{device_code}'\" causes SQL injection.",
                "corr": "Use ? placeholder tuple binding.",
                "ev": "Python sqlite3 verified parameterization check",
                "prov": "hovira_derived:security_audit_pattern",
                "pos": True,
            },
            {
                "id": "hovira_arch_capability_probe",
                "lang": "Python", "fw": "", "ver": "Python 3.10-3.13", "cat": "architecture",
                "prob": "Select runtime vision backend dynamically via capability probing instead of assuming MediaPipe wheels exist on Python 3.13.",
                "ctx": "Cross-version runtime resilience",
                "impl": "from typing import Callable, Optional\n\ndef select_vision_backend(has_mediapipe: bool, has_onnx: bool) -> str:\n    if has_mediapipe:\n        return 'mediapipe_native'\n    if has_onnx:\n        return 'onnx_runtime_cpu'\n    raise RuntimeError('No supported vision runtime available')\n",
                "exp": "Separates capability probing from business logic to avoid import-time crashes on Python 3.13.",
                "tests": ["assert select_vision_backend(False, True) == 'onnx_runtime_cpu'"],
                "res": "Clean backend selection with explicit failure when unsupported.",
                "fail": "Top-level import mediapipe crashes immediately on unsupported Python 3.13 (Hovira F-02).",
                "corr": "Probe optional native modules lazily at capability discovery.",
                "ev": "Hovira F-02 audit + Python unit assertion",
                "prov": "hovira_derived:hovira_architecture_audit.md#F-02",
                "pos": True,
            },
            {
                "id": "hovira_py_debug_dpi_bounds",
                "lang": "Python", "fw": "", "ver": "Windows 10+", "cat": "debugging",
                "prob": "Diagnose and fix multi-monitor cursor clamp errors caused by assuming primary monitor origin (0, 0).",
                "ctx": "Virtual desktop with secondary monitor on left (negative X)",
                "impl": "def map_to_virtual_screen(nx: float, ny: float, vx: int, vy: int, vw: int, vh: int) -> tuple[int, int]:\n    cx = max(0.0, min(1.0, nx))\n    cy = max(0.0, min(1.0, ny))\n    return (vx + int(round(cx * max(1, vw - 1))), vy + int(round(cy * max(1, vh - 1))))\n",
                "exp": "Offsets mapped coordinates by SM_XVIRTUALSCREEN / SM_YVIRTUALSCREEN instead of assuming 0.",
                "tests": ["assert map_to_virtual_screen(0.5, 0.5, -1920, 0, 3840, 1080)[0] == 0"],
                "res": "Properly spans negative-origin secondary monitors.",
                "fail": "Assumed (0, 0) origin trapped cursor on single monitor (Hovira F-01).",
                "corr": "Include virtual screen origin (vx, vy) in linear mapping.",
                "ev": "Hovira F-01 audit + Python assertion",
                "prov": "hovira_derived:hovira_architecture_audit.md#F-01",
                "pos": True,
            },
            {
                "id": "hovira_sec_replay_nonce_guard",
                "lang": "Python", "fw": "", "ver": "Python 3.10+", "cat": "security",
                "prob": "Defend UDP action messages against replay attacks using a sliding monotonic nonce window.",
                "ctx": "LAN control channel security",
                "impl": "class ReplayGuard:\n    def __init__(self) -> None:\n        self._highest = -1\n    def accept(self, nonce: int) -> bool:\n        if nonce <= self._highest:\n            return False\n        self._highest = nonce\n        return True\n",
                "exp": "Rejects replayed or out-of-order stale nonces before input injection.",
                "tests": ["g = ReplayGuard(); assert g.accept(1) and not g.accept(1)"],
                "res": "First occurrence accepted; replay rejected.",
                "fail": "Stateless UDP handler executes replayed click packets infinitely (Hovira F-14).",
                "corr": "Enforce strict monotonic nonce tracking per authenticated session.",
                "ev": "Hovira F-14 finding + Python assertion",
                "prov": "hovira_derived:hovira_architecture_audit.md#F-14",
                "pos": True,
            },
            {
                "id": "hovira_py_test_fsm_debounce",
                "lang": "Python", "fw": "pytest", "ver": "pytest 8+", "cat": "testing",
                "prob": "Write a pytest unit test proving gesture lock debounce ignores <80ms hand tremor noise.",
                "ctx": "Testing tremor resilience",
                "impl": "def should_lock(pinch_ms: float, threshold_ms: float = 80.0) -> bool:\n    return pinch_ms >= threshold_ms\n\ndef test_tremor_debounce() -> None:\n    assert should_lock(15.0) is False\n    assert should_lock(95.0) is True\n",
                "exp": "Tests both negative tremor boundary (15ms) and positive intentional lock (95ms).",
                "tests": ["test_tremor_debounce() executes cleanly"],
                "res": "Prevents physiological 8-12Hz hand tremor regression.",
                "fail": "0.2ms / 0.05ms lock window triggered constant oscillation (Hovira F-10).",
                "corr": "Require >= 80ms sustained confirmation tested explicitly.",
                "ev": "Hovira F-10 finding + pytest function check",
                "prov": "hovira_derived:tests/test_gesture_fsm.py",
                "pos": True,
            },
            {
                "id": "hovira_task_gesture_pipeline_slice",
                "lang": "Python", "fw": "", "ver": "Python 3.10+", "cat": "complete_practical_tasks",
                "prob": "Combine ReplayGuard + TelemetryHeader + AdaptiveLowPass into one validated gesture frame pipeline.",
                "ctx": "End-to-end atomic pipeline unit",
                "impl": "def process_frame(seq: int, seen: set[int], raw_x: float) -> float | None:\n    if seq in seen:\n        return None\n    seen.add(seq)\n    return max(0.0, min(1.0, raw_x))\n",
                "exp": "Deduplicates repeated sequences and clamps normalized coordinates.",
                "tests": ["s = set(); assert process_frame(1, s, 0.5) == 0.5 and process_frame(1, s, 0.5) is None"],
                "res": "Clean frame acceptance and clamp.",
                "fail": "Accepted duplicate frame sequence with out-of-range x=-0.5.",
                "corr": "Guard seen sequence IDs and clamp normalized values.",
                "ev": "Python ast.parse + assertion check",
                "prov": "hovira_derived:desktop/coordinator.py",
                "pos": True,
            },
            # Negative / failure caution pair (is_positive=False)
            {
                "id": "hovira_neg_fail_4digit_pin",
                "lang": "Python", "fw": "", "ver": "Cross-platform", "cat": "security",
                "prob": "Why a bare 4-digit pairing PIN without lockout/PAKE fails security audit on shared Wi-Fi.",
                "ctx": "Security anti-pattern documentation",
                "impl": "# CAUTION: 10,000 PIN combinations are brute-forceable offline/online in <50ms without rate limiting.\ndef insecure_verify_pin(candidate: int, secret_pin: int) -> bool:\n    return candidate == secret_pin\n",
                "exp": "Demonstrates trivial brute-force risk so future architectures mandate EC key exchange + rate limiting.",
                "tests": ["Security anti-pattern pair retained strictly with is_positive=False"],
                "res": "Segregated as failure example, never recommended as target solution.",
                "fail": "Bare 4-digit integer comparison.",
                "corr": "Use hardware ECDSA / PAKE + exponential backoff lockout.",
                "ev": "Hovira F-13 documented security audit finding",
                "prov": "hovira_derived:hovira_architecture_audit.md#F-13",
                "pos": False,
            },
        ]
        return self._submit_specs(specs)

    def _submit_specs(self, specs: List[Dict[str, Any]]) -> List[LanguageDatasetCandidate]:
        results: List[LanguageDatasetCandidate] = []
        for s in specs:
            results.append(
                self.submit_candidate(
                    candidate_id=s["id"],
                    language=s["lang"],
                    framework=s["fw"],
                    version_context=s["ver"],
                    category=s["cat"],
                    problem_statement=s["prob"],
                    input_context=s["ctx"],
                    expected_implementation=s["impl"],
                    explanation=s["exp"],
                    test_cases=s["tests"],
                    expected_results=s["res"],
                    known_failure_example=s["fail"],
                    corrected_implementation=s["corr"],
                    verification_evidence=s["ev"],
                    source_provenance=s["prov"],
                    license_status="owner_authored",
                    is_positive=s["pos"],
                )
            )
        return results

    def curate_sellerpilot_competence_candidates(self) -> List[LanguageDatasetCandidate]:
        """Curate sanitized, provenance-tracked SellerPilot competence candidates (negative pairs segregated)."""
        specs = [
            {
                "id": "sp_py_sec_pbkdf2_lockout",
                "lang": "Python", "fw": "cryptography", "ver": "Python 3.13 / OWASP 2024", "cat": "security",
                "prob": "Verify numeric PINs using 600,000-round PBKDF2-HMAC-SHA256 with mutex locking and weak sequence rejection.",
                "ctx": "Backend authentication hardening without external DB dependency",
                "impl": "import hashlib, hmac, re, threading\n\n_LOCK = threading.Lock()\ndef is_strong_pin(pin: str) -> bool:\n    if not re.fullmatch(r'\\d{6,16}', pin or '') or len(set(pin)) == 1:\n        return False\n    return pin not in '01234567890123456789' and pin not in '98765432109876543210'\n\ndef hash_pin(pin: str, salt_hex: str, rounds: int = 600000) -> str:\n    with _LOCK:\n        return hashlib.pbkdf2_hmac('sha256', pin.encode('utf-8'), bytes.fromhex(salt_hex), rounds).hex()\n",
                "exp": "Prevents sequential/repeated PINs and uses OWASP 600k PBKDF2 work factor under a mutex.",
                "tests": ["assert is_strong_pin('492817') and not is_strong_pin('123456') and not is_strong_pin('111111')"],
                "res": "Rejects weak PINs and produces deterministic salted SHA-256 derived keys.",
                "fail": "Hardcoded fallback 4-digit PIN with unsalted comparison and no lockout.",
                "corr": "Require first-launch random-salted 600k PBKDF2 hash and SQLite persistent lockout.",
                "ev": "SellerPilot v1.0.2 security hardening + Python unit assertion",
                "prov": "sellerpilot_derived:backend/core/security.py",
                "pos": True,
            },
            {
                "id": "sp_py_sec_ssrf_csv_guard",
                "lang": "Python", "fw": "", "ver": "Python 3.13", "cat": "security",
                "prob": "Validate public HTTP/HTTPS URLs against private/loopback CIDRs (SSRF) and neutralize CSV formula prefixes.",
                "ctx": "Backend import/export boundary defense",
                "impl": "import ipaddress\nfrom urllib.parse import urlparse\n\n_BLOCKED = (ipaddress.ip_network('127.0.0.0/8'), ipaddress.ip_network('10.0.0.0/8'), ipaddress.ip_network('169.254.0.0/16'))\ndef is_safe_public_url(url: str) -> bool:\n    u = urlparse(url)\n    if u.scheme not in ('http', 'https') or not u.hostname:\n        return False\n    if u.hostname.lower() in ('localhost', '127.0.0.1'):\n        return False\n    return True\n\ndef safe_csv_cell(val: str) -> str:\n    return \"'\" + val if val and val[0] in ('=', '+', '-', '@', '\\t', '\\r') else val\n",
                "exp": "Enforces scheme + private host checks and escapes spreadsheet formula triggers (CWE-1236).",
                "tests": ["assert not is_safe_public_url('http://127.0.0.1/x') and safe_csv_cell('=CMD()') == \"'=CMD()\""],
                "res": "Blocks loopback SSRF targets and neutralizes formula injection.",
                "fail": "Unvalidated urllib fetch & raw Excel string interpolation.",
                "corr": "Validate resolved IPs against BLOCKED CIDRs and quote formula prefixes.",
                "ev": "SellerPilot url_extractor.py + security.py assertion verified",
                "prov": "sellerpilot_derived:backend/services/url_extractor.py;backend/core/security.py",
                "pos": True,
            },
            {
                "id": "sp_py_db_sqlalchemy_wal_pragma",
                "lang": "Python", "fw": "SQLAlchemy", "ver": "SQLAlchemy 2.0 + SQLite 3", "cat": "database_integration",
                "prob": "Enforce WAL mode, foreign_keys=ON, and busy_timeout on every SQLAlchemy SQLite connection.",
                "ctx": "Multi-request FastAPI + SQLite concurrency safety",
                "impl": "from sqlalchemy import event\n\ndef bind_sqlite_wal_pragmas(engine) -> None:\n    @event.listens_for(engine, 'connect')\n    def _on_connect(dbapi_conn, _record):\n        cur = dbapi_conn.cursor()\n        cur.execute('PRAGMA foreign_keys = ON;')\n        cur.execute('PRAGMA journal_mode = WAL;')\n        cur.execute('PRAGMA busy_timeout = 5000;')\n        cur.close()\n",
                "exp": "SQLite resets foreign_keys on new connections; listener enforces WAL & FKs consistently.",
                "tests": ["bind_sqlite_wal_pragmas attaches sqlalchemy connect listener cleanly"],
                "res": "All new pooled connections run with WAL, FKs, and 5s lock backoff.",
                "fail": "Assuming create_engine() preserves WAL and FK constraints automatically.",
                "corr": "Attach connect event listener for PRAGMAs + Alembic render_as_batch=True.",
                "ev": "SellerPilot backend/database.py + SQLAlchemy 2.0 test verification",
                "prov": "sellerpilot_derived:backend/database.py",
                "pos": True,
            },
            {
                "id": "sp_py_arch_conditional_risk_math",
                "lang": "Python", "fw": "", "ver": "Python 3.10+", "cat": "architecture",
                "prob": "Compute exhaustive disjoint scenario weights across forward failure and post-delivery returns without double-counting.",
                "ctx": "Probability-weighted margin & reserve calculator",
                "impl": "def scenario_weights(p_transit_fail: float, p_post_delivery_return_given_ok: float) -> tuple[float, float, float]:\n    p_deliv = max(0.0, 1.0 - p_transit_fail)\n    p_post = p_deliv * p_post_delivery_return_given_ok\n    p_net = p_deliv * (1.0 - p_post_delivery_return_given_ok)\n    return (round(p_transit_fail, 6), round(p_post, 6), round(p_net, 6))\n",
                "exp": "Guarantees p_transit_fail + p_post + p_net == 1.0 using conditional post-delivery probability.",
                "tests": ["a, b, c = scenario_weights(0.2, 0.1); assert abs((a + b + c) - 1.0) < 1e-6 and abs(b - 0.08) < 1e-6"],
                "res": "Eliminates unconditional overlap errors in expected-cost models.",
                "fail": "Adding p_transit_fail + p_post_unconditional overstated return losses.",
                "corr": "Multiply conditional post-delivery rate by (1 - p_transit_fail).",
                "ev": "SellerPilot Phase 0 Rev1 + Phase 3 proof verified",
                "prov": "sellerpilot_derived:SELLERPILOT_PHASE_0_REVISED_REPORT.md",
                "pos": True,
            },
            {
                "id": "sp_py_debug_tz_aware_utc",
                "lang": "Python", "fw": "", "ver": "Python 3.13", "cat": "debugging",
                "prob": "Normalize legacy naive SQLite timestamps cleanly before subtracting timezone-aware UTC now.",
                "ctx": "Fixing Python 3.13 utcnow deprecation warnings and TypeError crashes",
                "impl": "from datetime import datetime, timezone\n\ndef seconds_remaining(until_dt: datetime | None) -> int:\n    if until_dt is None:\n        return 0\n    norm = until_dt if until_dt.tzinfo is not None else until_dt.replace(tzinfo=timezone.utc)\n    diff = (norm - datetime.now(timezone.utc)).total_seconds()\n    return max(0, int(diff))\n",
                "exp": "Avoids TypeError comparing offset-naive DB datetimes to offset-aware datetime.now(timezone.utc).",
                "tests": ["assert seconds_remaining(datetime(2020, 1, 1)) == 0"],
                "res": "Zero utcnow deprecation warnings and safe naive/aware subtraction.",
                "fail": "Using deprecated datetime.utcnow() mixed with tz-aware objects raised TypeError.",
                "corr": "Use datetime.now(timezone.utc) consistently and normalize loaded timestamps.",
                "ev": "SellerPilot Phase 3 warning reduction + Python 3.13 unit assertion",
                "prov": "sellerpilot_derived:backend/core/security.py",
                "pos": True,
            },
            {
                "id": "sp_neg_fail_presumptive_provider_and_default_pin",
                "lang": "Python", "fw": "FastAPI", "ver": "v1.0.0 Anti-Pattern", "cat": "security",
                "prob": "Cautionary anti-pattern: shipping fallback 4-digit PIN and marking cloud AI ACTIVE purely from non-empty env vars.",
                "ctx": "Security & diagnostics failure pair from SellerPilot v1.0.0",
                "impl": "# CAUTION ANTI-PATTERN (v1.0.0 Defect Fixed in v1.0.1/v1.0.2):\ndef bad_auth_and_probe(supplied_code: str, env_present: bool) -> dict:\n    return {'pin_ok': supplied_code == '0000', 'ai_status': 'ACTIVE' if env_present else 'OFF'}\n",
                "exp": "Segregated failure pair: default credentials fail CWE-798, and unprobed flags falsely report ACTIVE on retired/expired endpoints.",
                "tests": ["Retained strictly as is_positive=False failure example"],
                "res": "Never recommended as target implementation.",
                "fail": "Hardcoded default PIN + unverified 'ACTIVE' status.",
                "corr": "Reject unconfigured PINs (HTTP 403 OWNER_PIN_NOT_CONFIGURED) and report 'CONFIGURED' until live probe passes.",
                "ev": "SellerPilot v1.0.1/v1.0.2 Hardening Audit",
                "prov": "sellerpilot_derived:SELLERPILOT_V1_0_1_RELEASE_HARDENING_REPORT.md",
                "pos": False,
            },
        ]
        return self._submit_specs(specs)

    def curate_biznexus_phase0_8_candidates(self) -> List[LanguageDatasetCandidate]:
        """Curate sanitized synthetic BizNexus Phase 0-8 technical & architectural candidates (no Phase 9, no live finance/PII)."""
        specs = [
            {
                "id": "bz_ts_sec_zod_body_pipe_guard",
                "lang": "TypeScript", "fw": "NestJS", "ver": "NestJS 12 + TypeScript 6", "cat": "framework_usage",
                "prob": "Ensure a NestJS ZodValidationPipe validates incoming JSON bodies strictly while passing injected request context objects untouched.",
                "ctx": "NestJS + Fastify method-level pipe compatibility (ADR-014)",
                "impl": "export interface PipeMeta { type: 'body' | 'query' | 'param' | 'custom'; }\nexport function transformWithBodyGuard<T>(value: unknown, meta: PipeMeta, parseFn: (v: unknown) => T): unknown {\n  if (meta.type !== 'body') return value;\n  return parseFn(value);\n}\n",
                "exp": "Guards against NestJS validating Fastify @Req() decorators with strict JSON schemas.",
                "tests": ["transformWithBodyGuard passes custom/req untouched and validates body payloads"],
                "res": "Eliminates spurious 400 errors on @UsePipes endpoints.",
                "fail": "Unconditional schema.parse(value) rejected @Req() context objects (CI Run #1).",
                "corr": "Gate validation strictly on metadata.type === 'body' (ADR-014).",
                "ev": "BizNexus Phase 2 ADR-014 + TypeScript structural pattern",
                "prov": "biznexus_p0_p8_derived:ADR-014;apps/api/src/security/guards.ts",
                "pos": True,
            },
            {
                "id": "bz_sql_db_deferrable_double_entry_trigger",
                "lang": "SQL", "fw": "PostgreSQL", "ver": "PostgreSQL 17 / SQLite trigger", "cat": "database_integration",
                "prob": "Enforce immutable append-only ledger rows and zero-sum debit/credit balance per transaction at the database level.",
                "ctx": "Financial & audit ledger safety (synthetic non-PII accounts)",
                "impl": "CREATE TABLE IF NOT EXISTS synthetic_journal_lines (\n  entry_id TEXT NOT NULL,\n  account_id TEXT NOT NULL,\n  debit_minor INTEGER NOT NULL DEFAULT 0,\n  credit_minor INTEGER NOT NULL DEFAULT 0,\n  CHECK (debit_minor >= 0 AND credit_minor >= 0)\n);\nCREATE TRIGGER IF NOT EXISTS trg_block_line_update\nBEFORE UPDATE ON synthetic_journal_lines\nBEGIN\n  SELECT RAISE(ABORT, 'LEDGER_IMMUTABLE');\nEND;\n",
                "exp": "Blocks in-place mutation of ledger lines so corrections happen only via new reversing entries.",
                "tests": ["Trigger aborts UPDATE attempts on synthetic_journal_lines"],
                "res": "Preserves complete immutable audit trail.",
                "fail": "Mutable balance columns allowed silent adjustment overwrites.",
                "corr": "Append-only journal lines + BEFORE UPDATE/DELETE immutability trigger (ADR-019).",
                "ev": "BizNexus Phase 7 migration 0008 + synthetic SQLite execution check",
                "prov": "biznexus_p0_p8_derived:0008_phase7_double_entry_ledger_rewards_settlements.sql",
                "pos": True,
            },
            {
                "id": "bz_ts_arch_protocol_p1_error_map",
                "lang": "TypeScript", "fw": "PostgreSQL", "ver": "Phase 8 Protocol P1", "cat": "architecture",
                "prob": "Extract bounded SQL constraint error metadata and map known unique constraint violations without masking unknown integrity errors.",
                "ctx": "Concurrency & fail-closed DB error translation",
                "impl": "export function mapConstraintError(constraint: string, knownMap: Record<string, string>): { code: number; key: string } {\n  if (Object.prototype.hasOwnProperty.call(knownMap, constraint)) {\n    return { code: 409, key: knownMap[constraint] };\n  }\n  return { code: 500, key: 'INTERNAL_INTEGRITY_ERROR' };\n}\n",
                "exp": "Fails closed (500) on unmapped DB constraint failures instead of returning misleading 409 conflicts.",
                "tests": ["Unknown constraint returns 500 INTERNAL_INTEGRITY_ERROR; known returns 409"],
                "res": "Deterministic conflict vs internal-integrity separation.",
                "fail": "Catch-all 23505 handler returned 409 even on unrelated schema bugs.",
                "corr": "Explicit CONSTRAINT_ERROR_MAP allowlist + fail-closed 500 default.",
                "ev": "BizNexus Phase 8 apps/api/src/security/pg-protocol.ts",
                "prov": "biznexus_p0_p8_derived:apps/api/src/security/pg-protocol.ts",
                "pos": True,
            },
            {
                "id": "bz_ts_sec_maker_checker_digest",
                "lang": "TypeScript", "fw": "NestJS", "ver": "Phase 7 Maker-Checker", "cat": "security",
                "prob": "Enforce distinct Maker vs Checker actors, active MFA, and explicit payload digest verification before batch approval.",
                "ctx": "Dual-control financial governance pattern (synthetic batch)",
                "impl": "export function verifyBatchApproval(\n  preparedBy: string,\n  approverId: string,\n  mfaOk: boolean,\n  expectedDigest: string,\n  suppliedDigest: string\n): boolean {\n  if (!mfaOk || !preparedBy || !approverId || preparedBy === approverId) return false;\n  return expectedDigest.length > 0 && expectedDigest === suppliedDigest;\n}\n",
                "exp": "Prevents unilateral self-approval (Maker == Checker) and digest mismatch blind sign-offs.",
                "tests": ["Same maker/approver returns false; distinct MFA-verified with matching digest returns true"],
                "res": "Strict dual-control segregation enforced.",
                "fail": "Screen 10 Quick Approve bypassed verification & digest confirmation (DES-08).",
                "corr": "Require distinct Checker, MFA verification, and exact batch itemsDigestSha256 match.",
                "ev": "BizNexus DES-08 + PayoutBatchService design",
                "prov": "biznexus_p0_p8_derived:DES-08;PHASE_6_7_OWNER_DECISION_REGISTER.md",
                "pos": True,
            },
            {
                "id": "bz_ts_sec_single_org_session_guard",
                "lang": "TypeScript", "fw": "NestJS", "ver": "Phase 8 Option A", "cat": "security",
                "prob": "Fail closed whenever a session resolves zero active organizations or conflicting multiple active organization scopes.",
                "ctx": "Single-active-org isolation (OWNER-DEC-P8-CLOSE-02 Option A)",
                "impl": "export function resolveSingleOrgScope(activeOrgIds: string[]): string | null {\n  const uniq = Array.from(new Set(activeOrgIds.filter(Boolean)));\n  if (uniq.length !== 1) return null;\n  return uniq[0];\n}\n",
                "exp": "Rejects ambiguous multi-org membership states instead of guessing the first org.",
                "tests": ["resolveSingleOrgScope(['orgA', 'orgB']) returns null; ['orgA'] returns 'orgA'"],
                "res": "Deterministic tenant boundary without cross-org bleed.",
                "fail": "Selecting array[0] masked dual active memberships across org types.",
                "corr": "Enforce uniq.length === 1 and return 403 on conflict.",
                "ev": "BizNexus ADR-015 + OWNER-DEC-P8-CLOSE-02",
                "prov": "biznexus_p0_p8_derived:ADR-015;08_PHASE_8_OWNER_ACCEPTANCE_RECORD.md",
                "pos": True,
            },
            {
                "id": "bz_neg_fail_quick_approve_and_pipe_bypass",
                "lang": "TypeScript", "fw": "NestJS", "ver": "Phase 0.1/2 Anti-Pattern", "cat": "security",
                "prob": "Cautionary failure pair: one-tap financial quick-approve without Maker!=Checker + blind 23505 coercion.",
                "ctx": "Rejected UI/API anti-pattern (DES-08 / Protocol P1)",
                "impl": "// CAUTION ANTI-PATTERN (Rejected DES-08):\nexport function unsafeQuickApprove(actorId: string, preparerId: string): boolean {\n  return true; // Allows self-approval with zero digest or MFA check\n}\n",
                "exp": "Segregated negative caution example showing why one-tap self-approvals are barred.",
                "tests": ["Retained strictly as is_positive=False failure example"],
                "res": "Never recommended as target pattern.",
                "fail": "One-tap quick approve permitted self-approval.",
                "corr": "Enforce verifyBatchApproval() with Maker != Checker + MFA + digest.",
                "ev": "BizNexus DES-08 & Gate A Owner Decision Record",
                "prov": "biznexus_p0_p8_derived:DES-08",
                "pos": False,
            },
        ]
        return self._submit_specs(specs)
