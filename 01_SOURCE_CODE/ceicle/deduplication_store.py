"""
DEVFORGE Phase K5 — Persistent Cross-Cycle Deduplication & Lineage Store

Replaces RAM-only single-run deduplication with persistent SQLite indexes
inside `ceicle_memory.db` for:
  - Task identity & prompt/constraint fingerprints
  - Candidate response hashes, normalized code hashes & Python AST signatures
  - Rejection history
  - Stage 1 (pre-generation), Stage 2 (post-generation), Stage 3 (post-validation) gates
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import re
from typing import Any, Dict, List, Optional, Set
import uuid

from .experience_memory import ExperienceMemoryStore


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_prompt(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def normalize_code(text: str) -> str:
    lines = []
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue
        if stripped:
            lines.append(re.sub(r"\s+", " ", stripped))
    return "\n".join(lines)


def sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def compute_ast_signature(code: str, language: str = "Python") -> Optional[str]:
    if (language or "").strip().lower() != "python":
        return None
    try:
        tree = ast.parse(code or "")
    except Exception:
        return None

    class _VarNormalizer(ast.NodeTransformer):
        def __init__(self) -> None:
            self._map: Dict[str, str] = {}

        def visit_Name(self, node: ast.Name) -> ast.AST:
            if node.id not in self._map:
                self._map[node.id] = f"v{len(self._map)}"
            return ast.copy_location(ast.Name(id=self._map[node.id], ctx=node.ctx), node)

        def visit_arg(self, node: ast.arg) -> ast.AST:
            if node.arg not in self._map:
                self._map[node.arg] = f"a{len(self._map)}"
            return ast.copy_location(ast.arg(arg=self._map[node.arg], annotation=None), node)

    norm_tree = _VarNormalizer().visit(tree)
    return sha256_text(ast.dump(norm_tree, include_attributes=False))


def _three_grams(text: str) -> Set[str]:
    tokens = re.findall(r"[A-Za-z0-9_]+", (text or "").lower())
    if len(tokens) < 3:
        return set(tokens)
    return {" ".join(tokens[i : i + 3]) for i in range(len(tokens) - 2)}


def jaccard_similarity(a: str, b: str) -> float:
    sa, sb = _three_grams(a), _three_grams(b)
    if not sa or not sb:
        return 1.0 if (a.strip() == b.strip() and a.strip()) else 0.0
    return len(sa & sb) / float(len(sa | sb))


@dataclass(frozen=True)
class DeduplicationDecision:
    allowed: bool
    stage: str
    decision_type: str  # UNIQUE | EXACT_DUPLICATE | PARAPHRASED_DUPLICATE | NEW_CONSTRAINTS_ACCEPTED | MEANINGFUL_IMPROVEMENT | PERMANENTLY_REJECTED
    reason: str
    matched_id: Optional[str] = None
    similarity_score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class PersistentDeduplicationStore:
    """SQLite-backed cross-cycle deduplication and rejection history store."""

    def __init__(
        self,
        memory_store: ExperienceMemoryStore,
        *,
        prompt_similarity_threshold: float = 0.85,
        response_similarity_threshold: float = 0.88,
    ) -> None:
        self.memory = memory_store
        self.prompt_similarity_threshold = float(prompt_similarity_threshold)
        self.response_similarity_threshold = float(response_similarity_threshold)
        self._init_schema()

    def _init_schema(self) -> None:
        with self.memory.lock, self.memory.connection:
            conn = self.memory.connection
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dedup_task_index (
                    root_task_id TEXT PRIMARY KEY,
                    normalized_prompt TEXT NOT NULL,
                    prompt_fingerprint TEXT NOT NULL,
                    task_category TEXT NOT NULL DEFAULT '',
                    constraint_fingerprint TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_dedup_prompt_fp ON dedup_task_index(prompt_fingerprint)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dedup_candidate_index (
                    candidate_id TEXT PRIMARY KEY,
                    root_task_id TEXT NOT NULL,
                    experience_id TEXT NOT NULL,
                    response_text TEXT NOT NULL,
                    response_hash TEXT NOT NULL,
                    normalized_code_hash TEXT NOT NULL,
                    ast_signature TEXT,
                    language TEXT NOT NULL DEFAULT 'Python',
                    candidate_version INTEGER NOT NULL DEFAULT 1,
                    approval_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW',
                    dataset_version TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_dedup_cand_hashes ON dedup_candidate_index(response_hash, normalized_code_hash)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dedup_rejection_history (
                    rejection_id TEXT PRIMARY KEY,
                    rejected_candidate_id TEXT NOT NULL,
                    rejection_reason TEXT NOT NULL,
                    task_fingerprint TEXT NOT NULL,
                    rejection_timestamp TEXT NOT NULL,
                    evidence_notes TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS dedup_decisions_log (
                    decision_id TEXT PRIMARY KEY,
                    stage TEXT NOT NULL,
                    allowed INTEGER NOT NULL,
                    decision_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    matched_id TEXT,
                    similarity_score REAL NOT NULL DEFAULT 0.0,
                    created_at TEXT NOT NULL
                )
                """
            )

    def _log_decision(self, dec: DeduplicationDecision) -> DeduplicationDecision:
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT INTO dedup_decisions_log (
                    decision_id, stage, allowed, decision_type, reason, matched_id, similarity_score, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"ddec_{uuid.uuid4().hex[:12]}",
                    dec.stage,
                    1 if dec.allowed else 0,
                    dec.decision_type,
                    dec.reason,
                    dec.matched_id,
                    dec.similarity_score,
                    _utc_now_iso(),
                ),
            )
        return dec

    def check_pre_generation_gate(
        self,
        *,
        root_task_id: str,
        prompt: str,
        task_category: str = "",
        constraint_fingerprint: str = "",
        has_new_evidence: bool = False,
    ) -> DeduplicationDecision:
        """Stage 1: Check exact task duplicates, normalized prompts, and rejection history."""
        norm_p = normalize_prompt(prompt)
        prompt_fp = sha256_text(norm_p)
        c_fp = sha256_text(normalize_prompt(constraint_fingerprint)) if constraint_fingerprint else ""

        with self.memory.lock:
            conn = self.memory.connection
            rej = conn.execute(
                "SELECT * FROM dedup_rejection_history WHERE task_fingerprint = ? ORDER BY rejection_timestamp DESC LIMIT 1",
                (prompt_fp,),
            ).fetchone()
            if rej is not None and not c_fp and not has_new_evidence:
                return self._log_decision(
                    DeduplicationDecision(
                        allowed=False,
                        stage="PRE_GENERATION",
                        decision_type="PERMANENTLY_REJECTED",
                        reason=f"Task matches prior rejection ({rej['rejection_reason']}) with no new constraints/evidence.",
                        matched_id=rej["rejected_candidate_id"],
                        similarity_score=1.0,
                    )
                )

            exact = conn.execute(
                "SELECT * FROM dedup_task_index WHERE root_task_id = ? OR prompt_fingerprint = ? LIMIT 1",
                (root_task_id, prompt_fp),
            ).fetchone()
            if exact is not None:
                if c_fp and c_fp != exact["constraint_fingerprint"]:
                    return self._log_decision(
                        DeduplicationDecision(
                            allowed=True,
                            stage="PRE_GENERATION",
                            decision_type="NEW_CONSTRAINTS_ACCEPTED",
                            reason="Task prompt matches prior task but supplies new constraints.",
                            matched_id=exact["root_task_id"],
                            similarity_score=1.0,
                        )
                    )
                if has_new_evidence:
                    return self._log_decision(
                        DeduplicationDecision(
                            allowed=True,
                            stage="PRE_GENERATION",
                            decision_type="NEW_CONSTRAINTS_ACCEPTED",
                            reason="Task supplies new verification evidence.",
                            matched_id=exact["root_task_id"],
                            similarity_score=1.0,
                        )
                    )
                return self._log_decision(
                    DeduplicationDecision(
                        allowed=False,
                        stage="PRE_GENERATION",
                        decision_type="EXACT_DUPLICATE",
                        reason="Exact task ID or normalized prompt already indexed.",
                        matched_id=exact["root_task_id"],
                        similarity_score=1.0,
                    )
                )

            rows = conn.execute("SELECT root_task_id, normalized_prompt, constraint_fingerprint FROM dedup_task_index LIMIT 250").fetchall()
            for r in rows:
                sim = jaccard_similarity(norm_p, r["normalized_prompt"])
                if sim >= self.prompt_similarity_threshold:
                    if c_fp and c_fp != r["constraint_fingerprint"]:
                        return self._log_decision(
                            DeduplicationDecision(
                                allowed=True,
                                stage="PRE_GENERATION",
                                decision_type="NEW_CONSTRAINTS_ACCEPTED",
                                reason=f"Paraphrased task (sim={sim:.2f}) accepted due to new constraint fingerprint.",
                                matched_id=r["root_task_id"],
                                similarity_score=round(sim, 4),
                            )
                        )
                    return self._log_decision(
                        DeduplicationDecision(
                            allowed=False,
                            stage="PRE_GENERATION",
                            decision_type="PARAPHRASED_DUPLICATE",
                            reason=f"Prompt is a paraphrased duplicate (3-gram Jaccard={sim:.2f}).",
                            matched_id=r["root_task_id"],
                            similarity_score=round(sim, 4),
                        )
                    )

        return self._log_decision(
            DeduplicationDecision(
                allowed=True,
                stage="PRE_GENERATION",
                decision_type="UNIQUE",
                reason="Task passed pre-generation deduplication gate.",
            )
        )

    def register_task(
        self,
        *,
        root_task_id: str,
        prompt: str,
        task_category: str = "",
        constraint_fingerprint: str = "",
    ) -> None:
        norm_p = normalize_prompt(prompt)
        prompt_fp = sha256_text(norm_p)
        c_fp = sha256_text(normalize_prompt(constraint_fingerprint)) if constraint_fingerprint else ""
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO dedup_task_index (
                    root_task_id, normalized_prompt, prompt_fingerprint,
                    task_category, constraint_fingerprint, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (root_task_id, norm_p, prompt_fp, task_category, c_fp, _utc_now_iso()),
            )

    def check_post_generation_gate(
        self,
        *,
        response_text: str,
        language: str = "Python",
        root_task_id: str = "",
        is_meaningful_improvement: bool = False,
    ) -> DeduplicationDecision:
        """Stage 2: Check exact response hash, normalized code hash, AST signature & 3-gram Jaccard."""
        resp_hash = sha256_text(response_text)
        norm_code = normalize_code(response_text)
        norm_hash = sha256_text(norm_code)
        ast_sig = compute_ast_signature(response_text, language=language)

        with self.memory.lock:
            conn = self.memory.connection
            exact = conn.execute(
                "SELECT candidate_id FROM dedup_candidate_index WHERE response_hash = ? OR normalized_code_hash = ? LIMIT 1",
                (resp_hash, norm_hash),
            ).fetchone()
            if exact is not None:
                return self._log_decision(
                    DeduplicationDecision(
                        allowed=False,
                        stage="POST_GENERATION",
                        decision_type="EXACT_DUPLICATE",
                        reason="Candidate matches existing exact or normalized code hash.",
                        matched_id=exact["candidate_id"],
                        similarity_score=1.0,
                    )
                )

            if ast_sig:
                ast_hit = conn.execute(
                    "SELECT candidate_id, language FROM dedup_candidate_index WHERE ast_signature = ? AND LOWER(language) = LOWER(?) LIMIT 1",
                    (ast_sig, language),
                ).fetchone()
                if ast_hit is not None:
                    return self._log_decision(
                        DeduplicationDecision(
                            allowed=False,
                            stage="POST_GENERATION",
                            decision_type="EXACT_DUPLICATE",
                            reason="Candidate has identical normalized Python AST structure.",
                            matched_id=ast_hit["candidate_id"],
                            similarity_score=1.0,
                        )
                    )

            rows = conn.execute(
                "SELECT candidate_id, response_text, language FROM dedup_candidate_index ORDER BY created_at DESC LIMIT 200"
            ).fetchall()
            for r in rows:
                if str(r["language"]).lower() != (language or "").lower():
                    continue
                sim = jaccard_similarity(norm_code, normalize_code(r["response_text"]))
                if sim >= self.response_similarity_threshold:
                    if is_meaningful_improvement:
                        return self._log_decision(
                            DeduplicationDecision(
                                allowed=True,
                                stage="POST_GENERATION",
                                decision_type="MEANINGFUL_IMPROVEMENT",
                                reason=f"Accepted as meaningful improvement over {r['candidate_id']} (sim={sim:.2f}).",
                                matched_id=r["candidate_id"],
                                similarity_score=round(sim, 4),
                            )
                        )
                    return self._log_decision(
                        DeduplicationDecision(
                            allowed=False,
                            stage="POST_GENERATION",
                            decision_type="PARAPHRASED_DUPLICATE",
                            reason=f"Candidate exceeds response Jaccard threshold ({sim:.2f} >= {self.response_similarity_threshold:.2f}).",
                            matched_id=r["candidate_id"],
                            similarity_score=round(sim, 4),
                        )
                    )

        return self._log_decision(
            DeduplicationDecision(
                allowed=True,
                stage="POST_GENERATION",
                decision_type="UNIQUE",
                reason="Candidate passed post-generation deduplication gate.",
            )
        )

    def check_post_validation_gate(self, *, candidate_id: str, response_text: str) -> DeduplicationDecision:
        """Stage 3: Ensure candidate is not duplicating an already APPROVED or exported training record."""
        norm_hash = sha256_text(normalize_code(response_text))
        with self.memory.lock:
            hit = self.memory.connection.execute(
                """
                SELECT candidate_id FROM dedup_candidate_index
                WHERE candidate_id != ? AND normalized_code_hash = ? AND approval_status = 'APPROVED'
                LIMIT 1
                """,
                (candidate_id, norm_hash),
            ).fetchone()
            if hit is not None:
                return self._log_decision(
                    DeduplicationDecision(
                        allowed=False,
                        stage="POST_VALIDATION",
                        decision_type="EXACT_DUPLICATE",
                        reason="Normalized code already exists in APPROVED dataset lineage.",
                        matched_id=hit["candidate_id"],
                        similarity_score=1.0,
                    )
                )
        return self._log_decision(
            DeduplicationDecision(
                allowed=True,
                stage="POST_VALIDATION",
                decision_type="UNIQUE",
                reason="Candidate passed post-validation export gate.",
            )
        )

    def register_candidate(
        self,
        *,
        candidate_id: str,
        root_task_id: str,
        experience_id: str,
        response_text: str,
        language: str = "Python",
        candidate_version: int = 1,
        approval_status: str = "PENDING_REVIEW",
    ) -> None:
        resp_hash = sha256_text(response_text)
        norm_hash = sha256_text(normalize_code(response_text))
        ast_sig = compute_ast_signature(response_text, language=language)
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO dedup_candidate_index (
                    candidate_id, root_task_id, experience_id, response_text,
                    response_hash, normalized_code_hash, ast_signature, language,
                    candidate_version, approval_status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    candidate_id,
                    root_task_id,
                    experience_id,
                    response_text,
                    resp_hash,
                    norm_hash,
                    ast_sig,
                    language,
                    int(candidate_version),
                    approval_status,
                    _utc_now_iso(),
                ),
            )

    def update_candidate_approval(
        self, candidate_id: str, *, approval_status: str, dataset_version: Optional[str] = None
    ) -> None:
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                UPDATE dedup_candidate_index
                SET approval_status = ?, dataset_version = COALESCE(?, dataset_version)
                WHERE candidate_id = ?
                """,
                (approval_status, dataset_version, candidate_id),
            )

    def record_rejection(
        self,
        *,
        rejected_candidate_id: str,
        rejection_reason: str,
        prompt: str,
        evidence_notes: str = "",
    ) -> None:
        task_fp = sha256_text(normalize_prompt(prompt))
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT INTO dedup_rejection_history (
                    rejection_id, rejected_candidate_id, rejection_reason,
                    task_fingerprint, rejection_timestamp, evidence_notes
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    f"rej_{uuid.uuid4().hex[:12]}",
                    rejected_candidate_id,
                    rejection_reason,
                    task_fp,
                    _utc_now_iso(),
                    evidence_notes,
                ),
            )

    def get_stats(self) -> Dict[str, Any]:
        with self.memory.lock:
            conn = self.memory.connection
            tasks_blocked = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM dedup_decisions_log WHERE stage = 'PRE_GENERATION' AND allowed = 0"
                ).fetchone()["c"]
                or 0
            )
            cands_blocked = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM dedup_decisions_log WHERE stage != 'PRE_GENERATION' AND allowed = 0"
                ).fetchone()["c"]
                or 0
            )
            variations_accepted = int(
                conn.execute(
                    "SELECT COUNT(*) AS c FROM dedup_decisions_log WHERE decision_type IN ('NEW_CONSTRAINTS_ACCEPTED', 'MEANINGFUL_IMPROVEMENT')"
                ).fetchone()["c"]
                or 0
            )
            rejections = int(
                conn.execute("SELECT COUNT(*) AS c FROM dedup_rejection_history").fetchone()["c"] or 0
            )
            return {
                "tasks_indexed": int(conn.execute("SELECT COUNT(*) AS c FROM dedup_task_index").fetchone()["c"] or 0),
                "candidates_indexed": int(conn.execute("SELECT COUNT(*) AS c FROM dedup_candidate_index").fetchone()["c"] or 0),
                "duplicate_tasks_blocked": tasks_blocked,
                "duplicate_candidates_blocked": cands_blocked,
                "variations_accepted": variations_accepted,
                "rejection_history_count": rejections,
            }
