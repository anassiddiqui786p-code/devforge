"""
DEVFORGE MCP-06 Stage 3 — Isolated Layer-C Curation Staging, Anonymization & Owner Approval

Implements Option 1 from MCP_06_OWNER_CURATION_STAGE_2_ARCHITECTURE.md:
  - Isolated SQLite staging store (`~/.devforge_admin/curation_staging.db`)
  - Strictly read-only inspection (`?mode=ro`) of personal Layer B (`ceicle_memory.db`)
  - Fail-closed sensitive data scanning (EventRedactor + secret/home-path regexes)
  - Immutable review states starting at PENDING_OWNER_REVIEW (`CURATED_CANDIDATE — NOT OWNER APPROVED`)
  - Exact content-hash binding, automatic approval invalidation on edit, duplicate rejection,
    explicit owner-context guard (never background-agent auto-approved), revocation & audit trail
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import threading
import uuid
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from redactor import EventRedactor

from .official_knowledge_store import (
    OfficialExportApprovalError,
    OfficialExportSecurityError,
    OwnerApprovalManifest,
    RecordApprovalEntry,
    compute_layer_c_content_hash,
)


CURATION_LABEL = "CURATED_CANDIDATE — NOT OWNER APPROVED"
APPROVED_LABEL = "OWNER_APPROVED_FOR_OFFICIAL_CURATION"
TRANSFORMATION_VERSION = "2.0.0"

VALID_REVIEW_STATES: FrozenSet[str] = frozenset(
    {
        "PENDING_OWNER_REVIEW",
        "APPROVED_FOR_OFFICIAL_CURATION",
        "REJECTED_BY_OWNER",
        "CHANGES_REQUESTED",
        "KEEP_PERSONAL",
        "INSUFFICIENT_EVIDENCE",
        "EXCLUDED_FOR_PRIVACY",
    }
)

STAGE_1_WAVE_1_IDS: FrozenSet[str] = frozenset(
    {
        "exp_cross_env_parity",
        "exp_cross_migration_safety",
        "exp_cross_req_traceability_qa",
        "exp_sp_pbkdf2_mutex_lockout",
        "exp_sp_ssrf_path_csv_guards",
        "exp_sp_non_presumptive_provider_probe",
        "exp_sp_sqlite_wal_alembic_batch",
        "exp_sp_python313_tz_cleanup",
        "exp_hovira_aud_binary_endianness",
        "exp_hovira_aud_win32_dpi",
        "exp_hovira_fail_short_pin_udp",
        "exp_hovira_fail_hardcoded_keystore_pass",
        "exp_hist_sh_auth_csrf_rbac",
        "exp_hist_sh_additive_migrations",
        "exp_hist_sh_fake_test_warning",
        "exp_hist_ss_http500_parity",
        "exp_hist_ss_missing_csrf",
        "exp_hist_ss_smtp_blocking_fail",
    }
)

STAGE_1_WAVE_2_IDS: FrozenSet[str] = frozenset(
    {
        "exp_bz_immutable_ledger_bigint",
        "exp_bz_transactional_outbox_lease",
    }
)

STAGE_1_OWNER_DECISION_IDS: FrozenSet[str] = frozenset(
    {
        "exp_sp_caution_hardcoded_pin_retired_model",
        "exp_sp_disjoint_risk_and_tax_asset_sep",
        "exp_bz_protocol_p1_sorted_locks_pg_map",
        "exp_bz_rbac_single_org_maker_checker",
        "exp_hovira_aud_play_protect_scope",
    }
)

STAGE_1_KEEP_PERSONAL_IDS: FrozenSet[str] = frozenset(
    {
        "exp_bz_caution_quick_approve_and_git_scan_gap",
        "exp_hist_ss_otp_removal",
        "exp_rec_ss_linux_case_path_guard",
        "exp_rec_ss_shared_host_sql_dialect",
    }
)

STAGE_1_INSUFFICIENT_IDS: FrozenSet[str] = frozenset(
    {
        "exp_bz_zod_pipe_metadata_and_drizzle_peer",
    }
)

ALL_30_CURATION_POOL_IDS: FrozenSet[str] = (
    STAGE_1_WAVE_1_IDS
    | STAGE_1_WAVE_2_IDS
    | STAGE_1_OWNER_DECISION_IDS
    | STAGE_1_KEEP_PERSONAL_IDS
    | STAGE_1_INSUFFICIENT_IDS
)

_PROJECT_TERMS_RE = re.compile(
    r"\b(skillsync|studhive|sellerpilot|biznexus|hovira|kinetix|loomvend|orion|devforge|infinityfree)\b",
    re.I,
)
_REPO_PATHS_RE = re.compile(
    r"(?:GitHub|Desktop->Downloads|Desktop|Downloads|apps|packages|docs|brain|tests|database|includes)[/\\][A-Za-z0-9_.\-/\\#:,]+"
)
_INTERNAL_CODES_RE = re.compile(
    r"\b(?:[0-9a-f]{7,12}|BCSP-\d+|DES-\d+|DEF-\d+-\d+|TC-REL-\d+(?:,TC-REL-\d+)*|ADR-\d+(?:\.\.ADR-\d+)?|WS-\d+\.\d+|BIZ-P6P7-REMASTER-\d+|v\d+(?:_\d+)?\.\.v\d+_\d+|F-\d+(?:/F-\d+)*)\b"
)
_WIN_HOME_RE = re.compile(r"(?i)[A-Za-z]:\\{1,2}Users\\{1,2}[^\\/\s\"']+(?:\\[^\s\"']+)*")
_POSIX_HOME_RE = re.compile(r"(?:/home/|/Users/)[A-Za-z0-9._\-]+")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_SECRET_HARD_FAIL_RE = re.compile(
    r"(?i)(?:-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP|PRIVATE) KEY-----|\bAIza[0-9A-Za-z\-_]{12,}|\bsk-[A-Za-z0-9]{12,}|\bghp_[A-Za-z0-9]{12,}|\bgho_[A-Za-z0-9]{12,}|\bKGAT_[A-Za-z0-9]{10,}|\bbearer\s+[A-Za-z0-9._\-]{10,})"
)
_AMBIGUOUS_DOMAIN_RE = re.compile(
    r"(?i)\b(cash ledger tcs|gstr-?2b|p_rto|meesho|innerwear|legal metrology|net profit|50/50|take-?only|partner ops|quick-approve|screen 10|portalrealm|finance_manager|finance_approver|canretrievewindowcontent)\b"
)
_UNATTENDED_CONTEXT_PREFIXES = ("agent", "auto", "background", "bot", "daemon", "cron", "script")


class CurationError(Exception):
    """Base error for Layer-C curation staging operations."""


class CurationSecurityError(CurationError):
    """Raised when sensitive leaks or unpermitted artifacts fail Stage 3 checks."""


class ContentHashMismatchError(CurationError):
    """Raised when owner approval hash does not match current candidate content."""


class UnauthorizedApprovalError(PermissionError):
    """Raised when approval lacks explicit interactive/owner-controlled context."""


class DuplicateApprovalError(CurationError):
    """Raised when an identical active approval already exists."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_curation_staging_db_path() -> Path:
    return Path.home() / ".devforge_admin" / "curation_staging.db"


def _sanitize_text_preserve_meaning(raw: str) -> Tuple[str, List[str]]:
    """Apply Stage 2 deterministic anonymization rules while logging exact replacements."""
    txt = str(raw or "")
    if not txt:
        return "", []
    changes: List[str] = []

    if _WIN_HOME_RE.search(txt) or _POSIX_HOME_RE.search(txt) or _EMAIL_RE.search(txt) or _SECRET_HARD_FAIL_RE.search(txt):
        raise CurationSecurityError("Detected OS home path, email address, or credential pattern in candidate text.")
    scrubbed, changed = EventRedactor.redact_text(txt)
    if changed and scrubbed != txt:
        raise CurationSecurityError("EventRedactor flagged sensitive secret material in candidate text.")

    out = txt
    # Remove literal fallback example PINs & line-number incident artifacts safely
    if "OWNER_PIN='1234'" in out:
        out = out.replace("OWNER_PIN='1234'", "hardcoded default fallback PINs (e.g., factory digits)")
        changes.append("abstracted_fallback_pin")
    if "line 21" in out:
        out = out.replace(" on login.php line 21", "")
        changes.append("removed_line_number")
    if "skillsync_db" in out:
        out = out.replace(" (skillsync_db)", "").replace("skillsync_db", "legacy application database")
        changes.append("removed_legacy_db_name")

    if _REPO_PATHS_RE.search(out):
        out = _REPO_PATHS_RE.sub("the corresponding module", out)
        changes.append("redacted_internal_repo_paths")
    if _INTERNAL_CODES_RE.search(out):
        out = _INTERNAL_CODES_RE.sub("", out)
        changes.append("stripped_internal_trace_ids")

    subs = (
        (re.compile(r"\bBizNexus\s+Concurrency\s*&\s*Integrity:", re.I), "PostgreSQL Concurrency & Integrity:"),
        (re.compile(r"\bBizNexus\s+Security:", re.I), "Multi-Tenant RBAC Security:"),
        (re.compile(r"\bSellerPilot\s+Cautionary\s+Lesson:", re.I), "Backend Security & Modeling Caution:"),
        (re.compile(r"\bSellerPilot\s+Financial\s+Math:", re.I), "Financial Risk Modeling:"),
        (re.compile(r"Conflated Tax Ledgers", re.I), "Conflated Accounting Ledgers"),
        (re.compile(r"conflating\s+Cash Ledger TCS\s+with\s+GSTR-2B\s+ITC", re.I), "conflating distinct statutory tax ledger accounts"),
        (re.compile(r"p_cr\s*=\s*\(1\s*-\s*p_rto\)\s*\*\s*p_cr_given_delivered"), "P(post_event) = (1 - P(pre_failure)) * P(post_event | survived_pre)"),
        (re.compile(r"\bBizNexus\b", re.I), "an organization-scoped web platform"),
        (re.compile(r"\bSellerPilot\b", re.I), "a Python web backend"),
        (re.compile(r"\bSkillSync\b|\bStudHive\b", re.I), "a PHP/MySQL web application"),
        (re.compile(r"\bHovira\b", re.I), "a cross-platform companion app"),
        (re.compile(r"\bInfinityFree\b", re.I), "a shared Linux hosting environment"),
        (re.compile(r"\bDEVFORGE\b", re.I), "local verification harness"),
        (re.compile(r"\bPortalRealm\b"), "tenant portal boundary"),
        (re.compile(r"\bFINANCE_MANAGER\b"), "preparer role"),
        (re.compile(r"\bFINANCE_APPROVER\b"), "independent approver role"),
    )
    for pat, repl in subs:
        if pat.search(out):
            out = pat.sub(repl, out)
            changes.append(f"neutralized:{pat.pattern}")

    # Normalize multiple spaces / punctuation artifacts from stripped parentheticals
    out = re.sub(r"\(\s*\)", "", out)
    out = re.sub(r"\s{2,}", " ", out).strip()
    out = re.sub(r"\s+([,.;:])", r"\1", out)
    return out, sorted(set(changes))


@dataclass(frozen=True)
class PreparedCandidate:
    curated_candidate_id: str
    original_record_id: str
    original_record_sha256: str
    curation_label: str
    review_state: str
    owner_approved: int
    transformation_version: str
    content_hash_sha256: str
    preserved_verification_status: str
    preserved_evidence_status: str
    preserved_verification_scope: str
    preserved_isolation_policy: str
    preserved_applicable_scope: str
    cross_project_reusable: int
    is_caution: int
    language: str
    framework: str
    sanitized_title: str
    sanitized_problem_description: str
    sanitized_solution_summary: str
    sanitized_knowledge_content: str
    sanitized_retrieval_metadata_json: str
    sanitized_known_limitations_json: str
    sanitized_unified_categories_json: str
    sanitized_tags_json: str
    detected_project_refs_json: str
    privacy_findings_json: str
    transformation_summary: str
    recommended_decision: str
    recommendation_reason: str
    review_bucket: str


def sanitize_layer_b_record(exp_row: Dict[str, Any], uk_row: Dict[str, Any], tags: Sequence[str]) -> PreparedCandidate:
    """Transform a Layer-B experience + unified record deterministically into a non-approved Layer-C draft."""
    orig_id = str(exp_row["experience_id"])
    curated_id = f"curated_{orig_id}"

    raw_blob = json.dumps({"experience": exp_row, "unified": uk_row, "tags": list(tags)}, sort_keys=True, default=str)
    orig_sha = hashlib.sha256(raw_blob.encode("utf-8")).hexdigest()

    if _SECRET_HARD_FAIL_RE.search(raw_blob) or _WIN_HOME_RE.search(raw_blob) or _POSIX_HOME_RE.search(raw_blob) or _EMAIL_RE.search(raw_blob):
        raise CurationSecurityError(f"Record {orig_id!r} blocked by sensitive OS-path/email/credential guard.")

    detected_projects = sorted(set(_PROJECT_TERMS_RE.findall(raw_blob)))
    detected_ambiguous = sorted(set(_AMBIGUOUS_DOMAIN_RE.findall(raw_blob)))

    title_clean, ch_t = _sanitize_text_preserve_meaning(str(exp_row.get("title") or ""))
    prob_clean, ch_p = _sanitize_text_preserve_meaning(str(exp_row.get("problem_description") or ""))
    sol_clean, ch_s = _sanitize_text_preserve_meaning(str(exp_row.get("solution_summary") or ""))
    know_clean, ch_k = _sanitize_text_preserve_meaning(str(exp_row.get("knowledge_content") or ""))

    if _PROJECT_TERMS_RE.search(" ".join((title_clean, prob_clean, sol_clean, know_clean))):
        raise CurationSecurityError(f"Residual project term remained after sanitization of {orig_id!r}.")

    # Limitations preserved faithfully (never dropped; project names neutralized if any)
    raw_lims = json.loads(str(uk_row.get("known_limitations_json") or "[]"))
    clean_lims = [_sanitize_text_preserve_meaning(str(x))[0] for x in raw_lims]
    if str(uk_row.get("verification_scope") or "").strip() == "HOST_TOOLCHAIN_ABSENT_STATIC_AUDIT_ONLY":
        note = "STATIC_AUDIT_ONLY: Target native toolchain/runtime unavailable locally."
        if note not in clean_lims and not any("unavailable locally" in l for l in clean_lims):
            clean_lims.append(note)
    if orig_id == "exp_hovira_aud_play_protect_scope":
        clean_lims.append("ANDROID_RESTRICTED_STATIC: Android Accessibility/Play Protect behavior depends on OS API level & runtime test.")

    iso_policy = str(uk_row.get("isolation_policy") or "STANDARD").strip().upper()
    app_scope = str(uk_row.get("applicable_scope") or "cross_project").strip().lower()
    cross_reusable = int(uk_row.get("cross_project_reusable") or 0)

    clean_rmeta: Dict[str, Any] = {
        "cross_project": bool(cross_reusable == 1 and iso_policy == "STANDARD"),
        "isolation_policy": iso_policy,
        "applicable_scope": app_scope,
        "curated_from_layer_c": True,
    }
    clean_tags = sorted(
        {
            str(t).strip().lower()
            for t in tags
            if str(t).strip()
            and not _PROJECT_TERMS_RE.search(str(t))
        }
    )

    if orig_id in STAGE_1_WAVE_1_IDS:
        bucket = "WAVE_1"
        rec_dec = "APPROVE_AFTER_REVIEW"
        rec_reason = "Verified/locally audited reusable engineering knowledge with project identifiers stripped."
    elif orig_id in STAGE_1_WAVE_2_IDS:
        bucket = "WAVE_2"
        rec_dec = "APPROVE_WITH_STATIC_DISCLOSURE"
        rec_reason = "High-value architecture pattern; retain explicit static-audit/PG17 runtime limitation disclosure (Decision 1)."
    elif orig_id in STAGE_1_OWNER_DECISION_IDS:
        bucket = "OWNER_DECISION"
        rec_dec = "REQUIRES_OWNER_DECISION"
        rec_reason = f"Borderline domain/static policy terms detected ({detected_ambiguous or [uk_row.get('verification_scope')]}); review under Decisions 1-4."
    elif orig_id in STAGE_1_KEEP_PERSONAL_IDS:
        bucket = "KEEP_PERSONAL"
        rec_dec = "KEEP_PERSONAL"
        rec_reason = "Tightly coupled to local incident/snapshot diff or redundant with general migration patterns."
    elif orig_id in STAGE_1_INSUFFICIENT_IDS:
        bucket = "INSUFFICIENT_EVIDENCE"
        rec_dec = "INSUFFICIENT_EVIDENCE"
        rec_reason = "Version-sensitive TypeScript/Drizzle claim without local toolchain execution."
    else:
        bucket = "OTHER"
        rec_dec = "REQUIRES_OWNER_DECISION"
        rec_reason = "Requires explicit human owner review."

    ver_status = str(exp_row.get("verification_status") or "")
    ev_status = str(uk_row.get("evidence_status") or "")
    ver_scope = str(uk_row.get("verification_scope") or "")
    cats_json = str(uk_row.get("unified_categories_json") or '["universal_engineering"]')
    rmeta_json = json.dumps(clean_rmeta, sort_keys=True, separators=(",", ":"))
    lims_json = json.dumps(clean_lims, ensure_ascii=False)
    tags_json = json.dumps(clean_tags, ensure_ascii=False)

    content_hash = compute_layer_c_content_hash(
        title=title_clean,
        problem_description=prob_clean,
        solution_summary=sol_clean,
        knowledge_content=know_clean,
        retrieval_metadata_json=rmeta_json,
        known_limitations_json=lims_json,
        verification_status=ver_status,
        evidence_status=ev_status,
        isolation_policy=iso_policy,
        applicable_scope=app_scope,
        language=str(exp_row.get("language") or ""),
        framework=str(exp_row.get("framework") or ""),
        transformation_version=TRANSFORMATION_VERSION,
    )

    all_changes = sorted(set(ch_t + ch_p + ch_s + ch_k + ["stripped_project_ids", "set_curated_provenance"]))
    privacy_findings = {
        "detected_project_names": detected_projects,
        "detected_ambiguous_terms": detected_ambiguous,
        "residual_os_paths": 0,
        "residual_secrets": 0,
    }

    return PreparedCandidate(
        curated_candidate_id=curated_id,
        original_record_id=orig_id,
        original_record_sha256=orig_sha,
        curation_label=CURATION_LABEL,
        review_state="PENDING_OWNER_REVIEW",
        owner_approved=0,
        transformation_version=TRANSFORMATION_VERSION,
        content_hash_sha256=content_hash,
        preserved_verification_status=ver_status,
        preserved_evidence_status=ev_status,
        preserved_verification_scope=ver_scope,
        preserved_isolation_policy=iso_policy,
        preserved_applicable_scope=app_scope,
        cross_project_reusable=cross_reusable,
        is_caution=int(uk_row.get("is_caution") or exp_row.get("is_failed_approach") or 0),
        language=str(exp_row.get("language") or ""),
        framework=str(exp_row.get("framework") or ""),
        sanitized_title=title_clean,
        sanitized_problem_description=prob_clean,
        sanitized_solution_summary=sol_clean,
        sanitized_knowledge_content=know_clean,
        sanitized_retrieval_metadata_json=rmeta_json,
        sanitized_known_limitations_json=lims_json,
        sanitized_unified_categories_json=cats_json,
        sanitized_tags_json=tags_json,
        detected_project_refs_json=json.dumps(detected_projects),
        privacy_findings_json=json.dumps(privacy_findings, sort_keys=True),
        transformation_summary=", ".join(all_changes),
        recommended_decision=rec_dec,
        recommendation_reason=rec_reason,
        review_bucket=bucket,
    )


class CurationStagingStore:
    """
    Isolated Layer-C SQLite staging store (`~/.devforge_admin/curation_staging.db`).
    Never touches personal PEI (`ceicle_memory.db`) and never auto-approves candidates.
    """

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_curation_staging_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=10.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA foreign_keys=ON;")
        con.execute("PRAGMA journal_mode=WAL;")
        return con

    def _init_schema(self) -> None:
        with self._lock:
            con = self._connect()
            try:
                con.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS curation_runs (
                        run_id TEXT PRIMARY KEY,
                        started_at_utc TEXT NOT NULL,
                        source_db_sha256 TEXT NOT NULL,
                        transformation_version TEXT NOT NULL,
                        candidates_prepared INTEGER NOT NULL DEFAULT 0,
                        status TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS curation_candidates (
                        curated_candidate_id TEXT PRIMARY KEY,
                        original_record_id TEXT NOT NULL UNIQUE,
                        original_record_sha256 TEXT NOT NULL,
                        run_id TEXT NOT NULL REFERENCES curation_runs(run_id) ON DELETE CASCADE,
                        curation_label TEXT NOT NULL DEFAULT 'CURATED_CANDIDATE — NOT OWNER APPROVED',
                        review_state TEXT NOT NULL DEFAULT 'PENDING_OWNER_REVIEW',
                        owner_approved INTEGER NOT NULL DEFAULT 0 CHECK (owner_approved IN (0, 1)),
                        transformation_version TEXT NOT NULL,
                        content_hash_sha256 TEXT NOT NULL,
                        preserved_verification_status TEXT NOT NULL,
                        preserved_evidence_status TEXT NOT NULL,
                        preserved_verification_scope TEXT NOT NULL,
                        preserved_isolation_policy TEXT NOT NULL,
                        preserved_applicable_scope TEXT NOT NULL,
                        cross_project_reusable INTEGER NOT NULL DEFAULT 1,
                        is_caution INTEGER NOT NULL DEFAULT 0,
                        language TEXT NOT NULL DEFAULT '',
                        framework TEXT NOT NULL DEFAULT '',
                        sanitized_title TEXT NOT NULL,
                        sanitized_problem_description TEXT NOT NULL,
                        sanitized_solution_summary TEXT NOT NULL,
                        sanitized_knowledge_content TEXT NOT NULL,
                        sanitized_retrieval_metadata_json TEXT NOT NULL,
                        sanitized_known_limitations_json TEXT NOT NULL,
                        sanitized_unified_categories_json TEXT NOT NULL,
                        sanitized_tags_json TEXT NOT NULL,
                        detected_project_refs_json TEXT NOT NULL,
                        privacy_findings_json TEXT NOT NULL,
                        transformation_summary TEXT NOT NULL,
                        recommended_decision TEXT NOT NULL,
                        recommendation_reason TEXT NOT NULL,
                        review_bucket TEXT NOT NULL,
                        updated_at_utc TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS curation_review_records (
                        approval_id TEXT PRIMARY KEY,
                        curated_candidate_id TEXT NOT NULL REFERENCES curation_candidates(curated_candidate_id) ON DELETE CASCADE,
                        original_record_id TEXT NOT NULL,
                        content_hash_sha256 TEXT NOT NULL,
                        transformation_version TEXT NOT NULL,
                        evidence_classification TEXT NOT NULL,
                        review_status TEXT NOT NULL,
                        reviewed_by TEXT NOT NULL,
                        owner_context TEXT NOT NULL,
                        review_note TEXT NOT NULL DEFAULT '',
                        created_at_utc TEXT NOT NULL,
                        revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
                        invalidated INTEGER NOT NULL DEFAULT 0 CHECK (invalidated IN (0, 1)),
                        revoked_at_utc TEXT NOT NULL DEFAULT '',
                        revoked_reason TEXT NOT NULL DEFAULT ''
                    );

                    CREATE TABLE IF NOT EXISTS curation_audit_history (
                        audit_id TEXT PRIMARY KEY,
                        curated_candidate_id TEXT NOT NULL,
                        action TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        owner_context TEXT NOT NULL,
                        content_hash_sha256 TEXT NOT NULL,
                        detail TEXT NOT NULL DEFAULT '',
                        created_at_utc TEXT NOT NULL
                    );
                    """
                )
                con.commit()
            finally:
                con.close()

    @staticmethod
    def _validate_owner_context(reviewed_by: str, owner_context: str) -> None:
        rb = str(reviewed_by or "").strip()
        ctx = str(owner_context or "").strip().lower()
        if not rb or not ctx:
            raise UnauthorizedApprovalError("Explicit reviewed_by and non-empty owner_context are required.")
        if rb.lower() != "owner_admin" or not ctx.startswith("owner"):
            raise UnauthorizedApprovalError(f"Unauthorized approval actor {reviewed_by!r} / context {owner_context!r}.")
        for bad in _UNATTENDED_CONTEXT_PREFIXES:
            if ctx.startswith(bad) or rb.lower().startswith(bad):
                raise UnauthorizedApprovalError(
                    f"Automated/background agents cannot approve candidates ({reviewed_by!r}, {owner_context!r})."
                )

    def stage_prepared_candidates(
        self,
        *,
        source_db_path: Path,
        candidates: Sequence[PreparedCandidate],
    ) -> Dict[str, Any]:
        """Stage sanitized candidates cleanly with review_state='PENDING_OWNER_REVIEW' and owner_approved=0."""
        src = Path(source_db_path)
        src_sha = hashlib.sha256(src.read_bytes()).hexdigest() if src.is_file() else "synthetic"
        run_id = f"currun_{uuid.uuid4().hex[:12]}"
        now_ts = _utc_now_iso()

        with self._lock:
            con = self._connect()
            try:
                with con:
                    con.execute(
                        "INSERT INTO curation_runs VALUES (?, ?, ?, ?, ?, ?)",
                        (run_id, now_ts, src_sha, TRANSFORMATION_VERSION, len(candidates), "COMPLETED"),
                    )
                    for cand in candidates:
                        # Fail-closed guard: staging ingestion can NEVER pre-approve any record
                        if cand.owner_approved != 0 or cand.review_state == "APPROVED_FOR_OFFICIAL_CURATION":
                            raise CurationSecurityError("Staged candidate cannot enter pre-approved.")
                        existing = con.execute(
                            "SELECT content_hash_sha256, review_state, owner_approved FROM curation_candidates WHERE curated_candidate_id = ?",
                            (cand.curated_candidate_id,),
                        ).fetchone()
                        if existing is not None and str(existing["content_hash_sha256"]) == cand.content_hash_sha256:
                            # Preserves existing explicit owner decision ONLY if exact hash is unchanged
                            continue
                        if existing is not None:
                            # Content hash changed -> invalidate any previous approvals automatically
                            con.execute(
                                """
                                UPDATE curation_review_records
                                SET invalidated = 1, revoked_at_utc = ?, revoked_reason = 'CONTENT_CHANGED_ON_RESTAGE'
                                WHERE curated_candidate_id = ? AND invalidated = 0 AND revoked = 0
                                """,
                                (now_ts, cand.curated_candidate_id),
                            )
                            con.execute(
                                "INSERT INTO curation_audit_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                (
                                    f"aud_{uuid.uuid4().hex[:12]}",
                                    cand.curated_candidate_id,
                                    "APPROVAL_INVALIDATED_ON_RESTAGE",
                                    "curation_pipeline",
                                    "system_stage",
                                    cand.content_hash_sha256,
                                    "Content hash changed; approval reset to PENDING_OWNER_REVIEW",
                                    now_ts,
                                ),
                            )
                        con.execute(
                            """
                            INSERT INTO curation_candidates (
                                curated_candidate_id, original_record_id, original_record_sha256, run_id,
                                curation_label, review_state, owner_approved, transformation_version,
                                content_hash_sha256, preserved_verification_status, preserved_evidence_status,
                                preserved_verification_scope, preserved_isolation_policy, preserved_applicable_scope,
                                cross_project_reusable, is_caution, language, framework,
                                sanitized_title, sanitized_problem_description, sanitized_solution_summary,
                                sanitized_knowledge_content, sanitized_retrieval_metadata_json,
                                sanitized_known_limitations_json, sanitized_unified_categories_json,
                                sanitized_tags_json, detected_project_refs_json, privacy_findings_json,
                                transformation_summary, recommended_decision, recommendation_reason,
                                review_bucket, updated_at_utc
                            ) VALUES (?, ?, ?, ?, ?, 'PENDING_OWNER_REVIEW', 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(curated_candidate_id) DO UPDATE SET
                                original_record_sha256 = excluded.original_record_sha256,
                                run_id = excluded.run_id,
                                curation_label = 'CURATED_CANDIDATE — NOT OWNER APPROVED',
                                review_state = 'PENDING_OWNER_REVIEW',
                                owner_approved = 0,
                                transformation_version = excluded.transformation_version,
                                content_hash_sha256 = excluded.content_hash_sha256,
                                sanitized_title = excluded.sanitized_title,
                                sanitized_problem_description = excluded.sanitized_problem_description,
                                sanitized_solution_summary = excluded.sanitized_solution_summary,
                                sanitized_knowledge_content = excluded.sanitized_knowledge_content,
                                sanitized_retrieval_metadata_json = excluded.sanitized_retrieval_metadata_json,
                                sanitized_known_limitations_json = excluded.sanitized_known_limitations_json,
                                sanitized_unified_categories_json = excluded.sanitized_unified_categories_json,
                                sanitized_tags_json = excluded.sanitized_tags_json,
                                detected_project_refs_json = excluded.detected_project_refs_json,
                                privacy_findings_json = excluded.privacy_findings_json,
                                transformation_summary = excluded.transformation_summary,
                                updated_at_utc = excluded.updated_at_utc
                            """,
                            (
                                cand.curated_candidate_id,
                                cand.original_record_id,
                                cand.original_record_sha256,
                                run_id,
                                CURATION_LABEL,
                                cand.transformation_version,
                                cand.content_hash_sha256,
                                cand.preserved_verification_status,
                                cand.preserved_evidence_status,
                                cand.preserved_verification_scope,
                                cand.preserved_isolation_policy,
                                cand.preserved_applicable_scope,
                                cand.cross_project_reusable,
                                cand.is_caution,
                                cand.language,
                                cand.framework,
                                cand.sanitized_title,
                                cand.sanitized_problem_description,
                                cand.sanitized_solution_summary,
                                cand.sanitized_knowledge_content,
                                cand.sanitized_retrieval_metadata_json,
                                cand.sanitized_known_limitations_json,
                                cand.sanitized_unified_categories_json,
                                cand.sanitized_tags_json,
                                cand.detected_project_refs_json,
                                cand.privacy_findings_json,
                                cand.transformation_summary,
                                cand.recommended_decision,
                                cand.recommendation_reason,
                                cand.review_bucket,
                                now_ts,
                            ),
                        )
                        con.execute(
                            "INSERT INTO curation_audit_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (
                                f"aud_{uuid.uuid4().hex[:12]}",
                                cand.curated_candidate_id,
                                "CANDIDATE_STAGED",
                                "curation_pipeline",
                                "layer_c_prepare",
                                cand.content_hash_sha256,
                                f"bucket={cand.review_bucket}; label={CURATION_LABEL}",
                                now_ts,
                            ),
                        )
                return {"run_id": run_id, "staged_count": len(candidates), "counts": self.get_counts_by_state()}
            finally:
                con.close()

    def prepare_from_layer_b(
        self,
        source_db_path: Path,
        *,
        target_ids: Optional[FrozenSet[str]] = None,
    ) -> Dict[str, Any]:
        """Read Layer B strictly via SQLite URI ?mode=ro and stage prepared Layer-C drafts."""
        from .official_knowledge_store import OfficialKnowledgeExporter

        src_path = Path(source_db_path).resolve()
        con = sqlite3.connect(f"{src_path.as_uri()}?mode=ro", uri=True, timeout=10.0)
        con.row_factory = sqlite3.Row
        prepared: List[PreparedCandidate] = []
        try:
            con.execute("PRAGMA query_only=ON;")
            id_set = target_ids if target_ids is not None else ALL_30_CURATION_POOL_IDS
            ph = ",".join("?" for _ in sorted(id_set))
            erows = con.execute(
                f"SELECT * FROM experiences WHERE experience_id IN ({ph}) ORDER BY experience_id",
                tuple(sorted(id_set)),
            ).fetchall()
            for r in erows:
                ed = dict(r)
                eid = str(ed["experience_id"])
                OfficialKnowledgeExporter._validate_experience_core_fields(eid, ed)
                OfficialKnowledgeExporter._assert_experience_isolation_allowed(con, eid, ed)
                urows = con.execute(
                    "SELECT * FROM pei_unified_knowledge_model WHERE knowledge_id = ?",
                    (eid,),
                ).fetchall()
                if len(urows) != 1:
                    raise CurationSecurityError(f"Expected 1 unified row for {eid!r}, got {len(urows)}.")
                tags = [
                    str(tr["tag"])
                    for tr in con.execute("SELECT tag FROM experience_tags WHERE experience_id = ?", (eid,)).fetchall()
                ]
                prepared.append(sanitize_layer_b_record(ed, dict(urows[0]), tags))
        finally:
            con.close()

        return self.stage_prepared_candidates(source_db_path=src_path, candidates=prepared)

    def list_candidates(self, *, review_state: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            con = self._connect()
            try:
                if review_state:
                    rows = con.execute(
                        "SELECT * FROM curation_candidates WHERE review_state = ? ORDER BY review_bucket, curated_candidate_id",
                        (review_state,),
                    ).fetchall()
                else:
                    rows = con.execute(
                        "SELECT * FROM curation_candidates ORDER BY review_bucket, curated_candidate_id"
                    ).fetchall()
                return [dict(r) for r in rows]
            finally:
                con.close()

    def get_candidate(self, curated_candidate_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT * FROM curation_candidates WHERE curated_candidate_id = ?",
                    (curated_candidate_id,),
                ).fetchone()
                return dict(row) if row else None
            finally:
                con.close()

    def get_counts_by_state(self) -> Dict[str, int]:
        counts = {s: 0 for s in sorted(VALID_REVIEW_STATES)}
        counts["TOTAL"] = 0
        with self._lock:
            con = self._connect()
            try:
                for r in con.execute(
                    "SELECT review_state, COUNT(*) AS c FROM curation_candidates GROUP BY review_state"
                ).fetchall():
                    st = str(r["review_state"])
                    c = int(r["c"])
                    counts[st] = c
                    counts["TOTAL"] += c
                return counts
            finally:
                con.close()

    def edit_sanitized_candidate(
        self,
        curated_candidate_id: str,
        *,
        sanitized_title: Optional[str] = None,
        sanitized_problem_description: Optional[str] = None,
        sanitized_solution_summary: Optional[str] = None,
        sanitized_knowledge_content: Optional[str] = None,
        editor: str = "OWNER_ADMIN",
    ) -> Dict[str, Any]:
        """Edit sanitized candidate text, recompute hash, and invalidate any prior approval automatically."""
        now_ts = _utc_now_iso()
        with self._lock:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT * FROM curation_candidates WHERE curated_candidate_id = ?",
                    (curated_candidate_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"Candidate not found: {curated_candidate_id!r}")
                d = dict(row)
                t = _sanitize_text_preserve_meaning(sanitized_title if sanitized_title is not None else d["sanitized_title"])[0]
                p = _sanitize_text_preserve_meaning(sanitized_problem_description if sanitized_problem_description is not None else d["sanitized_problem_description"])[0]
                s = _sanitize_text_preserve_meaning(sanitized_solution_summary if sanitized_solution_summary is not None else d["sanitized_solution_summary"])[0]
                k = _sanitize_text_preserve_meaning(sanitized_knowledge_content if sanitized_knowledge_content is not None else d["sanitized_knowledge_content"])[0]

                new_hash = compute_layer_c_content_hash(
                    title=t,
                    problem_description=p,
                    solution_summary=s,
                    knowledge_content=k,
                    retrieval_metadata_json=d["sanitized_retrieval_metadata_json"],
                    known_limitations_json=d["sanitized_known_limitations_json"],
                    verification_status=d["preserved_verification_status"],
                    evidence_status=d["preserved_evidence_status"],
                    isolation_policy=d["preserved_isolation_policy"],
                    applicable_scope=d["preserved_applicable_scope"],
                    language=d["language"],
                    framework=d["framework"],
                    transformation_version=d["transformation_version"],
                )
                with con:
                    inv = con.execute(
                        """
                        UPDATE curation_review_records
                        SET invalidated = 1, revoked_at_utc = ?, revoked_reason = 'EDITED_AFTER_APPROVAL'
                        WHERE curated_candidate_id = ? AND invalidated = 0 AND revoked = 0
                        """,
                        (now_ts, curated_candidate_id),
                    ).rowcount
                    con.execute(
                        """
                        UPDATE curation_candidates
                        SET sanitized_title = ?, sanitized_problem_description = ?, sanitized_solution_summary = ?,
                            sanitized_knowledge_content = ?, content_hash_sha256 = ?,
                            curation_label = ?, review_state = 'CHANGES_REQUESTED', owner_approved = 0, updated_at_utc = ?
                        WHERE curated_candidate_id = ?
                        """,
                        (t, p, s, k, new_hash, CURATION_LABEL, now_ts, curated_candidate_id),
                    )
                    con.execute(
                        "INSERT INTO curation_audit_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            f"aud_{uuid.uuid4().hex[:12]}",
                            curated_candidate_id,
                            "EDITED_AND_INVALIDATED_APPROVALS" if inv else "CANDIDATE_EDITED",
                            editor,
                            "owner_interactive",
                            new_hash,
                            f"invalidated_approvals={inv}; hash={new_hash[:16]}",
                            now_ts,
                        ),
                    )
                return {
                    "curated_candidate_id": curated_candidate_id,
                    "content_hash_sha256": new_hash,
                    "review_state": "CHANGES_REQUESTED",
                    "owner_approved": 0,
                    "invalidated_prior_approvals": int(inv),
                }
            finally:
                con.close()

    def record_owner_decision(
        self,
        *,
        curated_candidate_id: str,
        decision: str,
        expected_content_hash: str,
        expected_original_record_id: Optional[str] = None,
        reviewed_by: str = "OWNER_ADMIN",
        owner_context: str = "",
        review_note: str = "",
    ) -> Dict[str, Any]:
        """Explicitly record an owner decision bound to exact content_hash_sha256."""
        self._validate_owner_context(reviewed_by, owner_context)
        if decision not in VALID_REVIEW_STATES or decision == "PENDING_OWNER_REVIEW":
            raise ValueError(f"Unsupported review decision: {decision!r}")

        now_ts = _utc_now_iso()
        approval_id = f"apr_{uuid.uuid4().hex[:12]}"
        is_approved = 1 if decision == "APPROVED_FOR_OFFICIAL_CURATION" else 0
        new_label = APPROVED_LABEL if is_approved else CURATION_LABEL

        with self._lock:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT * FROM curation_candidates WHERE curated_candidate_id = ?",
                    (curated_candidate_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"Candidate not found: {curated_candidate_id!r}")
                d = dict(row)
                if expected_original_record_id is not None and d["original_record_id"] != expected_original_record_id:
                    raise ContentHashMismatchError(
                        f"Source ID mismatch for {curated_candidate_id!r}: expected {expected_original_record_id!r}, got {d['original_record_id']!r}."
                    )
                if d["content_hash_sha256"] != expected_content_hash:
                    raise ContentHashMismatchError(
                        f"Content hash mismatch for {curated_candidate_id!r}: candidate edited or stale approval hash."
                    )
                if is_approved:
                    dup = con.execute(
                        """
                        SELECT approval_id FROM curation_review_records
                        WHERE curated_candidate_id = ? AND content_hash_sha256 = ?
                          AND review_status = 'APPROVED_FOR_OFFICIAL_CURATION' AND revoked = 0 AND invalidated = 0
                        """,
                        (curated_candidate_id, expected_content_hash),
                    ).fetchone()
                    if dup is not None:
                        raise DuplicateApprovalError(
                            f"Duplicate active approval already exists for {curated_candidate_id!r} ({dup['approval_id']})."
                        )

                ev_cls = f"{d['preserved_verification_status']}:{d['preserved_evidence_status']}:{d['preserved_verification_scope']}"
                with con:
                    con.execute(
                        """
                        INSERT INTO curation_review_records (
                            approval_id, curated_candidate_id, original_record_id, content_hash_sha256,
                            transformation_version, evidence_classification, review_status,
                            reviewed_by, owner_context, review_note, created_at_utc, revoked, invalidated
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)
                        """,
                        (
                            approval_id,
                            curated_candidate_id,
                            d["original_record_id"],
                            expected_content_hash,
                            d["transformation_version"],
                            ev_cls,
                            decision,
                            reviewed_by,
                            owner_context,
                            review_note,
                            now_ts,
                        ),
                    )
                    con.execute(
                        """
                        UPDATE curation_candidates
                        SET curation_label = ?, review_state = ?, owner_approved = ?, updated_at_utc = ?
                        WHERE curated_candidate_id = ?
                        """,
                        (new_label, decision, is_approved, now_ts, curated_candidate_id),
                    )
                    con.execute(
                        "INSERT INTO curation_audit_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            f"aud_{uuid.uuid4().hex[:12]}",
                            curated_candidate_id,
                            f"OWNER_DECISION:{decision}",
                            reviewed_by,
                            owner_context,
                            expected_content_hash,
                            f"approval_id={approval_id}; note={review_note}",
                            now_ts,
                        ),
                    )
                return {
                    "approval_id": approval_id,
                    "curated_candidate_id": curated_candidate_id,
                    "original_record_id": d["original_record_id"],
                    "review_state": decision,
                    "owner_approved": bool(is_approved),
                    "content_hash_sha256": expected_content_hash,
                }
            finally:
                con.close()

    def revoke_approval(
        self,
        curated_candidate_id: str,
        *,
        reviewed_by: str = "OWNER_ADMIN",
        owner_context: str = "owner_interactive",
        reason: str = "Owner revoked approval",
    ) -> Dict[str, Any]:
        self._validate_owner_context(reviewed_by, owner_context)
        now_ts = _utc_now_iso()
        with self._lock:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT content_hash_sha256 FROM curation_candidates WHERE curated_candidate_id = ?",
                    (curated_candidate_id,),
                ).fetchone()
                if row is None:
                    raise KeyError(f"Candidate not found: {curated_candidate_id!r}")
                chash = str(row["content_hash_sha256"])
                with con:
                    rev_cnt = con.execute(
                        """
                        UPDATE curation_review_records
                        SET revoked = 1, revoked_at_utc = ?, revoked_reason = ?
                        WHERE curated_candidate_id = ? AND revoked = 0 AND invalidated = 0
                          AND review_status = 'APPROVED_FOR_OFFICIAL_CURATION'
                        """,
                        (now_ts, reason, curated_candidate_id),
                    ).rowcount
                    con.execute(
                        """
                        UPDATE curation_candidates
                        SET curation_label = ?, review_state = 'PENDING_OWNER_REVIEW', owner_approved = 0, updated_at_utc = ?
                        WHERE curated_candidate_id = ?
                        """,
                        (CURATION_LABEL, now_ts, curated_candidate_id),
                    )
                    con.execute(
                        "INSERT INTO curation_audit_history VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            f"aud_{uuid.uuid4().hex[:12]}",
                            curated_candidate_id,
                            "APPROVAL_REVOKED",
                            reviewed_by,
                            owner_context,
                            chash,
                            f"revoked_count={rev_cnt}; reason={reason}",
                            now_ts,
                        ),
                    )
                return {
                    "curated_candidate_id": curated_candidate_id,
                    "revoked_count": int(rev_cnt),
                    "review_state": "PENDING_OWNER_REVIEW",
                    "owner_approved": False,
                }
            finally:
                con.close()

    def get_audit_history(self, curated_candidate_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            con = self._connect()
            try:
                if curated_candidate_id:
                    rows = con.execute(
                        "SELECT * FROM curation_audit_history WHERE curated_candidate_id = ? ORDER BY created_at_utc",
                        (curated_candidate_id,),
                    ).fetchall()
                else:
                    rows = con.execute(
                        "SELECT * FROM curation_audit_history ORDER BY created_at_utc"
                    ).fetchall()
                return [dict(r) for r in rows]
            finally:
                con.close()

    def build_owner_approval_manifest(
        self,
        *,
        approval_reference: str,
        approved_by: str = "OWNER_ADMIN",
    ) -> OwnerApprovalManifest:
        """Build a hash-bound OwnerApprovalManifest strictly from active non-revoked approvals."""
        with self._lock:
            con = self._connect()
            try:
                rows = con.execute(
                    """
                    SELECT c.*, r.approval_id, r.content_hash_sha256 AS r_hash, r.transformation_version AS r_ver,
                           r.evidence_classification, r.review_status, r.reviewed_by, r.owner_context,
                           r.created_at_utc AS approved_at_utc, r.revoked, r.invalidated
                    FROM curation_candidates c
                    JOIN curation_review_records r ON r.curated_candidate_id = c.curated_candidate_id
                    WHERE c.owner_approved = 1
                      AND c.review_state = 'APPROVED_FOR_OFFICIAL_CURATION'
                      AND r.review_status = 'APPROVED_FOR_OFFICIAL_CURATION'
                      AND r.revoked = 0
                      AND r.invalidated = 0
                    ORDER BY c.curated_candidate_id
                    """
                ).fetchall()
                entries: List[RecordApprovalEntry] = []
                seen_ids: set[str] = set()
                for r in rows:
                    cid = str(r["curated_candidate_id"])
                    if cid in seen_ids:
                        raise OfficialExportApprovalError(f"Duplicate active approval found for {cid!r}.")
                    seen_ids.add(cid)
                    if str(r["content_hash_sha256"]) != str(r["r_hash"]):
                        raise OfficialExportApprovalError(
                            f"Candidate {cid!r} content hash no longer matches approved hash."
                        )
                    entries.append(
                        RecordApprovalEntry(
                            approval_id=str(r["approval_id"]),
                            original_record_id=str(r["original_record_id"]),
                            curated_candidate_id=cid,
                            entity_type="experience_and_unified",
                            content_hash_sha256=str(r["content_hash_sha256"]),
                            approved_at_utc=str(r["approved_at_utc"]),
                            approved_by=str(r["reviewed_by"]),
                            approval_context=str(r["owner_context"]),
                            transformation_version=str(r["r_ver"]),
                            evidence_classification=str(r["evidence_classification"]),
                            review_status=str(r["review_status"]),
                            revoked=False,
                        )
                    )
                if not entries:
                    raise OfficialExportApprovalError(
                        "Zero approved candidates in Layer-C staging; cannot construct OwnerApprovalManifest."
                    )
                id_set = frozenset(e.original_record_id for e in entries)
                return OwnerApprovalManifest(
                    approval_reference=approval_reference,
                    approved_by=approved_by,
                    approved_experience_ids=id_set,
                    approved_unified_knowledge_ids=id_set,
                    record_approvals=tuple(entries),
                    require_content_hash_binding=True,
                )
            finally:
                con.close()

    def materialize_sanitized_export_source(self, out_source_db: Path) -> Dict[str, int]:
        """Materialize ONLY explicitly owner-approved curated rows into a clean Layer-B-shaped DB for Track I/II export."""
        out_p = Path(out_source_db)
        if out_p.exists():
            out_p.unlink()
        with self._lock:
            con = self._connect()
            rows = con.execute(
                """
                SELECT c.*
                FROM curation_candidates c
                JOIN curation_review_records r ON r.curated_candidate_id = c.curated_candidate_id
                WHERE c.owner_approved = 1
                  AND c.review_state = 'APPROVED_FOR_OFFICIAL_CURATION'
                  AND r.review_status = 'APPROVED_FOR_OFFICIAL_CURATION'
                  AND r.revoked = 0
                  AND r.invalidated = 0
                  AND c.content_hash_sha256 = r.content_hash_sha256
                ORDER BY c.curated_candidate_id
                """
            ).fetchall()
            con.close()
        if not rows:
            raise OfficialExportApprovalError("No approved candidates available to materialize for official export.")

        dst = sqlite3.connect(str(out_p))
        try:
            dst.executescript(
                """
                CREATE TABLE experiences (
                    experience_id TEXT PRIMARY KEY, root_task_id TEXT NOT NULL, workflow_id TEXT, event_id TEXT,
                    experience_type TEXT NOT NULL, title TEXT NOT NULL, problem_description TEXT NOT NULL,
                    solution_summary TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT '',
                    tools_used_json TEXT NOT NULL DEFAULT '[]', execution_environment TEXT NOT NULL DEFAULT '',
                    verification_status TEXT NOT NULL, quality_score REAL NOT NULL DEFAULT 0.0,
                    source_type TEXT NOT NULL DEFAULT 'official_curated', source_reference TEXT NOT NULL DEFAULT 'curated_official',
                    model_id TEXT, adapter_sha256 TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                    knowledge_category TEXT NOT NULL DEFAULT 'programming_knowledge', prerequisites_json TEXT NOT NULL DEFAULT '[]',
                    knowledge_content TEXT NOT NULL DEFAULT '', confidence REAL NOT NULL DEFAULT 0.5,
                    version_context TEXT NOT NULL DEFAULT '', retrieval_metadata_json TEXT NOT NULL DEFAULT '{}',
                    is_failed_approach INTEGER NOT NULL DEFAULT 0, audit_notes TEXT NOT NULL DEFAULT '', project_id TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE experience_steps (
                    step_id TEXT PRIMARY KEY, experience_id TEXT NOT NULL, sequence_number INTEGER NOT NULL,
                    action_type TEXT NOT NULL, action_description TEXT NOT NULL, input_summary TEXT NOT NULL DEFAULT '',
                    output_summary TEXT NOT NULL DEFAULT '', verification_result TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL
                );
                CREATE TABLE experience_evidence (
                    evidence_id TEXT PRIMARY KEY, experience_id TEXT NOT NULL, evidence_type TEXT NOT NULL,
                    artifact_reference TEXT NOT NULL DEFAULT '', checksum TEXT, verification_details TEXT NOT NULL DEFAULT '',
                    timestamp TEXT NOT NULL
                );
                CREATE TABLE experience_tags (
                    experience_id TEXT NOT NULL, tag TEXT NOT NULL, tag_type TEXT NOT NULL DEFAULT 'general'
                );
                CREATE TABLE pei_unified_knowledge_model (
                    knowledge_id TEXT PRIMARY KEY, source_project TEXT NOT NULL DEFAULT 'curated_official',
                    source_milestone TEXT NOT NULL DEFAULT 'STAGE_3_CURATED', unified_categories_json TEXT NOT NULL,
                    lifecycle_status TEXT NOT NULL, verification_evidence TEXT NOT NULL DEFAULT '',
                    known_limitations_json TEXT NOT NULL DEFAULT '[]', applicable_scope TEXT NOT NULL,
                    cross_project_reusable INTEGER NOT NULL DEFAULT 1, conflict_notes TEXT NOT NULL DEFAULT '',
                    source_provenance TEXT NOT NULL DEFAULT 'curated_official', updated_at TEXT NOT NULL,
                    evidence_references_json TEXT NOT NULL DEFAULT '[]', evidence_status TEXT NOT NULL,
                    evidence_gap_notes TEXT NOT NULL DEFAULT '', applicable_languages_json TEXT NOT NULL DEFAULT '[]',
                    applicable_technologies_json TEXT NOT NULL DEFAULT '[]', applicable_versions TEXT NOT NULL DEFAULT '',
                    verification_scope TEXT NOT NULL DEFAULT '', verification_environment TEXT NOT NULL DEFAULT '',
                    runtime_coverage TEXT NOT NULL DEFAULT '', unverified_external_deps_json TEXT NOT NULL DEFAULT '[]',
                    retrieval_confidence REAL NOT NULL DEFAULT 0.75, counterexamples_and_conditions_json TEXT NOT NULL DEFAULT '[]',
                    is_caution INTEGER NOT NULL DEFAULT 0, isolation_policy TEXT NOT NULL DEFAULT 'STANDARD',
                    classification_rationale TEXT NOT NULL DEFAULT '', classification_history_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE TABLE pei_knowledge_classifications (
                    knowledge_id TEXT NOT NULL, category TEXT NOT NULL, assigned_reason TEXT NOT NULL DEFAULT '', assigned_at TEXT NOT NULL
                );
                """
            )
            now_ts = _utc_now_iso()
            for r in rows:
                d = dict(r)
                eid = str(d["original_record_id"])
                audit_text = "Stage 3 owner-curated official record"
                check_blob = " ".join(
                    [
                        str(d["sanitized_title"]),
                        str(d["sanitized_problem_description"]),
                        str(d["sanitized_solution_summary"]),
                        str(d["sanitized_knowledge_content"]),
                        str(d["sanitized_known_limitations_json"]),
                        audit_text,
                    ]
                )
                if _PROJECT_TERMS_RE.search(check_blob) or _WIN_HOME_RE.search(check_blob) or _POSIX_HOME_RE.search(check_blob) or _EMAIL_RE.search(check_blob) or _SECRET_HARD_FAIL_RE.search(check_blob):
                    raise CurationSecurityError(f"Materialized official row {eid!r} failed final privacy scan.")
                dst.execute(
                    """
                    INSERT INTO experiences (
                        experience_id, root_task_id, experience_type, title, problem_description,
                        solution_summary, language, framework, verification_status, source_type,
                        source_reference, created_at, updated_at, knowledge_category, knowledge_content,
                        retrieval_metadata_json, is_failed_approach, audit_notes, project_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'official_curated', 'curated_official', ?, ?, ?, ?, ?, ?, ?, '')
                    """,
                    (
                        eid,
                        f"cur_{eid}",
                        "failed_approach" if int(d["is_caution"]) else "verified_reusable_skill",
                        d["sanitized_title"],
                        d["sanitized_problem_description"],
                        d["sanitized_solution_summary"],
                        d["language"],
                        d["framework"],
                        d["preserved_verification_status"],
                        now_ts,
                        now_ts,
                        "failed_approach" if int(d["is_caution"]) else "programming_knowledge",
                        d["sanitized_knowledge_content"],
                        d["sanitized_retrieval_metadata_json"],
                        int(d["is_caution"]),
                        audit_text,
                    ),
                )
                dst.execute(
                    """
                    INSERT INTO pei_unified_knowledge_model (
                        knowledge_id, source_project, source_milestone, unified_categories_json,
                        lifecycle_status, known_limitations_json, applicable_scope, cross_project_reusable,
                        source_provenance, updated_at, evidence_status, verification_scope,
                        is_caution, isolation_policy
                    ) VALUES (?, 'curated_official', 'MCP06_STAGE3', ?, ?, ?, ?, ?, 'curated_official', ?, ?, ?, ?, ?)
                    """,
                    (
                        eid,
                        d["sanitized_unified_categories_json"],
                        d["preserved_verification_status"],
                        d["sanitized_known_limitations_json"],
                        d["preserved_applicable_scope"],
                        int(d["cross_project_reusable"]),
                        now_ts,
                        d["preserved_evidence_status"],
                        d["preserved_verification_scope"],
                        int(d["is_caution"]),
                        d["preserved_isolation_policy"],
                    ),
                )
                dst.execute(
                    "INSERT INTO experience_evidence VALUES (?, ?, 'curation_audit', 'curated_official', ?, ?, ?)",
                    (f"ev_{eid}", eid, d["content_hash_sha256"], f"scope={d['preserved_verification_scope']}", now_ts),
                )
                for tag in json.loads(d["sanitized_tags_json"] or "[]"):
                    dst.execute("INSERT INTO experience_tags VALUES (?, ?, 'curated')", (eid, str(tag)))
                for cat in json.loads(d["sanitized_unified_categories_json"] or "[]"):
                    dst.execute(
                        "INSERT INTO pei_knowledge_classifications VALUES (?, ?, 'Stage 3 curated classification', ?)",
                        (eid, str(cat), now_ts),
                    )
            dst.commit()
            return {"materialized_approved_records": len(rows)}
        finally:
            dst.close()

    def generate_review_packet(self, out_path: Optional[Path] = None) -> Dict[str, Any]:
        """Generate a human-readable structured JSON review packet (read-only snapshot)."""
        cands = self.list_candidates()
        packet = {
            "curation_label": CURATION_LABEL,
            "generated_at_utc": _utc_now_iso(),
            "counts": self.get_counts_by_state(),
            "candidates": cands,
        }
        if out_path is not None:
            Path(out_path).parent.mkdir(parents=True, exist_ok=True)
            Path(out_path).write_text(json.dumps(packet, indent=2, ensure_ascii=False), encoding="utf-8")
        return packet
