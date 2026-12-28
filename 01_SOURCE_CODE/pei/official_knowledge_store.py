"""
DEVFORGE MCP-06 Track I (T1-3) — Strict Allowlist Official Knowledge Exporter & Read-Only Store

Enforces default-deny export of OWNER_APPROVED_OFFICIAL records ONLY across all
11 permitted knowledge entity types, zero-leak privacy/provenance validation,
deterministic gzip bundle generation, Ed25519 manifest signing, and strict
read-only (`?mode=ro` + `PRAGMA query_only=ON`) Layer-A SQLite access.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import gzip
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import tempfile
import threading
from typing import TYPE_CHECKING, Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from ceicle.experience_memory import ExperienceMemoryStore
from redactor import EventRedactor

if TYPE_CHECKING:
    from .official_signing import Ed25519KeyManager

from .official_trust_roots import (
    TrustRootRing,
    TrustVerificationResult,
    get_embedded_trust_ring,
    verify_manifest_signature,
)


SUPPORTED_KB_FORMAT_VERSION = 1

ALLOWLIST_LAYER_A_TABLES: FrozenSet[str] = frozenset(
    {
        "experiences",
        "experience_steps",
        "experience_evidence",
        "experience_tags",
        "pei_unified_knowledge_model",
        "pei_knowledge_classifications",
        "pei_knowledge_relationships",
        "pei_cross_project_patterns",
        "technology_registry",
        "tech_version_competence",
        "post_project_learning_reports",
        "official_bundle_metadata",
        "experiences_fts",
        "engineering_knowledge_fts",
    }
)

FORBIDDEN_LAYER_A_TABLES: FrozenSet[str] = frozenset(
    {
        "mcp_capture_sessions",
        "mcp_session_events",
        "mcp_session_processing_checkpoints",
        "mcp_audit_log",
        "mcp_conversation_task_captures",
        "mcp_servers",
        "mcp_external_server_policies",
        "mcp_external_discoveries",
        "mcp_acquisition_runs",
        "mcp_acquisition_schedules",
        "mcp_learning_extractions",
        "mcp_practical_evaluations",
        "mcp_schema_migrations",
        "historical_episodes",
        "historical_ingestion_checkpoints",
        "ingested_events",
        "pei_governance_decisions",
        "pei_selected_stack_state",
        "pei_language_candidates",
        "pei_knowledge_revisions",
        "k7_training_jobs",
        "k7_dataset_versions",
        "k7_evaluation_reports",
        "k7_model_versions",
        "k10_dataset_sources",
        "k10_dataset_records",
        "k10_dataset_versions_meta",
        "research_history",
        "knowledge_documents",
        "knowledge_chunks",
        "knowledge_claims",
        "knowledge_relations",
        "knowledge_tags",
        "dedup_task_index",
        "dedup_candidate_index",
        "dedup_decisions_log",
        "dedup_rejection_history",
        "ceicle_candidates",
        "experience_feedback",
        "architecture_decision_records",
        "debugging_sessions",
        "mcp05a_hygiene_audit",
    }
)

_ISOLATED_POLICIES = frozenset(
    {
        "PROJECT_ISOLATED",
        "GOVERNANCE_ISOLATED",
        "BUSINESS_DOMAIN_ISOLATED",
        "PRIVATE_OWNER",
        "ORG_SHARED",
    }
)
_ALLOWED_NON_ISOLATED_POLICIES = frozenset({"STANDARD", "CAUTION_ONLY"})
_ISOLATED_SCOPES = frozenset({"project_only", "governance_only", "insufficiently_evidenced"})
_ALLOWED_APPLICABLE_SCOPES = frozenset({"cross_project", "conditional", "stack_scoped", "caution_only"})
_ALLOWED_SECURITY_TIERS = frozenset({"STANDARD", "CAUTION_ONLY", "PUBLIC", "OFFICIAL"})
_RESTRICTED_UNIFIED_CATEGORIES = frozenset(
    {"project_specific", "governance_specific", "business_domain_specific"}
)
_ELIGIBLE_EXP_STATUSES = frozenset({"VERIFIED", "AUDITED"})
_ELIGIBLE_PATTERN_STATUSES = frozenset({"VERIFIED", "AUDITED", "INDEPENDENTLY_VERIFIED"})

_PRIVACY_DENY_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP|PRIVATE) KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{10,}")),
    ("api_key_prefix", re.compile(r"\b(?:AIza[0-9A-Za-z\-_]{12,}|sk-[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{12,}|gho_[A-Za-z0-9]{12,}|KGAT_[A-Za-z0-9]{10,}|xox[baprs]-[A-Za-z0-9\-]{10,})")),
    ("windows_user_path", re.compile(r"(?i)[A-Za-z]:\\{1,2}Users\\{1,2}[^\\/\s\"']+")),
    ("posix_home_path", re.compile(r"(?:/home/|/Users/)[A-Za-z0-9._\-]+")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("vault_or_secret_file", re.compile(r"(?i)(?:kaggle_oauth_vault|provider_credentials_vault|signing_key_vault|\.vault_key|recovery\.enc\.json)")),
    ("prompt_injection", re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions")),
)


class OfficialExportError(Exception):
    """Base error raised when an official bundle export fails cleanly."""


class OfficialExportApprovalError(OfficialExportError):
    """Raised when unapproved, incomplete, or mismatched records are encountered."""


class OfficialExportSecurityError(OfficialExportError):
    """Raised when privacy, credential, or provenance checks fail during export."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _assert_privacy_clean(text: Any, *, field_label: str) -> str:
    s = "" if text is None else str(text)
    if not s:
        return ""
    for pat_name, pat in _PRIVACY_DENY_PATTERNS:
        if pat.search(s):
            raise OfficialExportSecurityError(
                f"Privacy/security pattern {pat_name!r} matched in official export field {field_label!r}."
            )
    scrubbed, changed = EventRedactor.redact_text(s)
    if changed and scrubbed != s:
        raise OfficialExportSecurityError(
            f"EventRedactor flagged sensitive content in official export field {field_label!r}."
        )
    return s


def compute_layer_c_content_hash(
    *,
    title: str,
    problem_description: str,
    solution_summary: str,
    knowledge_content: str,
    retrieval_metadata_json: str,
    known_limitations_json: str,
    verification_status: str,
    evidence_status: str,
    isolation_policy: str,
    applicable_scope: str,
    language: str,
    framework: str,
    transformation_version: str = "2.0.0",
) -> str:
    """Compute canonical SHA-256 content binding over curated knowledge + preserved evidence fields."""
    payload = {
        "title": str(title or ""),
        "problem_description": str(problem_description or ""),
        "solution_summary": str(solution_summary or ""),
        "knowledge_content": str(knowledge_content or ""),
        "retrieval_metadata_json": str(retrieval_metadata_json or "{}"),
        "known_limitations_json": str(known_limitations_json or "[]"),
        "verification_status": str(verification_status or ""),
        "evidence_status": str(evidence_status or ""),
        "isolation_policy": str(isolation_policy or ""),
        "applicable_scope": str(applicable_scope or ""),
        "language": str(language or ""),
        "framework": str(framework or ""),
        "transformation_version": str(transformation_version or "2.0.0"),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def compute_auxiliary_entity_hash(
    entity_type: str,
    row_data: Dict[str, Any],
    *,
    transformation_version: str = "2.0.0",
) -> str:
    """Compute canonical SHA-256 content hash for non-experience Layer-A entities (Blocks #3-#7)."""
    etype = str(entity_type or "").strip().lower()
    if etype == "relationship":
        body = {
            "relationship_id": str(row_data.get("relationship_id") or ""),
            "source_knowledge_id": str(row_data.get("source_knowledge_id") or ""),
            "target_knowledge_id": str(row_data.get("target_knowledge_id") or ""),
            "relationship_type": str(row_data.get("relationship_type") or ""),
            "condition_summary": str(row_data.get("condition_summary") or ""),
            "compatibility_notes": str(row_data.get("compatibility_notes") or ""),
        }
    elif etype == "pattern":
        body = {
            "pattern_id": str(row_data.get("pattern_id") or ""),
            "title": str(row_data.get("title") or ""),
            "common_principle": str(row_data.get("common_principle") or ""),
            "implementation_differences": str(row_data.get("implementation_differences") or ""),
            "applicability_conditions": str(row_data.get("applicability_conditions") or ""),
            "counterexamples_and_limitations": str(row_data.get("counterexamples_and_limitations") or ""),
            "verification_status": str(row_data.get("verification_status") or ""),
        }
    elif etype == "technology":
        body = {
            "tech_id": str(row_data.get("tech_id") or ""),
            "name": str(row_data.get("name") or ""),
            "category": str(row_data.get("category") or ""),
            "status": str(row_data.get("status") or ""),
            "competence_level": int(row_data.get("competence_level") or 0),
            "known_limitations_json": str(row_data.get("known_limitations_json") or "[]"),
        }
    elif etype == "tech_version":
        body = {
            "version_key": str(row_data.get("version_key") or ""),
            "tech_id": str(row_data.get("tech_id") or ""),
            "major_version": str(row_data.get("major_version") or ""),
            "competence_level": int(row_data.get("competence_level") or 0),
            "status": str(row_data.get("status") or ""),
            "limitations_json": str(row_data.get("limitations_json") or "[]"),
        }
    elif etype == "learning_report":
        body = {
            "report_id": str(row_data.get("report_id") or ""),
            "project_id": str(row_data.get("project_id") or ""),
            "completion_status": str(row_data.get("completion_status") or ""),
            "report_json": str(row_data.get("report_json") or "{}"),
            "project_completed": int(row_data.get("project_completed") or 0),
        }
    else:
        raise ValueError(f"Unsupported auxiliary entity_type for hashing: {entity_type!r}")
    payload = {"entity_type": etype, "transformation_version": str(transformation_version or "2.0.0"), "body": body}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class RecordApprovalEntry:
    """Per-record content-hash-bound explicit owner approval record (Stage 3)."""

    approval_id: str
    original_record_id: str
    curated_candidate_id: str
    entity_type: str
    content_hash_sha256: str
    approved_at_utc: str
    approved_by: str
    approval_context: str
    transformation_version: str
    evidence_classification: str
    review_status: str = "APPROVED_FOR_OFFICIAL_CURATION"
    revoked: bool = False


@dataclass(frozen=True)
class OwnerApprovalManifest:
    """
    Explicit OWNER_APPROVED_OFFICIAL IDs permitted for export.
    Default is empty across every entity type (default-deny).
    When `record_approvals` or `require_content_hash_binding=True` is set,
    every exported knowledge record MUST match a non-revoked RecordApprovalEntry
    bound to its exact SHA-256 content hash.
    """

    approval_reference: str
    approved_by: str = "OWNER_ADMIN"
    approved_experience_ids: FrozenSet[str] = field(default_factory=frozenset)
    approved_unified_knowledge_ids: FrozenSet[str] = field(default_factory=frozenset)
    approved_relationship_ids: FrozenSet[str] = field(default_factory=frozenset)
    approved_pattern_ids: FrozenSet[str] = field(default_factory=frozenset)
    approved_tech_ids: FrozenSet[str] = field(default_factory=frozenset)
    approved_tech_version_keys: FrozenSet[str] = field(default_factory=frozenset)
    approved_report_ids: FrozenSet[str] = field(default_factory=frozenset)
    record_approvals: Tuple[RecordApprovalEntry, ...] = ()
    require_content_hash_binding: bool = True

    def has_any_approvals(self) -> bool:
        return bool(
            self.approved_experience_ids
            or self.approved_unified_knowledge_ids
            or self.approved_relationship_ids
            or self.approved_pattern_ids
            or self.approved_tech_ids
            or self.approved_tech_version_keys
            or self.approved_report_ids
        )

    def build_verified_hash_index(self) -> Dict[str, RecordApprovalEntry]:
        """Validate record_approvals uniqueness, authorization state, and non-revocation."""
        seen_approval_ids: set[str] = set()
        by_record_id: Dict[str, RecordApprovalEntry] = {}
        for entry in self.record_approvals:
            if not str(entry.approval_id or "").strip():
                raise OfficialExportApprovalError("RecordApprovalEntry missing approval_id.")
            if entry.approval_id in seen_approval_ids:
                raise OfficialExportApprovalError(f"Duplicate approval_id in manifest: {entry.approval_id!r}.")
            seen_approval_ids.add(entry.approval_id)
            if entry.revoked:
                raise OfficialExportApprovalError(f"Approval {entry.approval_id!r} for {entry.original_record_id!r} has been revoked.")
            if entry.review_status != "APPROVED_FOR_OFFICIAL_CURATION":
                raise OfficialExportApprovalError(
                    f"Approval {entry.approval_id!r} has non-approved review_status {entry.review_status!r}."
                )
            ctx = str(entry.approval_context or "").strip().lower()
            if (
                not ctx
                or ctx.startswith(("agent", "auto", "background", "bot", "daemon", "cron", "script"))
                or not ctx.startswith("owner")
            ):
                raise OfficialExportApprovalError(
                    f"Unauthorized approval_context {entry.approval_context!r} on {entry.approval_id!r}."
                )
            if not str(entry.approved_at_utc or "").strip() or not str(entry.content_hash_sha256 or "").strip():
                raise OfficialExportApprovalError(f"Approval {entry.approval_id!r} missing timestamp or content hash.")
            if entry.original_record_id in by_record_id:
                raise OfficialExportApprovalError(
                    f"Duplicate approval entry for original_record_id {entry.original_record_id!r}."
                )
            by_record_id[entry.original_record_id] = entry
        return by_record_id


def migrate_id_manifest_to_hash_bound(
    source_db_path: Path,
    legacy_manifest: OwnerApprovalManifest,
    *,
    approval_context: str = "owner_migrated_hash_bound",
    approved_at_utc: Optional[str] = None,
    transformation_version: str = "2.0.0",
) -> OwnerApprovalManifest:
    """
    Explicitly migrate a legacy ID-only OwnerApprovalManifest into a content-hash-bound
    manifest by reading the verified source DB (?mode=ro) and binding every approved ID
    to its exact current SHA-256 content hash.
    """
    src_p = Path(source_db_path).resolve()
    con = sqlite3.connect(f"{src_p.as_uri()}?mode=ro", uri=True, timeout=10.0)
    con.row_factory = sqlite3.Row
    ts = approved_at_utc or _utc_now_iso()
    existing_map = {e.original_record_id: e for e in legacy_manifest.record_approvals}
    entries: List[RecordApprovalEntry] = []
    seen_ids: set[str] = set()

    def _add(orig_id: str, etype: str, chash: str, ev_cls: str) -> None:
        if orig_id in seen_ids:
            return
        seen_ids.add(orig_id)
        if orig_id in existing_map:
            entries.append(existing_map[orig_id])
            return
        entries.append(
            RecordApprovalEntry(
                approval_id=f"apr_{hashlib.sha256(f'{etype}:{orig_id}:{chash}'.encode('utf-8')).hexdigest()[:12]}",
                original_record_id=orig_id,
                curated_candidate_id=f"curated_{orig_id}",
                entity_type=etype,
                content_hash_sha256=chash,
                approved_at_utc=ts,
                approved_by=legacy_manifest.approved_by,
                approval_context=approval_context,
                transformation_version=transformation_version,
                evidence_classification=ev_cls,
                review_status="APPROVED_FOR_OFFICIAL_CURATION",
                revoked=False,
            )
        )

    try:
        con.execute("PRAGMA query_only=ON;")
        for eid in sorted(legacy_manifest.approved_experience_ids):
            er = con.execute("SELECT * FROM experiences WHERE experience_id = ?", (eid,)).fetchone()
            if er is None:
                raise OfficialExportApprovalError(f"Cannot migrate missing experience {eid!r}.")
            ed = dict(er)
            ur = con.execute("SELECT * FROM pei_unified_knowledge_model WHERE knowledge_id = ?", (eid,)).fetchone()
            ud = dict(ur) if ur is not None else {}
            chash = compute_layer_c_content_hash(
                title=str(ed.get("title") or ""),
                problem_description=str(ed.get("problem_description") or ""),
                solution_summary=str(ed.get("solution_summary") or ""),
                knowledge_content=str(ed.get("knowledge_content") or ""),
                retrieval_metadata_json=str(ed.get("retrieval_metadata_json") or "{}"),
                known_limitations_json=str(ud.get("known_limitations_json") or "[]"),
                verification_status=str(ed.get("verification_status") or ""),
                evidence_status=str(ud.get("evidence_status") or ""),
                isolation_policy=str(ud.get("isolation_policy") or ""),
                applicable_scope=str(ud.get("applicable_scope") or ""),
                language=str(ed.get("language") or ""),
                framework=str(ed.get("framework") or ""),
                transformation_version=transformation_version,
            )
            etype = "experience_and_unified" if eid in legacy_manifest.approved_unified_knowledge_ids else "experience"
            _add(eid, etype, chash, f"{ed.get('verification_status','')}:{ud.get('evidence_status','')}:{ud.get('verification_scope','')}")

        for kid in sorted(legacy_manifest.approved_unified_knowledge_ids - set(legacy_manifest.approved_experience_ids)):
            ur = con.execute("SELECT * FROM pei_unified_knowledge_model WHERE knowledge_id = ?", (kid,)).fetchone()
            er = con.execute("SELECT * FROM experiences WHERE experience_id = ?", (kid,)).fetchone()
            if ur is None or er is None:
                raise OfficialExportApprovalError(f"Cannot migrate unified record {kid!r} without paired rows.")
            ud, ed = dict(ur), dict(er)
            chash = compute_layer_c_content_hash(
                title=str(ed.get("title") or ""),
                problem_description=str(ed.get("problem_description") or ""),
                solution_summary=str(ed.get("solution_summary") or ""),
                knowledge_content=str(ed.get("knowledge_content") or ""),
                retrieval_metadata_json=str(ed.get("retrieval_metadata_json") or "{}"),
                known_limitations_json=str(ud.get("known_limitations_json") or "[]"),
                verification_status=str(ed.get("verification_status") or ""),
                evidence_status=str(ud.get("evidence_status") or ""),
                isolation_policy=str(ud.get("isolation_policy") or ""),
                applicable_scope=str(ud.get("applicable_scope") or ""),
                language=str(ed.get("language") or ""),
                framework=str(ed.get("framework") or ""),
                transformation_version=transformation_version,
            )
            _add(kid, "unified_knowledge", chash, f"{ed.get('verification_status','')}:{ud.get('evidence_status','')}")

        aux_specs = (
            (legacy_manifest.approved_relationship_ids, "relationship", "pei_knowledge_relationships", "relationship_id"),
            (legacy_manifest.approved_pattern_ids, "pattern", "pei_cross_project_patterns", "pattern_id"),
            (legacy_manifest.approved_tech_ids, "technology", "technology_registry", "tech_id"),
            (legacy_manifest.approved_tech_version_keys, "tech_version", "tech_version_competence", "version_key"),
            (legacy_manifest.approved_report_ids, "learning_report", "post_project_learning_reports", "report_id"),
        )
        for id_pool, etype, table, pk in aux_specs:
            for item_id in sorted(id_pool):
                row = con.execute(f"SELECT * FROM {table} WHERE {pk} = ?", (item_id,)).fetchone()
                if row is None:
                    raise OfficialExportApprovalError(f"Cannot migrate missing {etype} {item_id!r}.")
                chash = compute_auxiliary_entity_hash(etype, dict(row), transformation_version=transformation_version)
                _add(item_id, etype, chash, f"{etype.upper()}:MIGRATED")
    finally:
        con.close()

    return OwnerApprovalManifest(
        approval_reference=legacy_manifest.approval_reference,
        approved_by=legacy_manifest.approved_by,
        approved_experience_ids=legacy_manifest.approved_experience_ids,
        approved_unified_knowledge_ids=legacy_manifest.approved_unified_knowledge_ids,
        approved_relationship_ids=legacy_manifest.approved_relationship_ids,
        approved_pattern_ids=legacy_manifest.approved_pattern_ids,
        approved_tech_ids=legacy_manifest.approved_tech_ids,
        approved_tech_version_keys=legacy_manifest.approved_tech_version_keys,
        approved_report_ids=legacy_manifest.approved_report_ids,
        record_approvals=tuple(entries),
        require_content_hash_binding=True,
    )


def _create_layer_a_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(
        """
        CREATE TABLE official_bundle_metadata (
            meta_key TEXT PRIMARY KEY,
            meta_value TEXT NOT NULL
        );

        CREATE TABLE experiences (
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
            verification_status TEXT NOT NULL DEFAULT 'VERIFIED',
            quality_score REAL NOT NULL DEFAULT 0.0,
            source_type TEXT NOT NULL DEFAULT 'official_curated',
            source_reference TEXT NOT NULL DEFAULT '',
            model_id TEXT,
            adapter_sha256 TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            knowledge_category TEXT NOT NULL DEFAULT 'programming_knowledge',
            prerequisites_json TEXT NOT NULL DEFAULT '[]',
            knowledge_content TEXT NOT NULL DEFAULT '',
            confidence REAL NOT NULL DEFAULT 0.5,
            version_context TEXT NOT NULL DEFAULT '',
            retrieval_metadata_json TEXT NOT NULL DEFAULT '{}',
            is_failed_approach INTEGER NOT NULL DEFAULT 0,
            audit_notes TEXT NOT NULL DEFAULT '',
            project_id TEXT NOT NULL DEFAULT ''
        );

        CREATE TABLE experience_steps (
            step_id TEXT PRIMARY KEY,
            experience_id TEXT NOT NULL REFERENCES experiences(experience_id) ON DELETE CASCADE,
            sequence_number INTEGER NOT NULL,
            action_type TEXT NOT NULL,
            action_description TEXT NOT NULL,
            input_summary TEXT NOT NULL DEFAULT '',
            output_summary TEXT NOT NULL DEFAULT '',
            verification_result TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE experience_evidence (
            evidence_id TEXT PRIMARY KEY,
            experience_id TEXT NOT NULL REFERENCES experiences(experience_id) ON DELETE CASCADE,
            evidence_type TEXT NOT NULL,
            artifact_reference TEXT NOT NULL DEFAULT '',
            checksum TEXT,
            verification_details TEXT NOT NULL DEFAULT '',
            timestamp TEXT NOT NULL
        );

        CREATE TABLE experience_tags (
            experience_id TEXT NOT NULL REFERENCES experiences(experience_id) ON DELETE CASCADE,
            tag TEXT NOT NULL,
            tag_type TEXT NOT NULL DEFAULT 'general',
            PRIMARY KEY (experience_id, tag, tag_type)
        );

        CREATE VIRTUAL TABLE experiences_fts USING fts5(
            experience_id UNINDEXED,
            title,
            problem_description,
            solution_summary,
            language,
            framework,
            tools_used,
            tags
        );

        CREATE VIRTUAL TABLE engineering_knowledge_fts USING fts5(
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
        );

        CREATE TABLE pei_unified_knowledge_model (
            knowledge_id TEXT PRIMARY KEY,
            source_project TEXT NOT NULL,
            source_milestone TEXT NOT NULL,
            unified_categories_json TEXT NOT NULL,
            lifecycle_status TEXT NOT NULL,
            verification_evidence TEXT NOT NULL DEFAULT '',
            known_limitations_json TEXT NOT NULL DEFAULT '[]',
            applicable_scope TEXT NOT NULL,
            cross_project_reusable INTEGER NOT NULL DEFAULT 1,
            conflict_notes TEXT NOT NULL DEFAULT '',
            source_provenance TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            evidence_references_json TEXT NOT NULL DEFAULT '[]',
            evidence_status TEXT NOT NULL DEFAULT 'COMPLETE',
            evidence_gap_notes TEXT NOT NULL DEFAULT '',
            applicable_languages_json TEXT NOT NULL DEFAULT '[]',
            applicable_technologies_json TEXT NOT NULL DEFAULT '[]',
            applicable_versions TEXT NOT NULL DEFAULT '',
            verification_scope TEXT NOT NULL DEFAULT '',
            verification_environment TEXT NOT NULL DEFAULT '',
            runtime_coverage TEXT NOT NULL DEFAULT '',
            unverified_external_deps_json TEXT NOT NULL DEFAULT '[]',
            retrieval_confidence REAL NOT NULL DEFAULT 0.5,
            counterexamples_and_conditions_json TEXT NOT NULL DEFAULT '[]',
            is_caution INTEGER NOT NULL DEFAULT 0,
            isolation_policy TEXT NOT NULL DEFAULT 'STANDARD',
            classification_rationale TEXT NOT NULL DEFAULT '',
            classification_history_json TEXT NOT NULL DEFAULT '[]'
        );

        CREATE TABLE pei_knowledge_classifications (
            knowledge_id TEXT NOT NULL REFERENCES pei_unified_knowledge_model(knowledge_id) ON DELETE CASCADE,
            category TEXT NOT NULL,
            assigned_reason TEXT NOT NULL DEFAULT '',
            assigned_at TEXT NOT NULL,
            PRIMARY KEY (knowledge_id, category)
        );

        CREATE TABLE pei_knowledge_relationships (
            relationship_id TEXT PRIMARY KEY,
            source_knowledge_id TEXT NOT NULL,
            target_knowledge_id TEXT NOT NULL,
            relationship_type TEXT NOT NULL,
            condition_summary TEXT NOT NULL DEFAULT '',
            workload_condition TEXT NOT NULL DEFAULT '',
            threat_model_condition TEXT NOT NULL DEFAULT '',
            deployment_condition TEXT NOT NULL DEFAULT '',
            compatibility_notes TEXT NOT NULL DEFAULT '',
            provenance TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );

        CREATE TABLE pei_cross_project_patterns (
            pattern_id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            domain_area TEXT NOT NULL,
            supporting_projects_json TEXT NOT NULL,
            supporting_experience_ids_json TEXT NOT NULL,
            common_principle TEXT NOT NULL,
            implementation_differences TEXT NOT NULL,
            applicability_conditions TEXT NOT NULL,
            counterexamples_and_limitations TEXT NOT NULL,
            confidence REAL NOT NULL,
            verification_status TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            pattern_kind TEXT NOT NULL DEFAULT 'invariant',
            category TEXT NOT NULL DEFAULT 'universal_engineering',
            evidence_references_json TEXT NOT NULL DEFAULT '[]',
            evidence_quality_score REAL NOT NULL DEFAULT 0.0,
            is_caution_pattern INTEGER NOT NULL DEFAULT 0,
            known_limitations_json TEXT NOT NULL DEFAULT '[]',
            last_verified_at TEXT NOT NULL DEFAULT '',
            reconciliation_review_note TEXT NOT NULL DEFAULT '',
            reconciliation_status TEXT NOT NULL DEFAULT 'VERIFIED'
        );

        CREATE TABLE technology_registry (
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
        );

        CREATE TABLE tech_version_competence (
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
        );

        CREATE TABLE post_project_learning_reports (
            report_id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            project_name TEXT NOT NULL,
            completion_status TEXT NOT NULL,
            report_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            completion_ref TEXT NOT NULL DEFAULT '',
            completion_fingerprint TEXT NOT NULL DEFAULT '',
            report_version INTEGER NOT NULL DEFAULT 1,
            project_completed INTEGER NOT NULL DEFAULT 1
        );
        """
    )


class OfficialKnowledgeExporter:
    """
    Default-deny Layer-A exporter & reproducible signed bundle builder.
    Reads source SQLite DB strictly in `?mode=ro`. Never modifies source DB.
    """

    def __init__(self, source_db_path: Path) -> None:
        self.source_db_path = Path(source_db_path)
        if not self.source_db_path.is_file():
            raise FileNotFoundError(f"Source PEI DB not found: {self.source_db_path}")

    def _open_source_ro(self) -> sqlite3.Connection:
        con = sqlite3.connect(f"{self.source_db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=10.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only=ON;")
        return con

    @staticmethod
    def _scan_row_privacy(row_dict: Dict[str, Any], entity_label: str) -> None:
        for k, v in row_dict.items():
            if v is not None:
                _assert_privacy_clean(v, field_label=f"{entity_label}.{k}")

    @staticmethod
    def _validate_experience_core_fields(eid: str, d: Dict[str, Any]) -> None:
        """Validate core lifecycle, provenance, and completeness shared by Block #1 and Block #2."""
        if str(d.get("verification_status") or "").strip().upper() not in _ELIGIBLE_EXP_STATUSES:
            raise OfficialExportApprovalError(
                f"Experience {eid!r} status {d.get('verification_status')!r} is not VERIFIED/AUDITED."
            )
        if not str(d.get("title") or "").strip() or not str(d.get("problem_description") or "").strip():
            raise OfficialExportApprovalError(f"Experience {eid!r} missing required title/problem_description.")
        src_type = str(d.get("source_type") or "").strip().lower()
        if src_type in ("community_candidate", "untrusted_external"):
            raise OfficialExportApprovalError(f"Experience {eid!r} has forbidden source_type {src_type!r}.")

    @staticmethod
    def _validate_unified_knowledge_row(
        src: sqlite3.Connection,
        kid: str,
        ud: Dict[str, Any],
    ) -> None:
        """
        Shared strict validator used by BOTH `experiences` and `pei_unified_knowledge_model` exports.
        Fails closed on non-verified lifecycle_status, isolated, missing, NULL, malformed, or
        restricted classification metadata.
        """
        raw_life = ud.get("lifecycle_status")
        life = "" if raw_life is None else str(raw_life).strip().upper()
        if not life or life not in _ELIGIBLE_EXP_STATUSES:
            raise OfficialExportSecurityError(
                f"Record {kid!r} blocked by pei_unified_knowledge_model.lifecycle_status={life or '<MISSING>'!r}; requires VERIFIED or AUDITED."
            )
        raw_pol = ud.get("isolation_policy")
        pol = "" if raw_pol is None else str(raw_pol).strip().upper()
        if not pol or pol in _ISOLATED_POLICIES or pol not in _ALLOWED_NON_ISOLATED_POLICIES:
            raise OfficialExportSecurityError(
                f"Record {kid!r} blocked by pei_unified_knowledge_model.isolation_policy={pol or '<MISSING>'!r}."
            )
        raw_scope = ud.get("applicable_scope")
        scp = "" if raw_scope is None else str(raw_scope).strip().lower()
        if not scp or scp in _ISOLATED_SCOPES or scp not in _ALLOWED_APPLICABLE_SCOPES:
            raise OfficialExportSecurityError(
                f"Record {kid!r} blocked by pei_unified_knowledge_model.applicable_scope={scp or '<MISSING>'!r}."
            )
        if str(ud.get("evidence_status") or "").strip().upper() == "INCOMPLETE_UNRESOLVED":
            raise OfficialExportApprovalError(
                f"Record {kid!r} blocked by INCOMPLETE_UNRESOLVED unified evidence."
            )

        raw_ucats = ud.get("unified_categories_json")
        if raw_ucats is None or not str(raw_ucats).strip():
            raise OfficialExportSecurityError(
                f"Ambiguous unified_categories_json on {kid!r}: NULL or empty."
            )
        try:
            u_cats = json.loads(str(raw_ucats))
        except Exception as exc:
            raise OfficialExportSecurityError(
                f"Ambiguous unified_categories_json on {kid!r}: invalid JSON."
            ) from exc
        if not isinstance(u_cats, list) or not all(isinstance(c, str) and c.strip() for c in u_cats):
            raise OfficialExportSecurityError(
                f"Ambiguous unified_categories_json on {kid!r}: expected non-empty list of strings."
            )
        restricted_cats = {c.strip().lower() for c in u_cats} & _RESTRICTED_UNIFIED_CATEGORIES
        if restricted_cats:
            raise OfficialExportSecurityError(
                f"Record {kid!r} blocked by restricted unified categories {sorted(restricted_cats)}."
            )

        has_cls = src.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pei_knowledge_classifications' LIMIT 1"
        ).fetchone()
        if has_cls:
            cls_cols = {
                str(r[1]).lower()
                for r in src.execute("PRAGMA table_info(pei_knowledge_classifications)").fetchall()
            }
            if "category" not in cls_cols or "knowledge_id" not in cls_cols:
                raise OfficialExportSecurityError(
                    f"Cannot validate classification table for {kid!r}: missing required columns."
                )
            crows = src.execute(
                "SELECT category FROM pei_knowledge_classifications WHERE knowledge_id = ?",
                (kid,),
            ).fetchall()
            for cr in crows:
                cat = "" if cr[0] is None else str(cr[0]).strip().lower()
                if not cat:
                    raise OfficialExportSecurityError(
                        f"Record {kid!r} blocked by NULL/empty category in pei_knowledge_classifications."
                    )
                if cat in _RESTRICTED_UNIFIED_CATEGORIES:
                    raise OfficialExportSecurityError(
                        f"Record {kid!r} blocked by pei_knowledge_classifications category {cat!r}."
                    )

    @staticmethod
    def _validate_retrieval_metadata(
        eid: str,
        raw_meta_json: Any,
        unified_row: Optional[Dict[str, Any]],
    ) -> None:
        """
        Traverse the complete retrieval_metadata_json document recursively and enforce
        document-wide consistency across cross_project, project_ids, isolation_policy,
        applicable_scope, and privacy/visibility markers without mutating source rows.
        """
        if raw_meta_json is None:
            raise OfficialExportSecurityError(
                f"Ambiguous retrieval_metadata_json on experience {eid!r}: SQL NULL not allowed."
            )
        if not isinstance(raw_meta_json, str):
            raise OfficialExportSecurityError(
                f"Ambiguous retrieval_metadata_json on experience {eid!r}: expected JSON text string."
            )
        if not raw_meta_json.strip():
            raise OfficialExportSecurityError(
                f"Ambiguous retrieval_metadata_json on experience {eid!r}: empty or whitespace-only metadata not allowed."
            )

        def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
            obj: Dict[str, Any] = {}
            for key, value in pairs:
                if key in obj:
                    raise OfficialExportSecurityError(
                        f"Ambiguous retrieval_metadata_json on experience {eid!r}: duplicate JSON key {key!r}."
                    )
                obj[key] = value
            return obj

        def _reject_non_rfc_constant(constant: str) -> Any:
            raise OfficialExportSecurityError(
                f"Ambiguous retrieval_metadata_json on experience {eid!r}: non-RFC JSON constant {constant!r} not allowed."
            )

        try:
            rmeta = json.loads(
                raw_meta_json,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_non_rfc_constant,
            )
        except OfficialExportSecurityError:
            raise
        except Exception as exc:
            raise OfficialExportSecurityError(
                f"Ambiguous retrieval_metadata_json on experience {eid!r}: invalid JSON."
            ) from exc
        if not isinstance(rmeta, dict):
            raise OfficialExportSecurityError(
                f"Ambiguous retrieval_metadata_json on experience {eid!r}: expected JSON object."
            )

        cross_project_vals: List[Tuple[str, bool]] = []
        project_ids_entries: List[Tuple[str, List[str]]] = []
        isolation_policy_vals: List[Tuple[str, str]] = []
        applicable_scope_vals: List[Tuple[str, str]] = []
        visibility_vals: List[Tuple[str, str]] = []

        def _walk(node: Any, path: str) -> None:
            if isinstance(node, list):
                for idx, item in enumerate(node):
                    _walk(item, f"{path}[{idx}]")
                return
            if not isinstance(node, dict):
                return

            for k, v in node.items():
                if not isinstance(k, str):
                    raise OfficialExportSecurityError(f"Ambiguous non-string key at {path} on {eid!r}.")
                kl = k.strip().lower()
                child_path = f"{path}.{k}"

                if kl == "isolation_policy":
                    if not isinstance(v, str):
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by non-string {child_path}."
                        )
                    pol = v.strip().upper()
                    if not pol or pol in _ISOLATED_POLICIES or pol not in _ALLOWED_NON_ISOLATED_POLICIES:
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by {child_path}={pol or '<EMPTY>'!r}."
                        )
                    isolation_policy_vals.append((child_path, pol))

                elif kl in ("applicable_scope", "scope"):
                    if not isinstance(v, str):
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by non-string {child_path}."
                        )
                    scp = v.strip().lower()
                    if not scp or scp in _ISOLATED_SCOPES or scp not in _ALLOWED_APPLICABLE_SCOPES:
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by {child_path}={scp or '<EMPTY>'!r}."
                        )
                    applicable_scope_vals.append((child_path, scp))

                elif kl in ("private", "is_private", "confidential", "owner_only", "internal_only", "project_only"):
                    if not isinstance(v, bool):
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by ambiguous non-bool {child_path}={v!r}."
                        )
                    if v is True:
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by {child_path}=True."
                        )

                elif kl in ("visibility", "visibility_tier", "security_tier", "classification"):
                    if not isinstance(v, str):
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by non-string {child_path}."
                        )
                    tier = v.strip().upper()
                    if not tier or tier not in _ALLOWED_SECURITY_TIERS:
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by restricted/unrecognized {child_path}={tier or '<EMPTY>'!r}."
                        )
                    visibility_vals.append((child_path, tier))

                elif kl in ("categories", "unified_categories"):
                    if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by malformed {child_path}."
                        )
                    bad_c = {x.strip().lower() for x in v} & _RESTRICTED_UNIFIED_CATEGORIES
                    if bad_c:
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by restricted {child_path} {sorted(bad_c)}."
                        )

                elif kl == "cross_project":
                    if not isinstance(v, bool):
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by ambiguous non-bool {child_path}={v!r}."
                        )
                    cross_project_vals.append((child_path, v))

                elif kl == "project_ids":
                    if not isinstance(v, list) or not all(isinstance(x, str) and x.strip() for x in v):
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by malformed {child_path}."
                        )
                    project_ids_entries.append((child_path, [x.strip() for x in v]))

                if isinstance(v, (dict, list)):
                    _walk(v, child_path)

        _walk(rmeta, "retrieval_metadata")

        # Document-wide contradiction checks across ALL occurrences
        distinct_cp = {val for _, val in cross_project_vals}
        if len(distinct_cp) > 1:
            raise OfficialExportSecurityError(
                f"Experience {eid!r} blocked by contradictory duplicate cross_project declarations: {cross_project_vals}."
            )
        distinct_pol = {val for _, val in isolation_policy_vals}
        if len(distinct_pol) > 1:
            raise OfficialExportSecurityError(
                f"Experience {eid!r} blocked by contradictory duplicate isolation_policy declarations: {isolation_policy_vals}."
            )
        if unified_row is not None and distinct_pol:
            u_pol = str(unified_row.get("isolation_policy") or "").strip().upper()
            if u_pol not in distinct_pol:
                raise OfficialExportSecurityError(
                    f"Experience {eid!r} blocked: retrieval_metadata isolation_policy {sorted(distinct_pol)} conflicts with unified policy {u_pol!r}."
                )
        distinct_scp = {val for _, val in applicable_scope_vals}
        if len(distinct_scp) > 1:
            raise OfficialExportSecurityError(
                f"Experience {eid!r} blocked by contradictory duplicate applicable_scope declarations: {applicable_scope_vals}."
            )
        if unified_row is not None and distinct_scp:
            u_scp = str(unified_row.get("applicable_scope") or "").strip().lower()
            if u_scp not in distinct_scp:
                raise OfficialExportSecurityError(
                    f"Experience {eid!r} blocked: retrieval_metadata applicable_scope {sorted(distinct_scp)} conflicts with unified scope {u_scp!r}."
                )
        distinct_vis = {val for _, val in visibility_vals}
        if len(distinct_vis) > 1:
            raise OfficialExportSecurityError(
                f"Experience {eid!r} blocked by contradictory duplicate visibility declarations: {visibility_vals}."
            )

        has_cross_false = any(val is False for _, val in cross_project_vals)
        has_cross_true = any(val is True for _, val in cross_project_vals)
        has_nonempty_pids = any(bool(lst) for _, lst in project_ids_entries)
        unified_authorizes_cross_project = (
            unified_row is not None
            and str(unified_row.get("isolation_policy") or "").strip().upper() in _ALLOWED_NON_ISOLATED_POLICIES
            and int(unified_row.get("cross_project_reusable") or 0) == 1
            and str(unified_row.get("applicable_scope") or "").strip().lower() not in _ISOLATED_SCOPES
        )

        if has_cross_false and has_nonempty_pids:
            if not unified_authorizes_cross_project:
                raise OfficialExportSecurityError(
                    f"Experience {eid!r} blocked: document contains cross_project=False alongside non-empty project_ids without unified cross-project clearance."
                )
        elif has_nonempty_pids and not has_cross_true and unified_row is None:
            raise OfficialExportSecurityError(
                f"Experience {eid!r} blocked: project_ids present without cross_project=True or unified clearance."
            )

    @classmethod
    def _assert_unified_paired_experience_allowed(
        cls,
        src: sqlite3.Connection,
        kid: str,
        unified_dict: Dict[str, Any],
    ) -> None:
        """
        Enforce reverse parity when exporting `pei_unified_knowledge_model`:
        resolve the paired `experiences` row (experience_id == knowledge_id) and require it
        to satisfy lifecycle, provenance, privacy, and retrieval metadata eligibility.
        Fail closed if missing or ambiguous.
        """
        has_exp = src.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='experiences' LIMIT 1"
        ).fetchone()
        if not has_exp:
            raise OfficialExportSecurityError(
                f"Cannot validate unified knowledge {kid!r}: missing experiences table."
            )
        erows = src.execute(
            "SELECT * FROM experiences WHERE experience_id = ?",
            (kid,),
        ).fetchall()
        if len(erows) == 0:
            raise OfficialExportSecurityError(
                f"Unified knowledge {kid!r} blocked: missing paired experiences record."
            )
        if len(erows) > 1:
            raise OfficialExportSecurityError(
                f"Unified knowledge {kid!r} blocked: ambiguous experiences cardinality ({len(erows)})."
            )
        exp_d = dict(erows[0])
        try:
            cls._validate_experience_core_fields(kid, exp_d)
        except OfficialExportApprovalError as exc:
            raise OfficialExportSecurityError(
                f"Unified knowledge {kid!r} blocked by paired experience ineligibility: {exc}"
            ) from exc
        if str(exp_d.get("retrieval_metadata_json") or "").strip() == "" and exp_d.get("retrieval_metadata_json") is None:
            raise OfficialExportSecurityError(f"Unified knowledge {kid!r} paired experience has NULL retrieval metadata.")
        cls._validate_retrieval_metadata(kid, exp_d.get("retrieval_metadata_json"), unified_dict)
        cls._scan_row_privacy(exp_d, f"paired_experience[{kid}]")

    @classmethod
    def _assert_experience_isolation_allowed(
        cls,
        src: sqlite3.Connection,
        eid: str,
        exp_dict: Dict[str, Any],
    ) -> None:
        """
        Fail closed if an experience has isolated, restricted, missing, or ambiguous
        cross-table isolation metadata in `pei_unified_knowledge_model`,
        `pei_knowledge_classifications`, or `retrieval_metadata_json`.
        """
        # 1. Verify cross-table schema is present and inspectable
        has_uk = src.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pei_unified_knowledge_model' LIMIT 1"
        ).fetchone()
        if not has_uk:
            raise OfficialExportSecurityError(
                f"Cannot validate isolation for experience {eid!r}: missing pei_unified_knowledge_model table."
            )
        uk_cols = {
            str(r[1]).lower()
            for r in src.execute("PRAGMA table_info(pei_unified_knowledge_model)").fetchall()
        }
        if "isolation_policy" not in uk_cols or "applicable_scope" not in uk_cols:
            raise OfficialExportSecurityError(
                f"Cannot validate isolation for experience {eid!r}: pei_unified_knowledge_model missing isolation columns."
            )

        # 2. Check pei_unified_knowledge_model row matching knowledge_id == experience_id
        urows = src.execute(
            "SELECT * FROM pei_unified_knowledge_model WHERE knowledge_id = ?",
            (eid,),
        ).fetchall()
        if len(urows) > 1:
            raise OfficialExportSecurityError(
                f"Ambiguous pei_unified_knowledge_model cardinality ({len(urows)}) for experience {eid!r}."
            )
        unified_dict: Optional[Dict[str, Any]] = None
        if len(urows) == 1:
            unified_dict = dict(urows[0])
            cls._validate_unified_knowledge_row(src, eid, unified_dict)
        else:
            if str(exp_dict.get("project_id") or "").strip():
                raise OfficialExportSecurityError(
                    f"Experience {eid!r} has non-empty project_id without pei_unified_knowledge_model clearance."
                )
            if str(exp_dict.get("knowledge_category") or "").strip().lower() == "project_experience":
                raise OfficialExportSecurityError(
                    f"Experience {eid!r} has unclassified 'project_experience' category without unified isolation record."
                )
            # Independently check pei_knowledge_classifications even when unified row is absent
            has_cls = src.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='pei_knowledge_classifications' LIMIT 1"
            ).fetchone()
            if has_cls:
                crows = src.execute(
                    "SELECT category FROM pei_knowledge_classifications WHERE knowledge_id = ?",
                    (eid,),
                ).fetchall()
                for cr in crows:
                    cat = "" if cr[0] is None else str(cr[0]).strip().lower()
                    if not cat or cat in _RESTRICTED_UNIFIED_CATEGORIES:
                        raise OfficialExportSecurityError(
                            f"Experience {eid!r} blocked by pei_knowledge_classifications category {cat or '<EMPTY>'!r}."
                        )

        # 3. Validate retrieval_metadata_json structurally (including nested dicts & cross_project/project_ids)
        cls._validate_retrieval_metadata(eid, exp_dict.get("retrieval_metadata_json"), unified_dict)

    def export_sqlite_snapshot(
        self,
        *,
        out_db_path: Path,
        approval: OwnerApprovalManifest,
        kb_release_version: str,
        monotonic_revision: int,
        key_id: str,
        created_at_utc: Optional[str] = None,
    ) -> Dict[str, int]:
        if not approval.approval_reference.strip():
            raise OfficialExportApprovalError("OwnerApprovalManifest requires a non-empty approval_reference.")
        if not approval.has_any_approvals():
            raise OfficialExportApprovalError(
                "Default-deny export refused: OwnerApprovalManifest has zero approved records."
            )
        if int(monotonic_revision) < 1:
            raise ValueError("monotonic_revision must be >= 1.")

        created_ts = created_at_utc or _utc_now_iso()
        src = self._open_source_ro()
        counts: Dict[str, int] = {
            "experiences": 0,
            "experience_steps": 0,
            "experience_evidence": 0,
            "experience_tags": 0,
            "unified_knowledge": 0,
            "classifications": 0,
            "relationships": 0,
            "cross_project_patterns": 0,
            "official_technologies": 0,
            "official_tech_versions": 0,
            "learning_reports": 0,
        }

        out_path = Path(out_db_path)
        if out_path.exists():
            out_path.unlink()
        out_path.parent.mkdir(parents=True, exist_ok=True)

        if not bool(approval.require_content_hash_binding):
            raise OfficialExportApprovalError(
                "Content-hash binding is mandatory for all official exports (require_content_hash_binding=False is prohibited)."
            )
        enforce_hash_binding = True
        hash_index: Dict[str, RecordApprovalEntry] = approval.build_verified_hash_index()

        dst = sqlite3.connect(str(out_path))
        dst.row_factory = sqlite3.Row
        try:
            dst.execute("PRAGMA foreign_keys=ON;")
            _create_layer_a_schema(dst)

            # 1. Experiences + linked steps + evidence + tags (strictly approved IDs only)
            exp_ids = sorted(approval.approved_experience_ids)
            if exp_ids:
                ph = ",".join("?" for _ in exp_ids)
                rows = src.execute(
                    f"SELECT * FROM experiences WHERE experience_id IN ({ph}) ORDER BY experience_id",
                    tuple(exp_ids),
                ).fetchall()
                found_ids = {str(r["experience_id"]) for r in rows}
                missing = sorted(set(exp_ids) - found_ids)
                if missing:
                    raise OfficialExportApprovalError(f"Approved experience IDs not found in source: {missing}")

                for r in rows:
                    d = dict(r)
                    eid = str(d["experience_id"])
                    self._validate_experience_core_fields(eid, d)
                    self._assert_experience_isolation_allowed(src, eid, d)
                    self._scan_row_privacy(d, f"experiences[{eid}]")
                    if enforce_hash_binding:
                        entry = hash_index.get(eid)
                        if entry is None:
                            raise OfficialExportApprovalError(
                                f"Missing content-hash-bound RecordApprovalEntry for experience {eid!r}."
                            )
                        urow_h = src.execute(
                            "SELECT * FROM pei_unified_knowledge_model WHERE knowledge_id = ?",
                            (eid,),
                        ).fetchone()
                        ud_h = dict(urow_h) if urow_h is not None else {}
                        actual_hash = compute_layer_c_content_hash(
                            title=str(d.get("title") or ""),
                            problem_description=str(d.get("problem_description") or ""),
                            solution_summary=str(d.get("solution_summary") or ""),
                            knowledge_content=str(d.get("knowledge_content") or ""),
                            retrieval_metadata_json=str(d.get("retrieval_metadata_json") or "{}"),
                            known_limitations_json=str(ud_h.get("known_limitations_json") or "[]"),
                            verification_status=str(d.get("verification_status") or ""),
                            evidence_status=str(ud_h.get("evidence_status") or ""),
                            isolation_policy=str(ud_h.get("isolation_policy") or ""),
                            applicable_scope=str(ud_h.get("applicable_scope") or ""),
                            language=str(d.get("language") or ""),
                            framework=str(d.get("framework") or ""),
                            transformation_version=entry.transformation_version,
                        )
                        if actual_hash != entry.content_hash_sha256:
                            raise OfficialExportApprovalError(
                                f"Content-hash binding mismatch on {eid!r}: expected {entry.content_hash_sha256[:16]}, got {actual_hash[:16]}."
                            )

                    dst.execute(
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
                            eid, d["root_task_id"], d.get("workflow_id"), d.get("event_id"),
                            d["experience_type"], d["title"], d["problem_description"],
                            d.get("solution_summary", ""), d.get("language", ""), d.get("framework", ""),
                            d.get("tools_used_json", "[]"), d.get("execution_environment", ""),
                            d["verification_status"], float(d.get("quality_score") or 0.0),
                            "official_curated", str(d.get("source_reference") or ""),
                            d.get("model_id"), d.get("adapter_sha256"), d["created_at"], d["updated_at"],
                            d.get("knowledge_category", "programming_knowledge"),
                            d.get("prerequisites_json", "[]"),
                            d.get("knowledge_content", ""),
                            float(d.get("confidence", 0.5)),
                            d.get("version_context", ""),
                            d.get("retrieval_metadata_json", "{}"),
                            int(d.get("is_failed_approach", 0)),
                            d.get("audit_notes", ""),
                            d.get("project_id", ""),
                        ),
                    )
                    counts["experiences"] += 1

                    # Linked steps
                    srows = src.execute(
                        "SELECT * FROM experience_steps WHERE experience_id = ? ORDER BY sequence_number, step_id",
                        (eid,),
                    ).fetchall()
                    for sr in srows:
                        sd = dict(sr)
                        self._scan_row_privacy(sd, f"experience_steps[{sd['step_id']}]")
                        dst.execute(
                            """
                            INSERT INTO experience_steps (
                                step_id, experience_id, sequence_number, action_type, action_description,
                                input_summary, output_summary, verification_result, created_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                sd["step_id"], eid, int(sd["sequence_number"]), sd["action_type"],
                                sd["action_description"], sd.get("input_summary", ""),
                                sd.get("output_summary", ""), sd.get("verification_result", ""), sd["created_at"],
                            ),
                        )
                        counts["experience_steps"] += 1

                    # Linked evidence
                    erows = src.execute(
                        "SELECT * FROM experience_evidence WHERE experience_id = ? ORDER BY evidence_id",
                        (eid,),
                    ).fetchall()
                    for er in erows:
                        ed = dict(er)
                        if not str(ed.get("evidence_type") or "").strip():
                            raise OfficialExportApprovalError(
                                f"Linked evidence {ed.get('evidence_id')!r} on {eid!r} has empty evidence_type."
                            )
                        self._scan_row_privacy(ed, f"experience_evidence[{ed['evidence_id']}]")
                        dst.execute(
                            """
                            INSERT INTO experience_evidence (
                                evidence_id, experience_id, evidence_type, artifact_reference,
                                checksum, verification_details, timestamp
                            ) VALUES (?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                ed["evidence_id"], eid, ed["evidence_type"], ed.get("artifact_reference", ""),
                                ed.get("checksum"), ed.get("verification_details", ""), ed["timestamp"],
                            ),
                        )
                        counts["experience_evidence"] += 1

                    # Linked tags
                    trows = src.execute(
                        "SELECT * FROM experience_tags WHERE experience_id = ? ORDER BY tag, tag_type",
                        (eid,),
                    ).fetchall()
                    tag_list: List[str] = []
                    for tr in trows:
                        td = dict(tr)
                        self._scan_row_privacy(td, f"experience_tags[{eid}:{td['tag']}]")
                        dst.execute(
                            "INSERT INTO experience_tags (experience_id, tag, tag_type) VALUES (?, ?, ?)",
                            (eid, td["tag"], td.get("tag_type", "general")),
                        )
                        tag_list.append(str(td["tag"]))
                        counts["experience_tags"] += 1

                    tools_txt = " ".join(json.loads(d.get("tools_used_json") or "[]"))
                    tags_txt = " ".join(tag_list)
                    dst.execute(
                        """
                        INSERT INTO experiences_fts (
                            experience_id, title, problem_description, solution_summary,
                            language, framework, tools_used, tags
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            eid, d["title"], d["problem_description"], d.get("solution_summary", ""),
                            d.get("language", ""), d.get("framework", ""), tools_txt, tags_txt,
                        ),
                    )
                    dst.execute(
                        """
                        INSERT INTO engineering_knowledge_fts (
                            experience_id, knowledge_category, title, problem_description,
                            solution_summary, knowledge_content, version_context, prerequisites,
                            language, framework, tags
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            eid,
                            d.get("knowledge_category", d["experience_type"]),
                            d["title"],
                            d["problem_description"],
                            d.get("solution_summary", ""),
                            d.get("knowledge_content", "") or d.get("solution_summary", ""),
                            d.get("version_context", ""),
                            " ".join(json.loads(d.get("prerequisites_json") or "[]")),
                            d.get("language", ""),
                            d.get("framework", ""),
                            tags_txt,
                        ),
                    )

            # 2. Unified Knowledge + linked classifications
            uk_ids = sorted(approval.approved_unified_knowledge_ids)
            if uk_ids:
                ph = ",".join("?" for _ in uk_ids)
                urows = src.execute(
                    f"SELECT * FROM pei_unified_knowledge_model WHERE knowledge_id IN ({ph}) ORDER BY knowledge_id",
                    tuple(uk_ids),
                ).fetchall()
                missing_u = sorted(set(uk_ids) - {str(r["knowledge_id"]) for r in urows})
                if missing_u:
                    raise OfficialExportApprovalError(f"Approved unified knowledge IDs missing: {missing_u}")
                for ur in urows:
                    ud = dict(ur)
                    kid = str(ud["knowledge_id"])
                    self._validate_unified_knowledge_row(src, kid, ud)
                    self._assert_unified_paired_experience_allowed(src, kid, ud)
                    self._scan_row_privacy(ud, f"pei_unified_knowledge_model[{kid}]")
                    if enforce_hash_binding:
                        u_entry = hash_index.get(kid)
                        if u_entry is None:
                            raise OfficialExportApprovalError(
                                f"Missing content-hash-bound RecordApprovalEntry for unified record {kid!r}."
                            )
                        paired_exp = src.execute(
                            "SELECT * FROM experiences WHERE experience_id = ?",
                            (kid,),
                        ).fetchone()
                        if paired_exp is None:
                            raise OfficialExportApprovalError(
                                f"Missing paired experience for unified content-hash verification on {kid!r}."
                            )
                        pe_d = dict(paired_exp)
                        u_actual_hash = compute_layer_c_content_hash(
                            title=str(pe_d.get("title") or ""),
                            problem_description=str(pe_d.get("problem_description") or ""),
                            solution_summary=str(pe_d.get("solution_summary") or ""),
                            knowledge_content=str(pe_d.get("knowledge_content") or ""),
                            retrieval_metadata_json=str(pe_d.get("retrieval_metadata_json") or "{}"),
                            known_limitations_json=str(ud.get("known_limitations_json") or "[]"),
                            verification_status=str(pe_d.get("verification_status") or ""),
                            evidence_status=str(ud.get("evidence_status") or ""),
                            isolation_policy=str(ud.get("isolation_policy") or ""),
                            applicable_scope=str(ud.get("applicable_scope") or ""),
                            language=str(pe_d.get("language") or ""),
                            framework=str(pe_d.get("framework") or ""),
                            transformation_version=u_entry.transformation_version,
                        )
                        if u_actual_hash != u_entry.content_hash_sha256:
                            raise OfficialExportApprovalError(
                                f"Content-hash mismatch on unified record {kid!r}: expected {u_entry.content_hash_sha256[:16]}, got {u_actual_hash[:16]}."
                            )
                    dst.execute(
                        """
                        INSERT INTO pei_unified_knowledge_model (
                            knowledge_id, source_project, source_milestone, unified_categories_json,
                            lifecycle_status, verification_evidence, known_limitations_json, applicable_scope,
                            cross_project_reusable, conflict_notes, source_provenance, updated_at,
                            evidence_references_json, evidence_status, evidence_gap_notes,
                            applicable_languages_json, applicable_technologies_json, applicable_versions,
                            verification_scope, verification_environment, runtime_coverage,
                            unverified_external_deps_json, retrieval_confidence,
                            counterexamples_and_conditions_json, is_caution, isolation_policy,
                            classification_rationale, classification_history_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            kid, ud["source_project"], ud["source_milestone"], ud["unified_categories_json"],
                            ud["lifecycle_status"], ud.get("verification_evidence", ""),
                            ud.get("known_limitations_json", "[]"), ud["applicable_scope"],
                            int(ud.get("cross_project_reusable", 1)), ud.get("conflict_notes", ""),
                            ud["source_provenance"], ud["updated_at"],
                            ud.get("evidence_references_json", "[]"), ud.get("evidence_status", "COMPLETE"),
                            ud.get("evidence_gap_notes", ""), ud.get("applicable_languages_json", "[]"),
                            ud.get("applicable_technologies_json", "[]"), ud.get("applicable_versions", ""),
                            ud.get("verification_scope", ""), ud.get("verification_environment", ""),
                            ud.get("runtime_coverage", ""), ud.get("unverified_external_deps_json", "[]"),
                            float(ud.get("retrieval_confidence", 0.5)),
                            ud.get("counterexamples_and_conditions_json", "[]"), int(ud.get("is_caution", 0)),
                            ud.get("isolation_policy", "STANDARD"), ud.get("classification_rationale", ""),
                            ud.get("classification_history_json", "[]"),
                        ),
                    )
                    counts["unified_knowledge"] += 1

                    crows = src.execute(
                        "SELECT * FROM pei_knowledge_classifications WHERE knowledge_id = ? ORDER BY category",
                        (kid,),
                    ).fetchall()
                    for cr in crows:
                        cd = dict(cr)
                        self._scan_row_privacy(cd, f"pei_knowledge_classifications[{kid}:{cd['category']}]")
                        dst.execute(
                            """
                            INSERT INTO pei_knowledge_classifications (
                                knowledge_id, category, assigned_reason, assigned_at
                            ) VALUES (?, ?, ?, ?)
                            """,
                            (kid, cd["category"], cd.get("assigned_reason", ""), cd["assigned_at"]),
                        )
                        counts["classifications"] += 1

            # Enforce strict hash-index coverage for additional entity IDs when content-hash binding is enabled
            if enforce_hash_binding:
                extra_ids = (
                    set(approval.approved_relationship_ids)
                    | set(approval.approved_pattern_ids)
                    | set(approval.approved_tech_ids)
                    | set(approval.approved_tech_version_keys)
                    | set(approval.approved_report_ids)
                )
                missing_hashes = sorted(x for x in extra_ids if x not in hash_index)
                if missing_hashes:
                    raise OfficialExportApprovalError(
                        f"Content-hash-bound export requires RecordApprovalEntry for entity IDs: {missing_hashes}."
                    )

            # 3. Knowledge relationships (both endpoints MUST be inside approved_unified_knowledge_ids)
            rel_ids = sorted(approval.approved_relationship_ids)
            if rel_ids:
                ph = ",".join("?" for _ in rel_ids)
                rrows = src.execute(
                    f"SELECT * FROM pei_knowledge_relationships WHERE relationship_id IN ({ph}) ORDER BY relationship_id",
                    tuple(rel_ids),
                ).fetchall()
                if len(rrows) != len(rel_ids):
                    raise OfficialExportApprovalError("One or more approved_relationship_ids were not found.")
                approved_uk_set = set(uk_ids)
                for rr in rrows:
                    rd = dict(rr)
                    rid = str(rd["relationship_id"])
                    if rd["source_knowledge_id"] not in approved_uk_set or rd["target_knowledge_id"] not in approved_uk_set:
                        raise OfficialExportApprovalError(
                            f"Relationship {rid!r} links to unapproved knowledge records; blocked."
                        )
                    self._scan_row_privacy(rd, f"pei_knowledge_relationships[{rid}]")
                    rel_entry = hash_index[rid]
                    rel_hash = compute_auxiliary_entity_hash(
                        "relationship", rd, transformation_version=rel_entry.transformation_version
                    )
                    if rel_hash != rel_entry.content_hash_sha256:
                        raise OfficialExportApprovalError(
                            f"Content-hash mismatch on relationship {rid!r}: expected {rel_entry.content_hash_sha256[:16]}, got {rel_hash[:16]}."
                        )
                    dst.execute(
                        """
                        INSERT INTO pei_knowledge_relationships (
                            relationship_id, source_knowledge_id, target_knowledge_id, relationship_type,
                            condition_summary, workload_condition, threat_model_condition,
                            deployment_condition, compatibility_notes, provenance, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rid, rd["source_knowledge_id"], rd["target_knowledge_id"], rd["relationship_type"],
                            rd.get("condition_summary", ""), rd.get("workload_condition", ""),
                            rd.get("threat_model_condition", ""), rd.get("deployment_condition", ""),
                            rd.get("compatibility_notes", ""), rd.get("provenance", ""), rd["created_at"],
                        ),
                    )
                    counts["relationships"] += 1

            # 4. Cross-project patterns (only explicitly approved + verified + no unapproved linked experience refs)
            pat_ids = sorted(approval.approved_pattern_ids)
            if pat_ids:
                ph = ",".join("?" for _ in pat_ids)
                prows = src.execute(
                    f"SELECT * FROM pei_cross_project_patterns WHERE pattern_id IN ({ph}) ORDER BY pattern_id",
                    tuple(pat_ids),
                ).fetchall()
                if len(prows) != len(pat_ids):
                    raise OfficialExportApprovalError("One or more approved_pattern_ids were not found.")
                approved_exp_set = set(exp_ids)
                for pr in prows:
                    pd = dict(pr)
                    pid = str(pd["pattern_id"])
                    if str(pd.get("verification_status") or "").upper() not in _ELIGIBLE_PATTERN_STATUSES:
                        raise OfficialExportApprovalError(
                            f"Pattern {pid!r} verification_status {pd.get('verification_status')!r} not approved for export."
                        )
                    linked_exps = json.loads(pd.get("supporting_experience_ids_json") or "[]")
                    unapproved_refs = [x for x in linked_exps if x not in approved_exp_set]
                    if unapproved_refs:
                        raise OfficialExportApprovalError(
                            f"Pattern {pid!r} references unapproved private experience IDs {unapproved_refs}."
                        )
                    self._scan_row_privacy(pd, f"pei_cross_project_patterns[{pid}]")
                    pat_entry = hash_index[pid]
                    pat_hash = compute_auxiliary_entity_hash(
                        "pattern", pd, transformation_version=pat_entry.transformation_version
                    )
                    if pat_hash != pat_entry.content_hash_sha256:
                        raise OfficialExportApprovalError(
                            f"Content-hash mismatch on pattern {pid!r}: expected {pat_entry.content_hash_sha256[:16]}, got {pat_hash[:16]}."
                        )
                    dst.execute(
                        """
                        INSERT INTO pei_cross_project_patterns (
                            pattern_id, title, domain_area, supporting_projects_json, supporting_experience_ids_json,
                            common_principle, implementation_differences, applicability_conditions,
                            counterexamples_and_limitations, confidence, verification_status, updated_at,
                            pattern_kind, category, evidence_references_json, evidence_quality_score,
                            is_caution_pattern, known_limitations_json, last_verified_at,
                            reconciliation_review_note, reconciliation_status
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            pid, pd["title"], pd["domain_area"], pd["supporting_projects_json"],
                            pd["supporting_experience_ids_json"], pd["common_principle"],
                            pd["implementation_differences"], pd["applicability_conditions"],
                            pd["counterexamples_and_limitations"], float(pd["confidence"]),
                            pd["verification_status"], pd["updated_at"],
                            pd.get("pattern_kind", "invariant"), pd.get("category", "universal_engineering"),
                            pd.get("evidence_references_json", "[]"), float(pd.get("evidence_quality_score", 0.0)),
                            int(pd.get("is_caution_pattern", 0)), pd.get("known_limitations_json", "[]"),
                            pd.get("last_verified_at", ""), pd.get("reconciliation_review_note", ""),
                            pd.get("reconciliation_status", "VERIFIED"),
                        ),
                    )
                    counts["cross_project_patterns"] += 1

            # 5. Technology registry (strictly approved tech_ids only)
            tech_ids = sorted(approval.approved_tech_ids)
            if tech_ids:
                ph = ",".join("?" for _ in tech_ids)
                trows = src.execute(
                    f"SELECT * FROM technology_registry WHERE tech_id IN ({ph}) ORDER BY tech_id",
                    tuple(tech_ids),
                ).fetchall()
                if len(trows) != len(tech_ids):
                    raise OfficialExportApprovalError("One or more approved_tech_ids were not found.")
                for tr in trows:
                    td = dict(tr)
                    tid = str(td["tech_id"])
                    if str(td.get("status") or "").upper() == "DISCOVERED":
                        raise OfficialExportApprovalError(
                            f"Technology {tid!r} is still DISCOVERED; cannot enter Official registry."
                        )
                    self._scan_row_privacy(td, f"technology_registry[{tid}]")
                    tech_entry = hash_index[tid]
                    tech_hash = compute_auxiliary_entity_hash(
                        "technology", td, transformation_version=tech_entry.transformation_version
                    )
                    if tech_hash != tech_entry.content_hash_sha256:
                        raise OfficialExportApprovalError(
                            f"Content-hash mismatch on technology {tid!r}: expected {tech_entry.content_hash_sha256[:16]}, got {tech_hash[:16]}."
                        )
                    dst.execute(
                        """
                        INSERT INTO technology_registry (
                            tech_id, name, category, parent_language, supported_versions_json,
                            discovery_source, knowledge_coverage, retrieval_available,
                            practical_eval_status, model_adaptation_status, known_limitations_json,
                            status, last_verified_at, competence_level, knowledge_categories_json,
                            evaluation_history_json, supported_use_cases_json, evidence_references_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tid, td["name"], td["category"], td.get("parent_language", ""),
                            td.get("supported_versions_json", "[]"), td.get("discovery_source", ""),
                            td.get("knowledge_coverage", "none"), int(td.get("retrieval_available", 0)),
                            td.get("practical_eval_status", "NOT_EVALUATED"),
                            td.get("model_adaptation_status", "BASE_OR_STAGE14B5_UNADAPTED"),
                            td.get("known_limitations_json", "[]"), td["status"], td.get("last_verified_at", ""),
                            int(td.get("competence_level", 0)), td.get("knowledge_categories_json", "[]"),
                            td.get("evaluation_history_json", "[]"), td.get("supported_use_cases_json", "[]"),
                            td.get("evidence_references_json", "[]"),
                        ),
                    )
                    counts["official_technologies"] += 1

            # 6. Versioned technology competence (strictly approved + parent tech approved)
            ver_keys = sorted(approval.approved_tech_version_keys)
            if ver_keys:
                ph = ",".join("?" for _ in ver_keys)
                vrows = src.execute(
                    f"SELECT * FROM tech_version_competence WHERE version_key IN ({ph}) ORDER BY version_key",
                    tuple(ver_keys),
                ).fetchall()
                if len(vrows) != len(ver_keys):
                    raise OfficialExportApprovalError("One or more approved_tech_version_keys were not found.")
                approved_tech_set = set(tech_ids)
                for vr in vrows:
                    vd = dict(vr)
                    vk = str(vd["version_key"])
                    if vd["tech_id"] not in approved_tech_set:
                        raise OfficialExportApprovalError(
                            f"Tech version {vk!r} references unapproved parent tech_id {vd['tech_id']!r}."
                        )
                    self._scan_row_privacy(vd, f"tech_version_competence[{vk}]")
                    tv_entry = hash_index[vk]
                    tv_hash = compute_auxiliary_entity_hash(
                        "tech_version", vd, transformation_version=tv_entry.transformation_version
                    )
                    if tv_hash != tv_entry.content_hash_sha256:
                        raise OfficialExportApprovalError(
                            f"Content-hash mismatch on tech_version {vk!r}: expected {tv_entry.content_hash_sha256[:16]}, got {tv_hash[:16]}."
                        )
                    dst.execute(
                        """
                        INSERT INTO tech_version_competence (
                            version_key, tech_id, major_version, competence_level, status,
                            runtime_verified, oracle_sha256, eval_id, regression_warning,
                            regression_notes, evidence_refs_json, limitations_json, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            vk, vd["tech_id"], vd["major_version"], int(vd.get("competence_level", 0)),
                            vd["status"], int(vd.get("runtime_verified", 0)), vd.get("oracle_sha256", ""),
                            vd.get("eval_id", ""), int(vd.get("regression_warning", 0)),
                            vd.get("regression_notes", ""), vd.get("evidence_refs_json", "[]"),
                            vd.get("limitations_json", "[]"), vd.get("updated_at", ""),
                        ),
                    )
                    counts["official_tech_versions"] += 1

            # 7. Post-project learning reports (strictly approved & completed)
            rep_ids = sorted(approval.approved_report_ids)
            if rep_ids:
                ph = ",".join("?" for _ in rep_ids)
                rprows = src.execute(
                    f"SELECT * FROM post_project_learning_reports WHERE report_id IN ({ph}) ORDER BY report_id",
                    tuple(rep_ids),
                ).fetchall()
                if len(rprows) != len(rep_ids):
                    raise OfficialExportApprovalError("One or more approved_report_ids were not found.")
                for rpr in rprows:
                    rpd = dict(rpr)
                    rpid = str(rpd["report_id"])
                    if int(rpd.get("project_completed", 0)) != 1:
                        raise OfficialExportApprovalError(f"Learning report {rpid!r} is incomplete (`project_completed != 1`).")
                    self._scan_row_privacy(rpd, f"post_project_learning_reports[{rpid}]")
                    rep_entry = hash_index[rpid]
                    rep_hash = compute_auxiliary_entity_hash(
                        "learning_report", rpd, transformation_version=rep_entry.transformation_version
                    )
                    if rep_hash != rep_entry.content_hash_sha256:
                        raise OfficialExportApprovalError(
                            f"Content-hash mismatch on learning_report {rpid!r}: expected {rep_entry.content_hash_sha256[:16]}, got {rep_hash[:16]}."
                        )
                    dst.execute(
                        """
                        INSERT INTO post_project_learning_reports (
                            report_id, project_id, project_name, completion_status, report_json,
                            created_at, completion_ref, completion_fingerprint, report_version, project_completed
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rpid, rpd["project_id"], rpd["project_name"], rpd["completion_status"],
                            rpd["report_json"], rpd["created_at"], rpd.get("completion_ref", ""),
                            rpd.get("completion_fingerprint", ""), int(rpd.get("report_version", 1)), 1,
                        ),
                    )
                    counts["learning_reports"] += 1

            # 8. Embedded Layer-A release metadata + verify zero forbidden tables exist
            meta_rows = {
                "kb_format_version": str(SUPPORTED_KB_FORMAT_VERSION),
                "kb_release_version": str(kb_release_version),
                "monotonic_revision": str(int(monotonic_revision)),
                "key_id": str(key_id),
                "approval_reference": approval.approval_reference,
                "approved_by": approval.approved_by,
                "created_at_utc": created_ts,
            }
            for mk, mv in sorted(meta_rows.items()):
                dst.execute(
                    "INSERT INTO official_bundle_metadata (meta_key, meta_value) VALUES (?, ?)",
                    (mk, mv),
                )
            dst.commit()

            # Verify strictly no forbidden table exists in output
            actual_tables = {
                str(r[0])
                for r in dst.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            leaked_tables = actual_tables & FORBIDDEN_LAYER_A_TABLES
            if leaked_tables:
                raise OfficialExportSecurityError(f"Forbidden tables detected in Layer-A SQLite DB: {sorted(leaked_tables)}")
            integ = str(dst.execute("PRAGMA integrity_check").fetchone()[0])
            if integ != "ok":
                raise OfficialExportError(f"Exported Layer-A SQLite integrity check failed: {integ!r}")
        except Exception:
            dst.close()
            if out_path.exists():
                out_path.unlink()
            raise
        finally:
            src.close()
        dst.close()

        # Compact deterministically into non-WAL clean SQLite image
        vcon = sqlite3.connect(str(out_path))
        vcon.execute("PRAGMA journal_mode=DELETE;")
        vcon.execute("VACUUM;")
        vcon.close()
        return counts

    def build_signed_release_bundle(
        self,
        *,
        out_dir: Path,
        approval: OwnerApprovalManifest,
        key_manager: "Ed25519KeyManager",
        kb_release_version: str,
        monotonic_revision: int,
        min_devforge_version: str = "0.6.0",
        max_devforge_version: str = "",
        changelog_summary: str = "",
        revocation_compatibility: str = "embedded_trust_roots_v1",
        evidence_policy: str = "strict_evidence_status_preserved",
        content_policy: str = "sanitized_owner_approved_official_only",
        trust_ring: Optional[TrustRootRing] = None,
        created_at_utc: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Export, compress deterministically, build manifest.json + release_manifest.json, sign via Ed25519, and verify."""
        pub_meta = key_manager.read_public_metadata()
        if not pub_meta or not pub_meta.get("key_id"):
            raise OfficialExportError("Active DPAPI signing key vault must be initialized before export.")
        key_id = str(pub_meta["key_id"])
        created_ts = created_at_utc or _utc_now_iso()

        target_dir = Path(out_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        bundle_name = f"devforge-official-kb-{kb_release_version}.db.gz"
        gz_path = target_dir / bundle_name
        man_path = target_dir / "manifest.json"
        rel_man_path = target_dir / "release_manifest.json"
        sig_path = target_dir / "manifest.json.sig"
        sums_path = target_dir / "SHA256SUMS.txt"

        with tempfile.TemporaryDirectory() as td:
            raw_db = Path(td) / "official_knowledge.db"
            counts = self.export_sqlite_snapshot(
                out_db_path=raw_db,
                approval=approval,
                kb_release_version=kb_release_version,
                monotonic_revision=monotonic_revision,
                key_id=key_id,
                created_at_utc=created_ts,
            )
            raw_bytes = raw_db.read_bytes()
            raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()

            with open(gz_path, "wb") as raw_fh:
                with gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gzf:
                    gzf.write(raw_bytes)
                raw_fh.flush()
            gz_bytes = gz_path.read_bytes()
            gz_sha256 = hashlib.sha256(gz_bytes).hexdigest()

        manifest: Dict[str, Any] = {
            "manifest_format_version": 1,
            "kb_format_version": SUPPORTED_KB_FORMAT_VERSION,
            "kb_release_version": str(kb_release_version),
            "monotonic_revision": int(monotonic_revision),
            "created_at_utc": created_ts,
            "key_id": key_id,
            "min_devforge_version": str(min_devforge_version),
            "max_devforge_version": str(max_devforge_version),
            "bundle_filename": bundle_name,
            "bundle_sha256": gz_sha256,
            "uncompressed_db_sha256": raw_sha256,
            "approval_reference": approval.approval_reference,
            "approved_by": approval.approved_by,
            "content_hash_bound": bool(approval.require_content_hash_binding or approval.record_approvals),
            "revocation_compatibility": str(revocation_compatibility),
            "evidence_policy": str(evidence_policy),
            "content_policy": str(content_policy),
            "record_counts": counts,
            "changelog_summary": str(changelog_summary),
            "release_notes": str(changelog_summary),
        }
        sig_b64 = key_manager.sign_manifest(manifest)

        ring = trust_ring
        if ring is None:
            ring = get_embedded_trust_ring()
        ver: TrustVerificationResult = verify_manifest_signature(manifest, sig_b64, trust_ring=ring)

        man_text = json.dumps(manifest, indent=2, sort_keys=True)
        man_bytes = man_text.encode("utf-8")
        sig_bytes = (sig_b64.strip() + "\n").encode("utf-8")
        man_path.write_bytes(man_bytes)
        rel_man_path.write_bytes(man_bytes)
        sig_path.write_bytes(sig_bytes)

        man_sha = hashlib.sha256(man_path.read_bytes()).hexdigest()
        sig_sha = hashlib.sha256(sig_path.read_bytes()).hexdigest()
        sums_path.write_bytes(
            (
                f"{gz_sha256}  {bundle_name}\n"
                f"{man_sha}  manifest.json\n"
                f"{man_sha}  release_manifest.json\n"
                f"{sig_sha}  manifest.json.sig\n"
            ).encode("utf-8"),
        )
        return {
            "bundle_dir": str(target_dir),
            "bundle_path": str(gz_path),
            "manifest_path": str(man_path),
            "release_manifest_path": str(rel_man_path),
            "signature_path": str(sig_path),
            "sha256sums_path": str(sums_path),
            "manifest": manifest,
            "verification": asdict(ver),
        }


def verify_signed_bundle_directory(
    bundle_dir: Path,
    *,
    trust_ring: Optional[TrustRootRing] = None,
) -> Dict[str, Any]:
    """Independently verify signature, compressed + uncompressed SHA-256, and SQLite integrity."""
    bdir = Path(bundle_dir)
    man_path = bdir / "manifest.json"
    rel_man_path = bdir / "release_manifest.json"
    if not man_path.is_file() and rel_man_path.is_file():
        man_path = rel_man_path
    sig_path = bdir / "manifest.json.sig"
    if not man_path.is_file() or not sig_path.is_file():
        raise OfficialExportError(f"Signed bundle missing manifest.json or manifest.json.sig in {bdir}")

    manifest = json.loads(man_path.read_text(encoding="utf-8"))
    if rel_man_path.is_file() and man_path != rel_man_path:
        rel_manifest = json.loads(rel_man_path.read_text(encoding="utf-8"))
        if rel_manifest != manifest:
            raise OfficialExportSecurityError("release_manifest.json diverges from manifest.json.")
    sig_b64 = sig_path.read_text(encoding="utf-8").strip()
    ver = verify_manifest_signature(manifest, sig_b64, trust_ring=trust_ring)

    bundle_filename = str(manifest.get("bundle_filename") or "")
    gz_path = bdir / bundle_filename
    if not gz_path.is_file():
        raise OfficialExportError(f"Bundle payload missing: {gz_path}")
    actual_gz_sha = hashlib.sha256(gz_path.read_bytes()).hexdigest()
    if actual_gz_sha != manifest.get("bundle_sha256"):
        raise OfficialExportSecurityError(
            f"CHECKSUM_MISMATCH on {bundle_filename}: expected {manifest.get('bundle_sha256')}, got {actual_gz_sha}"
        )

    raw_bytes = gzip.decompress(gz_path.read_bytes())
    actual_raw_sha = hashlib.sha256(raw_bytes).hexdigest()
    if actual_raw_sha != manifest.get("uncompressed_db_sha256"):
        raise OfficialExportSecurityError(
            f"CHECKSUM_MISMATCH on uncompressed DB: expected {manifest.get('uncompressed_db_sha256')}, got {actual_raw_sha}"
        )

    with tempfile.TemporaryDirectory() as td:
        probe_db = Path(td) / "probe.db"
        probe_db.write_bytes(raw_bytes)
        con = sqlite3.connect(f"{probe_db.resolve().as_uri()}?mode=ro", uri=True)
        try:
            con.execute("PRAGMA query_only=ON;")
            if str(con.execute("PRAGMA integrity_check").fetchone()[0]) != "ok":
                raise OfficialExportError("Decompressed SQLite failed PRAGMA integrity_check.")
            tables = {str(r[0]) for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            leaked = tables & FORBIDDEN_LAYER_A_TABLES
            if leaked:
                raise OfficialExportSecurityError(f"Forbidden tables found inside bundle DB: {sorted(leaked)}")
        finally:
            con.close()

    return {
        "verified": True,
        "manifest": manifest,
        "verification": asdict(ver),
    }


class OfficialKnowledgeStore:
    """Strict read-only wrapper over an installed immutable Layer-A `official_knowledge.db`."""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 10000) -> None:
        self.db_path = Path(db_path)
        self.memory = ExperienceMemoryStore(
            db_path=self.db_path,
            read_only=True,
            busy_timeout_ms=busy_timeout_ms,
        )
        self._lock = threading.RLock()
        self.metadata = self._read_bundle_metadata()

    def _read_bundle_metadata(self) -> Dict[str, str]:
        if not self.memory.has_table("official_bundle_metadata"):
            return {}
        with self.memory.lock:
            rows = self.memory.connection.execute(
                "SELECT meta_key, meta_value FROM official_bundle_metadata"
            ).fetchall()
            return {str(r[0]): str(r[1]) for r in rows}

    def close(self) -> None:
        self.memory.close()
