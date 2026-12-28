"""
DEVFORGE MCP-06 Stage 3 — Owner Review, Approval Manifest & Content-Hash Binding Tests
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_curation import (  # noqa: E402
    CURATION_LABEL,
    ContentHashMismatchError,
    CurationSecurityError,
    CurationStagingStore,
    DuplicateApprovalError,
    UnauthorizedApprovalError,
    sanitize_layer_b_record,
)
from pei.official_knowledge_store import (  # noqa: E402
    OfficialExportApprovalError,
    OfficialExportSecurityError,
    OfficialKnowledgeExporter,
    OwnerApprovalManifest,
    RecordApprovalEntry,
)
from pei.post_project_report import PostProjectLearningReportGenerator  # noqa: E402
from pei.technology_registry import TechnologyRegistry  # noqa: E402


def _seed_layer_b_clone(db_path: Path) -> ExperienceMemoryStore:
    mem = ExperienceMemoryStore(db_path=db_path, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)

    # 1. Valid candidate with historical project ref
    mem.upsert_experience(
        experience_id="exp_sp_pbkdf2_mutex_lockout",
        root_task_id="t1",
        experience_type="security_hardening",
        knowledge_category="security_knowledge",
        title="SellerPilot Hardening: 600k PBKDF2-SHA256 + Mutex",
        problem_description="Numeric PIN brute-force on FastAPI backend.",
        solution_summary="Enforce 600k PBKDF2 + mutex + WAL lockout.",
        knowledge_content="Enforce 600k PBKDF2 + mutex + WAL lockout.",
        language="Python",
        framework="FastAPI",
        verification_status="AUDITED",
        source_type="historical_curriculum",
        project_id="sellerpilot",
        tags=["pbkdf2", "sellerpilot", "security"],
    )
    mem.add_evidence("exp_sp_pbkdf2_mutex_lockout", evidence_type="audit", artifact_reference="GitHub/SellerPilot/security.py")
    with mem.lock, mem.connection:
        mem.connection.execute(
            """
            INSERT INTO pei_unified_knowledge_model (
                knowledge_id, source_project, source_milestone, unified_categories_json,
                lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                updated_at, evidence_status, verification_scope, isolation_policy, known_limitations_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "exp_sp_pbkdf2_mutex_lockout",
                "sellerpilot",
                "PEI-03",
                '["security_pattern", "universal_engineering"]',
                "AUDITED",
                "cross_project",
                1,
                "GitHub/SellerPilot/security.py",
                "2026-12-27T00:00:00Z",
                "COMPLETE",
                "PYTHON_FASTAPI_SQLITE_LOCAL_VERIFIED",
                "STANDARD",
                "[]",
            ),
        )

    # 2. Static-audit-only record (evidence & static limitations must NOT be upgraded)
    mem.upsert_experience(
        experience_id="exp_bz_immutable_ledger_bigint",
        root_task_id="t2",
        experience_type="financial_architecture",
        knowledge_category="architecture_decision",
        title="BizNexus Financial Safety: Append-Only BIGINT Ledger",
        problem_description="Float rounding drift.",
        solution_summary="Use BIGINT minor units and deferrable DB triggers.",
        knowledge_content="Use BIGINT minor units and deferrable DB triggers.",
        language="SQL",
        framework="PostgreSQL",
        verification_status="AUDITED",
        source_type="historical_curriculum",
        project_id="biznexus",
        tags=["biznexus", "ledger"],
    )
    mem.add_evidence("exp_bz_immutable_ledger_bigint", evidence_type="audit", artifact_reference="packages/db/0008.sql")
    with mem.lock, mem.connection:
        mem.connection.execute(
            """
            INSERT INTO pei_unified_knowledge_model (
                knowledge_id, source_project, source_milestone, unified_categories_json,
                lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                updated_at, evidence_status, verification_scope, isolation_policy, known_limitations_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "exp_bz_immutable_ledger_bigint",
                "biznexus_p0_p8",
                "PEI-04",
                '["architecture_pattern", "database_specific"]',
                "AUDITED",
                "cross_project",
                1,
                "packages/db/0008.sql",
                "2026-12-27T00:00:00Z",
                "COMPLETE",
                "HOST_TOOLCHAIN_ABSENT_STATIC_AUDIT_ONLY",
                "STANDARD",
                '["Target PG17 unavailable locally."]',
            ),
        )
    return mem


def test_stage3_curation_staging_hash_binding_invalidation_and_revocation(tmp_path: Path) -> None:
    layer_b = tmp_path / "personal_pei.db"
    mem = _seed_layer_b_clone(layer_b)
    mem.close()
    layer_b_sha_before = hashlib.sha256(layer_b.read_bytes()).hexdigest()

    staging = CurationStagingStore(tmp_path / "curation_staging.db")
    staged = staging.prepare_from_layer_b(
        layer_b,
        target_ids=frozenset({"exp_sp_pbkdf2_mutex_lockout", "exp_bz_immutable_ledger_bigint"}),
    )
    assert staged["counts"]["TOTAL"] == 2
    assert staged["counts"]["PENDING_OWNER_REVIEW"] == 2
    assert staged["counts"]["APPROVED_FOR_OFFICIAL_CURATION"] == 0

    # Personal Layer B untouched
    assert hashlib.sha256(layer_b.read_bytes()).hexdigest() == layer_b_sha_before

    cands = staging.list_candidates()
    c1 = next(c for c in cands if c["original_record_id"] == "exp_sp_pbkdf2_mutex_lockout")
    c2 = next(c for c in cands if c["original_record_id"] == "exp_bz_immutable_ledger_bigint")
    assert c1["curation_label"] == CURATION_LABEL
    assert "SellerPilot" not in c1["sanitized_title"]
    assert "BizNexus" not in c2["sanitized_title"]
    assert c2["preserved_verification_status"] == "AUDITED"
    assert c2["preserved_verification_scope"] == "HOST_TOOLCHAIN_ABSENT_STATIC_AUDIT_ONLY"
    assert "Target PG17 unavailable locally." in c2["sanitized_known_limitations_json"]

    # Missing approvals cannot produce manifest
    with pytest.raises(OfficialExportApprovalError):
        staging.build_owner_approval_manifest(approval_reference="APR-NONE")

    # Background agent/automated approval rejected
    with pytest.raises(UnauthorizedApprovalError):
        staging.record_owner_decision(
            curated_candidate_id=c1["curated_candidate_id"],
            decision="APPROVED_FOR_OFFICIAL_CURATION",
            expected_content_hash=c1["content_hash_sha256"],
            reviewed_by="background_agent",
            owner_context="agent:auto_approve",
        )

    # Wrong candidate ID, wrong source ID, and wrong content hash rejected
    with pytest.raises(KeyError):
        staging.record_owner_decision(
            curated_candidate_id="curated_missing",
            decision="APPROVED_FOR_OFFICIAL_CURATION",
            expected_content_hash=c1["content_hash_sha256"],
            owner_context="owner_interactive",
        )
    with pytest.raises(ContentHashMismatchError):
        staging.record_owner_decision(
            curated_candidate_id=c1["curated_candidate_id"],
            decision="APPROVED_FOR_OFFICIAL_CURATION",
            expected_content_hash=c1["content_hash_sha256"],
            expected_original_record_id="wrong_source_id",
            owner_context="owner_interactive",
        )
    with pytest.raises(ContentHashMismatchError):
        staging.record_owner_decision(
            curated_candidate_id=c1["curated_candidate_id"],
            decision="APPROVED_FOR_OFFICIAL_CURATION",
            expected_content_hash="0" * 64,
            owner_context="owner_interactive",
        )

    # Explicit owner approval succeeds with exact content hash
    apr = staging.record_owner_decision(
        curated_candidate_id=c1["curated_candidate_id"],
        decision="APPROVED_FOR_OFFICIAL_CURATION",
        expected_content_hash=c1["content_hash_sha256"],
        reviewed_by="OWNER_ADMIN",
        owner_context="owner_cli_interactive",
        review_note="Reviewed sanitized text",
    )
    assert apr["owner_approved"] is True

    # Duplicate active approval rejected
    with pytest.raises(DuplicateApprovalError):
        staging.record_owner_decision(
            curated_candidate_id=c1["curated_candidate_id"],
            decision="APPROVED_FOR_OFFICIAL_CURATION",
            expected_content_hash=c1["content_hash_sha256"],
            reviewed_by="OWNER_ADMIN",
            owner_context="owner_cli_interactive",
        )

    # Editing sanitized content automatically invalidates prior approval
    edited = staging.edit_sanitized_candidate(
        c1["curated_candidate_id"],
        sanitized_title="Credential Hardening: 600k PBKDF2-SHA256 Revised",
    )
    assert edited["owner_approved"] == 0
    assert edited["review_state"] == "CHANGES_REQUESTED"
    assert edited["invalidated_prior_approvals"] == 1
    with pytest.raises(OfficialExportApprovalError):
        staging.build_owner_approval_manifest(approval_reference="APR-STALE")

    # Re-approve updated hash, verify manifest -> materialize -> export succeeds
    c1_new = staging.get_candidate(c1["curated_candidate_id"])
    assert c1_new is not None
    staging.record_owner_decision(
        curated_candidate_id=c1_new["curated_candidate_id"],
        decision="APPROVED_FOR_OFFICIAL_CURATION",
        expected_content_hash=c1_new["content_hash_sha256"],
        reviewed_by="OWNER_ADMIN",
        owner_context="owner_desktop_interactive",
    )
    man = staging.build_owner_approval_manifest(approval_reference="APR-STAGE3-TEST")
    mat_db = tmp_path / "materialized_source.db"
    staging.materialize_sanitized_export_source(mat_db)

    out_ok = tmp_path / "layer_a_ok.db"
    counts = OfficialKnowledgeExporter(mat_db).export_sqlite_snapshot(
        out_db_path=out_ok,
        approval=man,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        key_id="k1",
    )
    assert counts["experiences"] == 1

    # Tampering materialized DB row post-approval fails exporter content-hash check
    tcon = sqlite3.connect(str(mat_db))
    tcon.execute("UPDATE experiences SET title = 'TAMPERED TITLE' WHERE experience_id = 'exp_sp_pbkdf2_mutex_lockout'")
    tcon.commit()
    tcon.close()
    with pytest.raises(OfficialExportApprovalError):
        OfficialKnowledgeExporter(mat_db).export_sqlite_snapshot(
            out_db_path=tmp_path / "layer_a_tampered.db",
            approval=man,
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )

    # Revoking approval resets owner_approved=0 and preserves audit history
    rev = staging.revoke_approval(c1_new["curated_candidate_id"], reason="Superseded")
    assert rev["owner_approved"] is False
    assert rev["revoked_count"] == 1
    hist = staging.get_audit_history(c1_new["curated_candidate_id"])
    actions = [h["action"] for h in hist]
    assert "CANDIDATE_STAGED" in actions
    assert "EDITED_AND_INVALIDATED_APPROVALS" in actions
    assert "APPROVAL_REVOKED" in actions
    assert hashlib.sha256(layer_b.read_bytes()).hexdigest() == layer_b_sha_before


def test_stage3_privacy_gate_blocks_sensitive_leak_on_sanitize() -> None:
    with pytest.raises(CurationSecurityError):
        sanitize_layer_b_record(
            {
                "experience_id": "exp_bad_leak",
                "title": r"Leak C:\Users\Anas\Desktop\secret.txt",
                "problem_description": "Contains local path",
                "solution_summary": "None",
                "knowledge_content": "None",
                "verification_status": "AUDITED",
                "language": "Python",
                "framework": "",
            },
            {
                "knowledge_id": "exp_bad_leak",
                "evidence_status": "COMPLETE",
                "verification_scope": "LOCAL_AUDIT_ONLY",
                "isolation_policy": "STANDARD",
                "applicable_scope": "cross_project",
                "known_limitations_json": "[]",
            },
            [],
        )


def test_stage3_audit_patch_regressions(tmp_path: Path) -> None:
    layer_b = tmp_path / "layer_b_reg.db"
    mem = _seed_layer_b_clone(layer_b)
    mem.close()

    cid = "exp_sp_pbkdf2_mutex_lockout"
    staging = CurationStagingStore(tmp_path / "curation_staging.db")
    staging.prepare_from_layer_b(layer_b, target_ids=frozenset({cid}))
    cand = next(c for c in staging.list_candidates() if c["original_record_id"] == cid)
    curated_id = cand["curated_candidate_id"]

    # 1. Non-owner context fails closed
    with pytest.raises(UnauthorizedApprovalError):
        staging.record_owner_decision(
            curated_candidate_id=curated_id,
            decision="APPROVED_FOR_OFFICIAL_CURATION",
            expected_content_hash=cand["content_hash_sha256"],
            reviewed_by="OWNER_ADMIN",
            owner_context="automated_batch",
        )

    # Approve legitimately
    staging.record_owner_decision(
        curated_candidate_id=curated_id,
        decision="APPROVED_FOR_OFFICIAL_CURATION",
        expected_content_hash=cand["content_hash_sha256"],
        reviewed_by="OWNER_ADMIN",
        owner_context="owner_cli_interactive",
    )

    # 2. Tampering owner_approved=1 without active review record must fail closed
    scon = sqlite3.connect(str(tmp_path / "curation_staging.db"))
    scon.execute("UPDATE curation_review_records SET revoked = 1 WHERE curated_candidate_id = ?", (curated_id,))
    scon.commit()
    scon.close()
    mat_empty = tmp_path / "mat_inactive.db"
    with pytest.raises(OfficialExportApprovalError):
        staging.materialize_sanitized_export_source(mat_empty)

    # Restore active review and verify independent unified_knowledge hash binding
    scon = sqlite3.connect(str(tmp_path / "curation_staging.db"))
    scon.execute("UPDATE curation_review_records SET revoked = 0 WHERE curated_candidate_id = ?", (curated_id,))
    scon.commit()
    scon.close()
    man_real = staging.build_owner_approval_manifest(approval_reference="APR-REG-BASE")
    base_entry = man_real.record_approvals[0]
    mat_ok = tmp_path / "mat_ok.db"
    staging.materialize_sanitized_export_source(mat_ok)

    # 3. Missing RecordApprovalEntry for approved_unified_knowledge_ids when require_content_hash_binding=True must reject
    manifest_missing_uni = OwnerApprovalManifest(
        approved_by="OWNER_ADMIN",
        approval_reference="APR-REG-UNI",
        approved_unified_knowledge_ids=frozenset({cid}),
        record_approvals=(
            RecordApprovalEntry(
                approval_id=base_entry.approval_id,
                original_record_id="other_unrelated_id",
                curated_candidate_id=base_entry.curated_candidate_id,
                entity_type="unified_knowledge",
                content_hash_sha256=base_entry.content_hash_sha256,
                approved_at_utc=base_entry.approved_at_utc,
                approved_by="OWNER_ADMIN",
                approval_context="owner_cli_interactive",
                transformation_version=base_entry.transformation_version,
                evidence_classification=base_entry.evidence_classification,
                review_status="APPROVED_FOR_OFFICIAL_CURATION",
                revoked=False,
            ),
        ),
        require_content_hash_binding=True,
    )
    with pytest.raises(OfficialExportApprovalError):
        OfficialKnowledgeExporter(mat_ok).export_sqlite_snapshot(
            out_db_path=tmp_path / "bad_uni.db",
            approval=manifest_missing_uni,
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )

    # 4. Mismatched unified_knowledge hash fails closed
    manifest_bad_uni_hash = OwnerApprovalManifest(
        approved_by="OWNER_ADMIN",
        approval_reference="APR-REG-UNI-BAD",
        approved_unified_knowledge_ids=frozenset({cid}),
        record_approvals=(
            RecordApprovalEntry(
                approval_id=base_entry.approval_id,
                original_record_id=cid,
                curated_candidate_id=base_entry.curated_candidate_id,
                entity_type="unified_knowledge",
                content_hash_sha256="f" * 64,
                approved_at_utc=base_entry.approved_at_utc,
                approved_by="OWNER_ADMIN",
                approval_context="owner_cli_interactive",
                transformation_version=base_entry.transformation_version,
                evidence_classification=base_entry.evidence_classification,
                review_status="APPROVED_FOR_OFFICIAL_CURATION",
                revoked=False,
            ),
        ),
        require_content_hash_binding=True,
    )
    with pytest.raises(OfficialExportApprovalError):
        OfficialKnowledgeExporter(mat_ok).export_sqlite_snapshot(
            out_db_path=tmp_path / "bad_uni_hash.db",
            approval=manifest_bad_uni_hash,
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )

    # 5. Valid unified_knowledge-only hash-bound export succeeds cleanly
    manifest_ok_uni = OwnerApprovalManifest(
        approved_by="OWNER_ADMIN",
        approval_reference="APR-REG-UNI-OK",
        approved_unified_knowledge_ids=frozenset({cid}),
        record_approvals=(base_entry,),
        require_content_hash_binding=True,
    )
    counts_ok = OfficialKnowledgeExporter(mat_ok).export_sqlite_snapshot(
        out_db_path=tmp_path / "ok_uni.db",
        approval=manifest_ok_uni,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        key_id="k1",
    )
    assert counts_ok["unified_knowledge"] == 1
