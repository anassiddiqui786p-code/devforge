"""
DEVFORGE MCP-06 Track I (T1-3) — Strict Allowlist Exporter & Owner-Approval Gate Tests
"""

from __future__ import annotations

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
from pei.official_knowledge_store import (  # noqa: E402
    FORBIDDEN_LAYER_A_TABLES,
    OfficialExportApprovalError,
    OfficialExportSecurityError,
    OfficialKnowledgeExporter,
    OfficialKnowledgeStore,
    OwnerApprovalManifest,
    migrate_id_manifest_to_hash_bound,
    verify_signed_bundle_directory,
)
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import TrustRootEntry, TrustRootRing  # noqa: E402
from pei.post_project_report import PostProjectLearningReportGenerator  # noqa: E402
from pei.technology_registry import TechnologyRegistry  # noqa: E402


def _seed_mixed_source_db(db_path: Path) -> ExperienceMemoryStore:
    mem = ExperienceMemoryStore(db_path=db_path, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)

    # 1. VERIFIED + clean + approved-eligible experience with steps, evidence, tags
    mem.upsert_experience(
        experience_id="exp_official_01",
        root_task_id="task_off_1",
        workflow_id="wf_off_1",
        event_id="ev_off_1",
        experience_type="implementation_procedure",
        knowledge_category="security_knowledge",
        title="Use parameterized SQLite queries",
        problem_description="Prevent SQL injection in Python sqlite3 calls.",
        solution_summary="Always pass bound tuple parameters to execute().",
        knowledge_content="Never format untrusted input into SQL strings; bind values with ?.",
        language="Python",
        framework="stdlib",
        tools_used=["sqlite3"],
        execution_environment="local",
        verification_status="VERIFIED",
        quality_score=0.95,
        confidence=0.95,
        source_type="official_curated",
        source_reference="curated_ref_01",
        tags=["python", "sqlite", "security"],
    )
    mem.add_step(
        "exp_official_01",
        action_type="code",
        action_description="Use placeholder ? bindings.",
        input_summary="user_id",
        output_summary="safe query",
        verification_result="PASSED",
    )
    mem.add_evidence(
        "exp_official_01",
        evidence_type="unit_test",
        artifact_reference="tests/sql_injection_check",
        checksum="abc123",
        verification_details="10/10 assertions passed",
    )

    # 2. VERIFIED experience that is NOT owner-approved for official export (personal work!)
    mem.upsert_experience(
        experience_id="exp_personal_verified",
        root_task_id="task_priv_1",
        workflow_id="wf_priv_1",
        event_id="ev_priv_1",
        experience_type="project_experience",
        title="Internal project deployment notes",
        problem_description="Personal app deployment quirk",
        solution_summary="Private notes only.",
        language="Python",
        framework="FastAPI",
        verification_status="VERIFIED",
        quality_score=0.90,
        source_type="desktop",
        source_reference="C:\\Users\\TestUser\\private_app",
        tags=["private"],
    )
    mem.add_step("exp_personal_verified", action_type="note", action_description="Local note")
    mem.add_evidence("exp_personal_verified", evidence_type="local_run", artifact_reference="local")

    mem.upsert_experience(
        experience_id="exp_secret_leak",
        root_task_id="task_leak_1",
        workflow_id="wf_leak_1",
        event_id="ev_leak_1",
        experience_type="security_knowledge",
        knowledge_category="security_knowledge",
        title="Accidental key paste",
        problem_description="Testing secret rejection",
        solution_summary="placeholder",
        language="Python",
        framework="stdlib",
        verification_status="VERIFIED",
        quality_score=0.5,
        source_type="desktop",
        source_reference="manual",
    )
    with mem.lock, mem.connection:
        mem.connection.execute(
            "UPDATE experiences SET solution_summary = ? WHERE experience_id = 'exp_secret_leak'",
            ("Never paste sk-SuperSecretToken1234567890 here",),
        )

    # 4. Seed unified knowledge (paired 1:1 with experiences row uk_off_1, though uk_off_1 is NOT added to approved_experience_ids) + pattern + report + version competence + private MCP audit row
    mem.upsert_experience(
        experience_id="uk_off_1",
        root_task_id="task_uk_1",
        experience_type="security_knowledge",
        knowledge_category="security_knowledge",
        title="Unified Security Baseline Paired Record",
        problem_description="Prevent unsafe raw SQL string formatting.",
        solution_summary="Bind parameters using SQL placeholders.",
        language="Python",
        verification_status="VERIFIED",
        source_type="official_curated",
    )
    with mem.lock, mem.connection:
        mem.connection.execute(
            """
            INSERT INTO pei_unified_knowledge_model (
                knowledge_id, source_project, source_milestone, unified_categories_json,
                lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                updated_at, evidence_status, isolation_policy
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "uk_off_1", "reference_baseline", "M1", '["security_pattern"]',
                "VERIFIED", "cross_project", 1, "curated_doc", "2026-12-26T00:00:00Z", "COMPLETE", "STANDARD",
            ),
        )
        mem.connection.execute(
            """
            INSERT INTO pei_knowledge_classifications (knowledge_id, category, assigned_reason, assigned_at)
            VALUES (?, ?, ?, ?)
            """,
            ("uk_off_1", "security_pattern", "Parameterized SQL baseline", "2026-12-26T00:00:00Z"),
        )
        mem.connection.execute(
            """
            INSERT INTO pei_cross_project_patterns (
                pattern_id, title, domain_area, supporting_projects_json, supporting_experience_ids_json,
                common_principle, implementation_differences, applicability_conditions,
                counterexamples_and_limitations, confidence, verification_status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "pat_off_1", "Parameterized queries everywhere", "database", '["ref"]',
                '["exp_official_01"]', "Bind values safely", "Placeholder style varies",
                "All relational DBs", "Identifier names require allowlists", 0.9, "VERIFIED", "2026-12-26T00:00:00Z",
            ),
        )
        mem.connection.execute(
            """
            INSERT INTO pei_cross_project_patterns (
                pattern_id, title, domain_area, supporting_projects_json, supporting_experience_ids_json,
                common_principle, implementation_differences, applicability_conditions,
                counterexamples_and_limitations, confidence, verification_status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "pat_leaky_ref", "Pattern referencing unapproved experience", "database", '["priv"]',
                '["exp_personal_verified"]', "Desc", "Diff", "Cond", "Lim", 0.8, "VERIFIED", "2026-12-26T00:00:00Z",
            ),
        )
        mem.connection.execute(
            """
            INSERT INTO tech_version_competence (
                version_key, tech_id, major_version, competence_level, status, runtime_verified, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("lang_python@3", "lang_python", "3", 4, "VERIFIED", 1, "2026-12-26T00:00:00Z"),
        )
        mem.connection.execute(
            """
            INSERT INTO post_project_learning_reports (
                report_id, project_id, project_name, completion_status, report_json, created_at, project_completed
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            ("rep_off_1", "ref_1", "Curated Baseline", "COMPLETED", '{"summary":"Clean official summary"}', "2026-12-26T00:00:00Z", 1),
        )
        mem.connection.execute(
            "CREATE TABLE IF NOT EXISTS mcp_audit_log (audit_id TEXT PRIMARY KEY, details TEXT)"
        )
        mem.connection.execute("INSERT INTO mcp_audit_log (audit_id, details) VALUES ('aud1', 'PRIVATE_MCP_LOG')")
    return mem


def test_default_deny_and_strict_owner_approval_gates(tmp_path: Path) -> None:
    src_db = tmp_path / "source_pei.db"
    mem = _seed_mixed_source_db(src_db)
    mem.close()

    exporter = OfficialKnowledgeExporter(src_db)
    vault = Ed25519KeyManager(vault_path=tmp_path / "vault.json")
    reg = vault.init_signing_key("test-exp-key")
    ring = TrustRootRing([TrustRootEntry(key_id=reg.key_id, ed25519_public_key_b64=reg.ed25519_public_key_b64, status="active")])

    # 1. Empty OwnerApprovalManifest -> FAIL CLOSED (default-deny)
    with pytest.raises(OfficialExportApprovalError):
        exporter.export_sqlite_snapshot(
            out_db_path=tmp_path / "empty.db",
            approval=OwnerApprovalManifest(approval_reference="APR-EMPTY"),
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id=reg.key_id,
        )

    # 2. VERIFIED item with secret leak even if accidentally listed -> FAIL CLOSED (OfficialExportSecurityError)
    with pytest.raises(OfficialExportSecurityError):
        exporter.export_sqlite_snapshot(
            out_db_path=tmp_path / "leak.db",
            approval=OwnerApprovalManifest(
                approval_reference="APR-LEAK",
                approved_experience_ids=frozenset({"exp_secret_leak"}),
            ),
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id=reg.key_id,
        )

    # 3. Pattern referencing unapproved personal experience -> FAIL CLOSED
    with pytest.raises(OfficialExportApprovalError):
        exporter.export_sqlite_snapshot(
            out_db_path=tmp_path / "pat_dangling.db",
            approval=OwnerApprovalManifest(
                approval_reference="APR-PAT",
                approved_pattern_ids=frozenset({"pat_leaky_ref"}),
            ),
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id=reg.key_id,
        )

    # 4. Valid strictly-approved bundle export & verification (hash-bound via migrate_id_manifest_to_hash_bound)
    bundle_dir = tmp_path / "release_1_0_0"
    approval = migrate_id_manifest_to_hash_bound(
        src_db,
        OwnerApprovalManifest(
            approval_reference="OWNER-SIGN-2026-001",
            approved_experience_ids=frozenset({"exp_official_01"}),
            approved_unified_knowledge_ids=frozenset({"uk_off_1"}),
            approved_pattern_ids=frozenset({"pat_off_1"}),
            approved_tech_ids=frozenset({"lang_python"}),
            approved_tech_version_keys=frozenset({"lang_python@3"}),
            approved_report_ids=frozenset({"rep_off_1"}),
        ),
        approved_at_utc="2026-12-26T15:10:00Z",
    )
    built = exporter.build_signed_release_bundle(
        out_dir=bundle_dir,
        approval=approval,
        key_manager=vault,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        trust_ring=ring,
        created_at_utc="2026-12-26T15:10:00Z",
    )
    assert built["verification"]["verified"] is True
    assert built["manifest"]["record_counts"]["experiences"] == 1
    assert built["manifest"]["record_counts"]["official_technologies"] == 1

    # Verify deterministic reproducibility (two builds -> identical SHA-256 & Ed25519 signature)
    bundle_dir_2 = tmp_path / "release_1_0_0_repro"
    built_2 = exporter.build_signed_release_bundle(
        out_dir=bundle_dir_2,
        approval=approval,
        key_manager=vault,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        trust_ring=ring,
        created_at_utc="2026-12-26T15:10:00Z",
    )
    assert built["manifest"]["bundle_sha256"] == built_2["manifest"]["bundle_sha256"]
    assert built["manifest"]["uncompressed_db_sha256"] == built_2["manifest"]["uncompressed_db_sha256"]
    assert (bundle_dir / "manifest.json.sig").read_text(encoding="utf-8") == (bundle_dir_2 / "manifest.json.sig").read_text(encoding="utf-8")

    # Verify independent bundle checker succeeds
    ver = verify_signed_bundle_directory(bundle_dir, trust_ring=ring)
    assert ver["verified"] is True

    # Verify exported DB strictly omits exp_personal_verified and forbidden tables
    check_db = tmp_path / "inspect_ro.db"
    exporter.export_sqlite_snapshot(
        out_db_path=check_db,
        approval=approval,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        key_id=reg.key_id,
        created_at_utc="2026-12-26T15:10:00Z",
    )
    store = OfficialKnowledgeStore(check_db)
    try:
        assert store.memory.read_only is True
        exps = store.memory.list_experiences(limit=20)
        assert [e.experience_id for e in exps] == ["exp_official_01"]
        tbls = {
            r[0]
            for r in store.memory.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        assert not (tbls & FORBIDDEN_LAYER_A_TABLES)
        assert store.metadata["kb_release_version"] == "1.0.0"
    finally:
        store.close()


def _seed_isolation_case_db(db_path: Path) -> None:
    mem = ExperienceMemoryStore(db_path=db_path, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)

    cases = [
        ("exp_iso_ok", "STANDARD", "cross_project", '["universal_engineering"]', "security_knowledge", ""),
        ("exp_iso_biz", "BUSINESS_DOMAIN_ISOLATED", "project_only", '["business_domain_specific"]', "security_knowledge", ""),
        ("exp_iso_gov", "GOVERNANCE_ISOLATED", "governance_only", '["governance_specific"]', "security_knowledge", ""),
        ("exp_iso_proj", "PROJECT_ISOLATED", "project_only", '["project_specific"]', "security_knowledge", ""),
        ("exp_iso_empty_pol", "", "cross_project", '["universal_engineering"]', "security_knowledge", ""),
        ("exp_iso_weird_pol", "UNKNOWN_POLICY_XYZ", "cross_project", '["universal_engineering"]', "security_knowledge", ""),
        ("exp_iso_cat_only", "STANDARD", "cross_project", '["business_domain_specific"]', "security_knowledge", ""),
    ]
    for eid, pol, scp, cats, exp_kcat, proj in cases:
        mem.upsert_experience(
            experience_id=eid,
            root_task_id=f"task_{eid}",
            experience_type="implementation_procedure",
            knowledge_category=exp_kcat,
            title=f"Title for {eid}",
            problem_description=f"Problem for {eid}",
            solution_summary=f"Solution for {eid}",
            language="Python",
            verification_status="AUDITED",
            source_type="official_curated",
            project_id=proj,
            tags=[f"tag_{eid}"],
        )
        mem.add_step(eid, action_type="code", action_description=f"Step for {eid}")
        mem.add_evidence(eid, evidence_type="unit_test", artifact_reference=f"ref_{eid}")
        with mem.lock, mem.connection:
            mem.connection.execute(
                """
                INSERT INTO pei_unified_knowledge_model (
                    knowledge_id, source_project, source_milestone, unified_categories_json,
                    lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                    updated_at, evidence_status, isolation_policy
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (eid, "curated_test", "M1", cats, "AUDITED", scp, 1, "test_ref", "2026-12-26T00:00:00Z", "COMPLETE", pol),
            )

    # Classified restricted row in pei_knowledge_classifications even though model policy looked STANDARD
    mem.upsert_experience(
        experience_id="exp_iso_cls_table",
        root_task_id="task_cls",
        experience_type="implementation_procedure",
        knowledge_category="security_knowledge",
        title="Restricted via classifications table",
        problem_description="Test restricted child classification",
        solution_summary="Must be blocked",
        language="Python",
        verification_status="AUDITED",
        source_type="official_curated",
        tags=["tag_cls"],
    )
    mem.add_step("exp_iso_cls_table", action_type="code", action_description="Child step")
    mem.add_evidence("exp_iso_cls_table", evidence_type="unit_test", artifact_reference="ref_cls")
    with mem.lock, mem.connection:
        mem.connection.execute(
            """
            INSERT INTO pei_unified_knowledge_model (
                knowledge_id, source_project, source_milestone, unified_categories_json,
                lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                updated_at, evidence_status, isolation_policy
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            ("exp_iso_cls_table", "curated_test", "M1", '["universal_engineering"]', "AUDITED", "cross_project", 1, "test_ref", "2026-12-26T00:00:00Z", "COMPLETE", "STANDARD"),
        )
        mem.connection.execute(
            """
            INSERT INTO pei_knowledge_classifications (knowledge_id, category, assigned_reason, assigned_at)
            VALUES (?, ?, ?, ?)
            """,
            ("exp_iso_cls_table", "governance_specific", "Restricted governance tag", "2026-12-26T00:00:00Z"),
        )

    # Experience with project_id set (or project_experience) and NO pei_unified_knowledge_model row -> unclassified / missing metadata
    mem.upsert_experience(
        experience_id="exp_iso_unclassified_proj",
        root_task_id="task_uncls",
        experience_type="project_experience",
        knowledge_category="project_experience",
        title="Project experience missing unified isolation row",
        problem_description="Ambiguous project scope",
        solution_summary="Must fail closed",
        language="Python",
        verification_status="VERIFIED",
        source_type="official_curated",
        project_id="my_private_project",
    )
    mem.add_step("exp_iso_unclassified_proj", action_type="code", action_description="Private step")

    # Experience with malformed retrieval_metadata_json
    mem.upsert_experience(
        experience_id="exp_iso_bad_rmeta",
        root_task_id="task_bad_rm",
        experience_type="implementation_procedure",
        knowledge_category="security_knowledge",
        title="Malformed metadata",
        problem_description="Broken metadata",
        solution_summary="Must fail closed",
        language="Python",
        verification_status="VERIFIED",
        source_type="official_curated",
    )
    with mem.lock, mem.connection:
        mem.connection.execute(
            "UPDATE experiences SET retrieval_metadata_json = '{not-json' WHERE experience_id = 'exp_iso_bad_rmeta'"
        )
    mem.close()


def test_cross_table_isolation_enforcement_blocks_isolated_and_ambiguous_experiences(tmp_path: Path) -> None:
    src_db = tmp_path / "iso_source.db"
    _seed_isolation_case_db(src_db)
    exporter = OfficialKnowledgeExporter(src_db)

    # 1. Valid non-isolated STANDARD experience exports cleanly WITH its linked child records and zero leakage from excluded parents
    valid_db = tmp_path / "valid_export.db"
    valid_iso_approval = migrate_id_manifest_to_hash_bound(
        src_db,
        OwnerApprovalManifest(
            approval_reference="APR-VALID-ISO",
            approved_experience_ids=frozenset({"exp_iso_ok"}),
        ),
    )
    counts = exporter.export_sqlite_snapshot(
        out_db_path=valid_db,
        approval=valid_iso_approval,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        key_id="k1",
    )
    assert counts["experiences"] == 1
    assert counts["experience_steps"] == 1
    assert counts["experience_evidence"] == 1
    assert counts["experience_tags"] == 1

    # Inspect valid_db directly to verify NO child records exist for ANY excluded parent
    con_check = sqlite3.connect(valid_db.as_uri() + "?mode=ro", uri=True)
    for tbl in ("experiences", "experience_steps", "experience_evidence", "experience_tags"):
        eids = {r[0] for r in con_check.execute(f"SELECT experience_id FROM {tbl}").fetchall()}
        assert eids == {"exp_iso_ok"}, f"Unexpected child/parent leakage in {tbl}: {eids}"
    con_check.close()

    # 2. Every isolated, restricted, missing-classification, or ambiguous metadata ID MUST FAIL CLOSED
    #    even when explicitly listed in OwnerApprovalManifest, leaving NO partial DB/child records on disk!
    blocked_ids = (
        "exp_iso_biz",
        "exp_iso_gov",
        "exp_iso_proj",
        "exp_iso_empty_pol",
        "exp_iso_weird_pol",
        "exp_iso_cat_only",
        "exp_iso_cls_table",
        "exp_iso_unclassified_proj",
        "exp_iso_bad_rmeta",
    )
    for bid in blocked_ids:
        attempt_db = tmp_path / f"blocked_{bid}.db"
        with pytest.raises(OfficialExportSecurityError):
            exporter.export_sqlite_snapshot(
                out_db_path=attempt_db,
                approval=OwnerApprovalManifest(
                    approval_reference=f"APR-TRY-{bid}",
                    approved_experience_ids=frozenset({"exp_iso_ok", bid}),
                    record_approvals=valid_iso_approval.record_approvals,
                ),
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )
        assert not attempt_db.exists(), f"Failed export {bid} left partial DB artifact behind!"

    # 3. Source DB completely missing pei_unified_knowledge_model -> fail closed (cannot validate cross-table policy)
    no_uk_db = tmp_path / "no_uk.db"
    mem_no_uk = ExperienceMemoryStore(db_path=no_uk_db, read_only=False)
    mem_no_uk.upsert_experience(
        experience_id="exp_orphan_schema",
        root_task_id="t_orph",
        experience_type="implementation_procedure",
        knowledge_category="security_knowledge",
        title="No unified table in DB",
        problem_description="Test missing cross-table validation",
        solution_summary="Fail closed",
        language="Python",
        verification_status="VERIFIED",
        source_type="official_curated",
    )
    mem_no_uk.close()
    with pytest.raises(OfficialExportSecurityError):
        OfficialKnowledgeExporter(no_uk_db).export_sqlite_snapshot(
            out_db_path=tmp_path / "out_no_uk.db",
            approval=OwnerApprovalManifest(
                approval_reference="APR-NO-UK",
                approved_experience_ids=frozenset({"exp_orphan_schema"}),
            ),
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )


def test_exporter_hardening_null_columns_unified_parity_nested_metadata_and_alphabetical_atomicity(tmp_path: Path) -> None:
    db_path = tmp_path / "hardening_cases.db"
    mem = ExperienceMemoryStore(db_path=db_path, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)

    def _add_exp(
        eid: str,
        *,
        pol: str | None = "STANDARD",
        scp: str | None = "cross_project",
        ucats_raw: str | None = '["universal_engineering"]',
        rmeta_raw: str = "{}",
        cls_cat: str | None = None,
        add_uk: bool = True,
        cross_reusable: int = 1,
    ) -> None:
        mem.upsert_experience(
            experience_id=eid,
            root_task_id=f"t_{eid}",
            experience_type="implementation_procedure",
            knowledge_category="security_knowledge",
            title=f"Curated title {eid}",
            problem_description=f"Problem {eid}",
            solution_summary=f"Solution {eid}",
            language="Python",
            verification_status="AUDITED",
            source_type="official_curated",
            tags=[f"tag_{eid}"],
        )
        mem.add_step(eid, action_type="code", action_description=f"Step {eid}")
        mem.add_evidence(eid, evidence_type="unit_test", artifact_reference=f"ref_{eid}")
        with mem.lock, mem.connection:
            mem.connection.execute(
                "UPDATE experiences SET retrieval_metadata_json = ? WHERE experience_id = ?",
                (rmeta_raw, eid),
            )
            if add_uk:
                # Re-create nullable table variant cleanly on first test or insert raw SQLite NULLs
                mem.connection.execute(
                    """
                    INSERT INTO pei_unified_knowledge_model (
                        knowledge_id, source_project, source_milestone, unified_categories_json,
                        lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                        updated_at, evidence_status, isolation_policy
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        eid,
                        "curated_ref",
                        "M1",
                        ucats_raw if ucats_raw is not None else '["universal_engineering"]',
                        "AUDITED",
                        scp if scp is not None else "cross_project",
                        cross_reusable,
                        "test_prov",
                        "2026-12-26T00:00:00Z",
                        "COMPLETE",
                        pol if pol is not None else "STANDARD",
                    ),
                )
            if cls_cat is not None:
                mem.connection.execute(
                    """
                    INSERT INTO pei_knowledge_classifications (knowledge_id, category, assigned_reason, assigned_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (eid, cls_cat, "Test tag", "2026-12-26T00:00:00Z"),
                )

    # Eligible records sorted alphabetically FIRST (alphabetical atomic failure test!)
    _add_exp("exp_aaa_ok")
    _add_exp(
        "exp_cross_legit",
        rmeta_raw='{"cross_project": true, "project_ids": ["oss_ref_a", "oss_ref_b"], "source_references": ["doc_1"]}',
    )

    # 2. PRIVATE_OWNER & ORG_SHARED policies
    _add_exp("exp_priv_owner", pol="PRIVATE_OWNER", scp="cross_project")
    _add_exp("exp_org_shared", pol="ORG_SHARED", scp="cross_project")

    # 3. Restricted & empty applicable_scope when isolation_policy == 'STANDARD'
    _add_exp("exp_scp_proj", pol="STANDARD", scp="project_only")
    _add_exp("exp_scp_gov", pol="STANDARD", scp="governance_only")
    _add_exp("exp_scp_insuff", pol="STANDARD", scp="insufficiently_evidenced")
    _add_exp("exp_scp_empty", pol="STANDARD", scp="")

    # 4. Retrieval metadata edge cases
    _add_exp("exp_rm_rest_pol", rmeta_raw='{"isolation_policy": "GOVERNANCE_ISOLATED"}')
    _add_exp("exp_rm_empty_pol", rmeta_raw='{"isolation_policy": ""}')
    _add_exp("exp_rm_list_json", rmeta_raw='["not", "a", "dict"]')
    _add_exp("exp_rm_nested_iso", rmeta_raw='{"nested": {"isolation_policy": "BUSINESS_DOMAIN_ISOLATED"}}')
    _add_exp("exp_rm_nested_priv", rmeta_raw='{"outer": {"private": true}}')
    _add_exp("exp_rm_nested_scope", rmeta_raw='{"outer": {"applicable_scope": "project_only"}}')
    _add_exp("exp_rm_nested_tier", rmeta_raw='{"outer": {"visibility_tier": "INTERNAL_RESTRICTED"}}')
    _add_exp(
        "exp_rm_cross_false_nouk",
        add_uk=False,
        rmeta_raw='{"cross_project": false, "project_ids": ["secret_client_repo"]}',
    )
    _add_exp(
        "exp_rm_cross_false_noreuse",
        cross_reusable=0,
        rmeta_raw='{"cross_project": false, "project_ids": ["secret_client_repo"]}',
    )

    # 5. Malformed or non-list unified_categories_json
    _add_exp("exp_ucats_badjson", ucats_raw="{not-json")
    _add_exp("exp_ucats_dict", ucats_raw='{"not": "a_list"}')
    _add_exp("exp_ucats_ints", ucats_raw="[123]")

    # 6. Unified knowledge export path parity (STANDARD + cross_project, yet restricted category / cls table)
    _add_exp("exp_uk_bad_cat", pol="STANDARD", scp="cross_project", ucats_raw='["governance_specific"]')
    _add_exp("exp_uk_bad_cls", pol="STANDARD", scp="cross_project", ucats_raw='["universal_engineering"]', cls_cat="business_domain_specific")

    # 7. Isolated record sorting alphabetically AFTER exp_aaa_ok
    _add_exp("exp_zzz_isolated", pol="GOVERNANCE_ISOLATED", scp="governance_only")
    mem.close()

    # Also drop NOT NULL constraint on nullable-test clone DB to explicitly test SQL NULL isolation_policy & NULL applicable_scope
    null_db = tmp_path / "sql_null_cases.db"
    null_con = sqlite3.connect(str(null_db))
    null_con.executescript(
        """
        CREATE TABLE experiences (
            experience_id TEXT PRIMARY KEY, root_task_id TEXT NOT NULL, workflow_id TEXT, event_id TEXT,
            experience_type TEXT NOT NULL, title TEXT NOT NULL, problem_description TEXT NOT NULL,
            solution_summary TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT '',
            tools_used_json TEXT NOT NULL DEFAULT '[]', execution_environment TEXT NOT NULL DEFAULT '',
            verification_status TEXT NOT NULL DEFAULT 'VERIFIED', quality_score REAL NOT NULL DEFAULT 0.9,
            source_type TEXT NOT NULL DEFAULT 'official_curated', source_reference TEXT NOT NULL DEFAULT '',
            model_id TEXT, adapter_sha256 TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            knowledge_category TEXT NOT NULL DEFAULT 'security_knowledge', prerequisites_json TEXT NOT NULL DEFAULT '[]',
            knowledge_content TEXT NOT NULL DEFAULT '', confidence REAL NOT NULL DEFAULT 0.9,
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
            artifact_reference TEXT NOT NULL DEFAULT '', checksum TEXT, verification_details TEXT NOT NULL DEFAULT '', timestamp TEXT NOT NULL
        );
        CREATE TABLE experience_tags (
            experience_id TEXT NOT NULL, tag TEXT NOT NULL, tag_type TEXT NOT NULL DEFAULT 'general', PRIMARY KEY (experience_id, tag)
        );
        CREATE TABLE pei_unified_knowledge_model (
            knowledge_id TEXT PRIMARY KEY, source_project TEXT, source_milestone TEXT, unified_categories_json TEXT,
            lifecycle_status TEXT, verification_evidence TEXT, known_limitations_json TEXT, applicable_scope TEXT,
            cross_project_reusable INTEGER, conflict_notes TEXT, source_provenance TEXT, updated_at TEXT,
            evidence_status TEXT, isolation_policy TEXT
        );
        INSERT INTO experiences (experience_id, root_task_id, experience_type, title, problem_description, created_at, updated_at)
        VALUES ('exp_null_pol', 't1', 'security_knowledge', 'Null Policy', 'Desc', '2026-12-26T00:00:00Z', '2026-12-26T00:00:00Z'),
               ('exp_null_scp', 't2', 'security_knowledge', 'Null Scope', 'Desc', '2026-12-26T00:00:00Z', '2026-12-26T00:00:00Z');
        INSERT INTO pei_unified_knowledge_model (knowledge_id, source_project, source_milestone, unified_categories_json, lifecycle_status, applicable_scope, cross_project_reusable, source_provenance, updated_at, evidence_status, isolation_policy)
        VALUES ('exp_null_pol', 'p', 'M1', '["universal_engineering"]', 'AUDITED', 'cross_project', 1, 'ref', '2026-12-26T00:00:00Z', 'COMPLETE', NULL),
               ('exp_null_scp', 'p', 'M1', '["universal_engineering"]', 'AUDITED', NULL, 1, 'ref', '2026-12-26T00:00:00Z', 'COMPLETE', 'STANDARD');
        """
    )
    null_con.commit()
    null_con.close()

    # DB where pei_unified_knowledge_model exists WITHOUT isolation_policy column
    no_col_db = tmp_path / "missing_pol_col.db"
    nc_con = sqlite3.connect(str(no_col_db))
    nc_con.executescript(
        """
        CREATE TABLE experiences (
            experience_id TEXT PRIMARY KEY, root_task_id TEXT NOT NULL, workflow_id TEXT, event_id TEXT,
            experience_type TEXT NOT NULL, title TEXT NOT NULL, problem_description TEXT NOT NULL,
            solution_summary TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT '',
            tools_used_json TEXT NOT NULL DEFAULT '[]', execution_environment TEXT NOT NULL DEFAULT '',
            verification_status TEXT NOT NULL DEFAULT 'VERIFIED', quality_score REAL NOT NULL DEFAULT 0.9,
            source_type TEXT NOT NULL DEFAULT 'official_curated', source_reference TEXT NOT NULL DEFAULT '',
            model_id TEXT, adapter_sha256 TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            knowledge_category TEXT NOT NULL DEFAULT 'security_knowledge', prerequisites_json TEXT NOT NULL DEFAULT '[]',
            knowledge_content TEXT NOT NULL DEFAULT '', confidence REAL NOT NULL DEFAULT 0.9,
            version_context TEXT NOT NULL DEFAULT '', retrieval_metadata_json TEXT NOT NULL DEFAULT '{}',
            is_failed_approach INTEGER NOT NULL DEFAULT 0, audit_notes TEXT NOT NULL DEFAULT '', project_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE pei_unified_knowledge_model (knowledge_id TEXT PRIMARY KEY, applicable_scope TEXT);
        INSERT INTO experiences (experience_id, root_task_id, experience_type, title, problem_description, created_at, updated_at)
        VALUES ('exp_missing_col', 't1', 'security_knowledge', 'Missing Col', 'Desc', '2026-12-26T00:00:00Z', '2026-12-26T00:00:00Z');
        """
    )
    nc_con.commit()
    nc_con.close()

    exporter = OfficialKnowledgeExporter(db_path)

    # Legitimate cross-project record WITH project_ids & cross_project=true exports cleanly
    legit_out = tmp_path / "legit_cross.db"
    legit_cross_approval = migrate_id_manifest_to_hash_bound(
        db_path,
        OwnerApprovalManifest(
            approval_reference="APR-LEGIT-CROSS",
            approved_experience_ids=frozenset({"exp_aaa_ok", "exp_cross_legit"}),
            approved_unified_knowledge_ids=frozenset({"exp_aaa_ok", "exp_cross_legit"}),
        ),
    )
    c_legit = exporter.export_sqlite_snapshot(
        out_db_path=legit_out,
        approval=legit_cross_approval,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        key_id="k1",
    )
    assert c_legit["experiences"] == 2
    assert c_legit["unified_knowledge"] == 2

    # All blocked experience IDs sorted AFTER exp_aaa_ok (testing alphabetical atomic failure & cleanup)
    blocked_exp_ids = (
        "exp_priv_owner",
        "exp_org_shared",
        "exp_scp_proj",
        "exp_scp_gov",
        "exp_scp_insuff",
        "exp_scp_empty",
        "exp_rm_rest_pol",
        "exp_rm_empty_pol",
        "exp_rm_list_json",
        "exp_rm_nested_iso",
        "exp_rm_nested_priv",
        "exp_rm_nested_scope",
        "exp_rm_nested_tier",
        "exp_rm_cross_false_nouk",
        "exp_rm_cross_false_noreuse",
        "exp_ucats_badjson",
        "exp_ucats_dict",
        "exp_ucats_ints",
        "exp_uk_bad_cat",
        "exp_uk_bad_cls",
        "exp_zzz_isolated",
    )
    for bid in blocked_exp_ids:
        out_fail = tmp_path / f"fail_exp_{bid}.db"
        with pytest.raises(OfficialExportSecurityError):
            exporter.export_sqlite_snapshot(
                out_db_path=out_fail,
                approval=OwnerApprovalManifest(
                    approval_reference=f"APR-BLOCK-{bid}",
                    approved_experience_ids=frozenset({"exp_aaa_ok", bid}),
                    record_approvals=legit_cross_approval.record_approvals,
                ),
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )
        assert not out_fail.exists(), f"Atomic cleanup failed for {bid}"

    # Block #2 unified knowledge export parity checks (restricted / malformed unified records directly approved)
    for uk_bid in ("exp_uk_bad_cat", "exp_uk_bad_cls", "exp_ucats_badjson", "exp_ucats_dict", "exp_ucats_ints"):
        out_uk_fail = tmp_path / f"fail_uk_{uk_bid}.db"
        with pytest.raises(OfficialExportSecurityError):
            exporter.export_sqlite_snapshot(
                out_db_path=out_uk_fail,
                approval=OwnerApprovalManifest(
                    approval_reference=f"APR-UK-{uk_bid}",
                    approved_unified_knowledge_ids=frozenset({"exp_aaa_ok", uk_bid}),
                    record_approvals=legit_cross_approval.record_approvals,
                ),
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )
        assert not out_uk_fail.exists()

    # SQL NULL isolation_policy & SQL NULL applicable_scope fail closed
    null_exp = OfficialKnowledgeExporter(null_db)
    for nid in ("exp_null_pol", "exp_null_scp"):
        with pytest.raises(OfficialExportSecurityError):
            null_exp.export_sqlite_snapshot(
                out_db_path=tmp_path / f"fail_{nid}.db",
                approval=OwnerApprovalManifest(approval_reference="APR-NULL", approved_experience_ids=frozenset({nid})),
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )

    # Missing isolation_policy column fails closed
    with pytest.raises(OfficialExportSecurityError):
        OfficialKnowledgeExporter(no_col_db).export_sqlite_snapshot(
            out_db_path=tmp_path / "fail_missing_col.db",
            approval=OwnerApprovalManifest(
                approval_reference="APR-NOCOL",
                approved_experience_ids=frozenset({"exp_missing_col"}),
            ),
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )


def test_security_patch3_document_wide_metadata_and_unified_parity(tmp_path: Path) -> None:
    db_path = tmp_path / "patch3.db"
    mem = ExperienceMemoryStore(db_path=db_path, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)

    def _seed_pair(
        eid: str,
        *,
        exp_status: str = "VERIFIED",
        uk_life: str | None = "VERIFIED",
        uk_pol: str = "STANDARD",
        uk_scp: str = "cross_project",
        cross_reusable: int = 1,
        rmeta_raw: str = "{}",
        source_type: str = "official_curated",
        create_exp: bool = True,
        create_uk: bool = True,
        proj_id: str = "",
    ) -> None:
        if create_exp:
            mem.upsert_experience(
                experience_id=eid,
                root_task_id=f"t_{eid}",
                experience_type="implementation_procedure",
                knowledge_category="security_knowledge",
                title=f"Title {eid}",
                problem_description=f"Problem {eid}",
                solution_summary=f"Solution {eid}",
                language="Python",
                verification_status=exp_status,
                source_type=source_type,
                project_id=proj_id,
                tags=[f"tag_{eid}"],
            )
            mem.add_step(eid, action_type="code", action_description=f"Step {eid}")
            mem.add_evidence(eid, evidence_type="unit_test", artifact_reference=f"ref_{eid}")
            with mem.lock, mem.connection:
                mem.connection.execute(
                    "UPDATE experiences SET retrieval_metadata_json = ? WHERE experience_id = ?",
                    (rmeta_raw, eid),
                )
        if create_uk:
            with mem.lock, mem.connection:
                mem.connection.execute(
                    """
                    INSERT INTO pei_unified_knowledge_model (
                        knowledge_id, source_project, source_milestone, unified_categories_json,
                        lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                        updated_at, evidence_status, isolation_policy
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        eid,
                        "curated_ref",
                        "M1",
                        '["universal_engineering"]',
                        uk_life if uk_life is not None else "VERIFIED",
                        uk_scp,
                        cross_reusable,
                        "ref",
                        "2026-12-26T00:00:00Z",
                        "COMPLETE",
                        uk_pol,
                    ),
                )

    # 11 & 5: Legitimate STANDARD/VERIFIED & AUDITED cross-project records (including without duplicating approval in both sets)
    _seed_pair(
        "exp_aaa_legit_ver",
        exp_status="VERIFIED",
        uk_life="VERIFIED",
        rmeta_raw='{"cross_project": true, "project_ids": ["ref_a", "ref_b"]}',
    )
    _seed_pair(
        "exp_aaa_legit_aud",
        exp_status="AUDITED",
        uk_life="AUDITED",
        rmeta_raw='{"cross_project": true, "project_ids": ["ref_c"]}',
    )

    # 1. Top-level project_ids + nested cross_project: false (with cross_reusable=0 so unified does NOT authorize)
    _seed_pair(
        "exp_split_top_pids",
        cross_reusable=0,
        uk_scp="stack_scoped",
        rmeta_raw='{"project_ids": ["client_secret"], "flags": {"cross_project": false}}',
    )
    # 2. Nested project_ids + top-level cross_project: false
    _seed_pair(
        "exp_split_nested_pids",
        cross_reusable=0,
        uk_scp="stack_scoped",
        rmeta_raw='{"cross_project": false, "nested": {"project_ids": ["client_secret"]}}',
    )
    # 3. Contradictory duplicate cross_project declarations
    _seed_pair(
        "exp_dup_cross_proj",
        rmeta_raw='{"cross_project": true, "nested": {"cross_project": false}}',
    )
    # 4. Nested isolation metadata conflicting with top-level metadata / unified policy
    _seed_pair(
        "exp_conflict_nested_pol",
        uk_pol="STANDARD",
        rmeta_raw='{"isolation_policy": "STANDARD", "nested": {"isolation_policy": "CAUTION_ONLY"}}',
    )
    _seed_pair(
        "exp_conflict_with_unified_scp",
        uk_scp="cross_project",
        rmeta_raw='{"nested": {"applicable_scope": "stack_scoped"}}',
    )

    # 6. Non-verified lifecycle_status values (OBSERVED, REJECTED, missing/empty, unknown)
    _seed_pair("exp_uk_life_obs", exp_status="VERIFIED", uk_life="OBSERVED")
    _seed_pair("exp_uk_life_rej", exp_status="VERIFIED", uk_life="REJECTED")
    _seed_pair("exp_uk_life_empty", exp_status="VERIFIED", uk_life="")
    _seed_pair("exp_uk_life_unk", exp_status="VERIFIED", uk_life="DRAFT_MAYBE")

    # 7. Unified approval blocked when paired experience has REJECTED verification_status
    _seed_pair("exp_uk_paired_rej", exp_status="REJECTED", uk_life="VERIFIED")

    # 8. Unified approval blocked when paired experience contains private retrieval metadata
    _seed_pair(
        "exp_uk_paired_priv_meta",
        exp_status="VERIFIED",
        uk_life="VERIFIED",
        rmeta_raw='{"nested": {"private": true}}',
    )

    # 9. Unified approval blocked when paired experience has restricted project/isolation metadata (and bad source_type)
    _seed_pair(
        "exp_uk_paired_bad_proj_meta",
        exp_status="VERIFIED",
        uk_life="VERIFIED",
        cross_reusable=0,
        uk_scp="stack_scoped",
        rmeta_raw='{"project_ids": ["private_client"], "flags": {"cross_project": false}}',
    )
    _seed_pair(
        "exp_uk_paired_bad_src",
        exp_status="VERIFIED",
        uk_life="VERIFIED",
        source_type="community_candidate",
    )

    # 10. Missing paired experience fails closed
    _seed_pair("exp_uk_orphan_no_exp", create_exp=False, create_uk=True, uk_life="VERIFIED")

    # SQL NULL lifecycle_status on unified record
    mem.close()

    null_life_db = tmp_path / "null_life.db"
    nl_con = sqlite3.connect(str(null_life_db))
    nl_con.executescript(
        """
        CREATE TABLE experiences (
            experience_id TEXT PRIMARY KEY, root_task_id TEXT NOT NULL, workflow_id TEXT, event_id TEXT,
            experience_type TEXT NOT NULL, title TEXT NOT NULL, problem_description TEXT NOT NULL,
            solution_summary TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT '',
            tools_used_json TEXT NOT NULL DEFAULT '[]', execution_environment TEXT NOT NULL DEFAULT '',
            verification_status TEXT NOT NULL DEFAULT 'VERIFIED', quality_score REAL NOT NULL DEFAULT 0.9,
            source_type TEXT NOT NULL DEFAULT 'official_curated', source_reference TEXT NOT NULL DEFAULT '',
            model_id TEXT, adapter_sha256 TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            knowledge_category TEXT NOT NULL DEFAULT 'security_knowledge', prerequisites_json TEXT NOT NULL DEFAULT '[]',
            knowledge_content TEXT NOT NULL DEFAULT '', confidence REAL NOT NULL DEFAULT 0.9,
            version_context TEXT NOT NULL DEFAULT '', retrieval_metadata_json TEXT NOT NULL DEFAULT '{}',
            is_failed_approach INTEGER NOT NULL DEFAULT 0, audit_notes TEXT NOT NULL DEFAULT '', project_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE pei_unified_knowledge_model (
            knowledge_id TEXT PRIMARY KEY, source_project TEXT, source_milestone TEXT, unified_categories_json TEXT,
            lifecycle_status TEXT, verification_evidence TEXT, known_limitations_json TEXT, applicable_scope TEXT,
            cross_project_reusable INTEGER, conflict_notes TEXT, source_provenance TEXT, updated_at TEXT,
            evidence_status TEXT, isolation_policy TEXT
        );
        INSERT INTO experiences (experience_id, root_task_id, experience_type, title, problem_description, verification_status, source_type, created_at, updated_at)
        VALUES ('exp_uk_null_life', 't1', 'security_knowledge', 'Null life', 'Desc', 'VERIFIED', 'official_curated', '2026-12-26T00:00:00Z', '2026-12-26T00:00:00Z');
        INSERT INTO pei_unified_knowledge_model (knowledge_id, source_project, source_milestone, unified_categories_json, lifecycle_status, applicable_scope, cross_project_reusable, source_provenance, updated_at, evidence_status, isolation_policy)
        VALUES ('exp_uk_null_life', 'p', 'M1', '["universal_engineering"]', NULL, 'cross_project', 1, 'ref', '2026-12-26T00:00:00Z', 'COMPLETE', 'STANDARD');
        """
    )
    nl_con.commit()
    nl_con.close()

    exporter = OfficialKnowledgeExporter(db_path)

    # 11. Legitimate VERIFIED & AUDITED cross-project records export cleanly (including approving ONLY unified without duplicating in experience set)
    out_ok = tmp_path / "legit_patch3.db"
    patch3_approval = migrate_id_manifest_to_hash_bound(
        db_path,
        OwnerApprovalManifest(
            approval_reference="APR-PATCH3-OK",
            approved_experience_ids=frozenset({"exp_aaa_legit_ver"}),
            approved_unified_knowledge_ids=frozenset({"exp_aaa_legit_ver", "exp_aaa_legit_aud"}),
        ),
    )
    c_ok = exporter.export_sqlite_snapshot(
        out_db_path=out_ok,
        approval=patch3_approval,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        key_id="k1",
    )
    assert c_ok["experiences"] == 1
    assert c_ok["unified_knowledge"] == 2

    # Block #1 failures (all sorted AFTER exp_aaa_legit_ver -> verifies #12 atomic cleanup too!)
    for bad_eid in (
        "exp_split_top_pids",
        "exp_split_nested_pids",
        "exp_dup_cross_proj",
        "exp_conflict_nested_pol",
        "exp_conflict_with_unified_scp",
    ):
        out_f = tmp_path / f"fail_p3_exp_{bad_eid}.db"
        with pytest.raises(OfficialExportSecurityError):
            exporter.export_sqlite_snapshot(
                out_db_path=out_f,
                approval=OwnerApprovalManifest(
                    approval_reference=f"APR-{bad_eid}",
                    approved_experience_ids=frozenset({"exp_aaa_legit_ver", bad_eid}),
                    record_approvals=patch3_approval.record_approvals,
                ),
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )
        assert not out_f.exists(), f"Atomic cleanup failed for {bad_eid}"

    # Block #2 unified parity failures (all sorted AFTER exp_aaa_legit_ver -> verifies #12 atomic cleanup too!)
    for bad_uk in (
        "exp_uk_life_obs",
        "exp_uk_life_rej",
        "exp_uk_life_empty",
        "exp_uk_life_unk",
        "exp_uk_paired_rej",
        "exp_uk_paired_priv_meta",
        "exp_uk_paired_bad_proj_meta",
        "exp_uk_paired_bad_src",
        "exp_uk_orphan_no_exp",
    ):
        out_u = tmp_path / f"fail_p3_uk_{bad_uk}.db"
        with pytest.raises(OfficialExportSecurityError):
            exporter.export_sqlite_snapshot(
                out_db_path=out_u,
                approval=OwnerApprovalManifest(
                    approval_reference=f"APR-UK-{bad_uk}",
                    approved_experience_ids=frozenset({"exp_aaa_legit_ver"}),
                    approved_unified_knowledge_ids=frozenset({"exp_aaa_legit_ver", bad_uk}),
                    record_approvals=patch3_approval.record_approvals,
                ),
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )
        assert not out_u.exists(), f"Atomic cleanup failed for unified {bad_uk}"

    # NULL lifecycle_status rejected cleanly
    out_nl = tmp_path / "fail_null_life.db"
    with pytest.raises(OfficialExportSecurityError):
        OfficialKnowledgeExporter(null_life_db).export_sqlite_snapshot(
            out_db_path=out_nl,
            approval=OwnerApprovalManifest(
                approval_reference="APR-NULL-LIFE",
                approved_unified_knowledge_ids=frozenset({"exp_uk_null_life"}),
            ),
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )
    assert not out_nl.exists()


def test_official_exporter_strict_json_and_empty_metadata_patch4(tmp_path: Path) -> None:
    """
    Security Patch 4 regression suite:
    1. Reject duplicate top-level, nested, privacy, isolation_policy, and cross_project JSON keys.
    2. Reject non-RFC JSON constants: NaN, Infinity, -Infinity.
    3. Reject SQL NULL, empty string, and whitespace-only retrieval_metadata_json.
    4. Preserve valid ordinary JSON, nested metadata, and cross-project knowledge.
    5. Verify failed exports leave zero partial SQLite output files.
    """
    db_path = tmp_path / "src_patch4.db"
    mem = ExperienceMemoryStore(db_path=db_path, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)

    def _seed_record(eid: str, rmeta_raw: str | None) -> None:
        mem.upsert_experience(
            experience_id=eid,
            root_task_id=f"t_{eid}",
            experience_type="implementation_procedure",
            knowledge_category="security_knowledge",
            title=f"Title {eid}",
            problem_description=f"Problem {eid}",
            solution_summary=f"Solution {eid}",
            language="Python",
            verification_status="VERIFIED",
            source_type="official_curated",
            tags=[f"tag_{eid}"],
        )
        mem.add_step(eid, action_type="code", action_description=f"Step {eid}")
        mem.add_evidence(eid, evidence_type="unit_test", artifact_reference=f"ref_{eid}")
        with mem.lock, mem.connection:
            mem.connection.execute(
                """
                INSERT INTO pei_unified_knowledge_model (
                    knowledge_id, source_project, source_milestone, unified_categories_json,
                    lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                    updated_at, evidence_status, isolation_policy
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    "curated_ref",
                    "M1",
                    '["universal_engineering"]',
                    "VERIFIED",
                    "cross_project",
                    1,
                    "ref",
                    "2026-12-26T00:00:00Z",
                    "COMPLETE",
                    "STANDARD",
                ),
            )
            if rmeta_raw is not None:
                mem.connection.execute(
                    "UPDATE experiences SET retrieval_metadata_json = ? WHERE experience_id = ?",
                    (rmeta_raw, eid),
                )

    # Valid ordinary, nested, and cross-project records (sorted alphabetically first to test atomic rollback)
    _seed_record("exp_aaa_valid_ordinary", '{"topic": "sqlite", "complexity": "low"}')
    _seed_record("exp_aaa_valid_nested", '{"context": {"runtime": "python", "notes": ["wal", "bound_params"]}}')
    _seed_record("exp_aaa_valid_cross", '{"cross_project": true, "project_ids": ["ref_a", "ref_b"]}')

    # Duplicate keys, non-RFC constants, empty/whitespace metadata
    bad_cases = {
        "exp_zz_dup_top": '{"extra_note": "a", "extra_note": "b"}',
        "exp_zz_dup_nested": '{"nested": {"subkey": 1, "subkey": 2}}',
        "exp_zz_dup_nested_list": '{"items": [{"k": 1, "k": 2}]}',
        "exp_zz_dup_priv": '{"private": true, "private": false}',
        "exp_zz_dup_iso": '{"isolation_policy": "GOVERNANCE_ISOLATED", "isolation_policy": "STANDARD"}',
        "exp_zz_dup_cross": '{"cross_project": false, "cross_project": true}',
        "exp_zz_nan": '{"score": NaN}',
        "exp_zz_inf": '{"nested": {"limit": Infinity}}',
        "exp_zz_neginf": '{"limits": [-Infinity]}',
        "exp_zz_empty": "",
        "exp_zz_whitespace": "   \n\t  ",
    }
    for eid, raw in bad_cases.items():
        _seed_record(eid, raw)
    mem.close()

    # Nullable retrieval_metadata_json DB for SQL NULL test
    null_db = tmp_path / "src_patch4_null.db"
    ncon = sqlite3.connect(str(null_db))
    ncon.executescript(
        """
        CREATE TABLE experiences (
            experience_id TEXT PRIMARY KEY, root_task_id TEXT NOT NULL, workflow_id TEXT, event_id TEXT,
            experience_type TEXT NOT NULL, title TEXT NOT NULL, problem_description TEXT NOT NULL,
            solution_summary TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', framework TEXT NOT NULL DEFAULT '',
            tools_used_json TEXT NOT NULL DEFAULT '[]', execution_environment TEXT NOT NULL DEFAULT '',
            verification_status TEXT NOT NULL DEFAULT 'VERIFIED', quality_score REAL NOT NULL DEFAULT 0.9,
            source_type TEXT NOT NULL DEFAULT 'official_curated', source_reference TEXT NOT NULL DEFAULT '',
            model_id TEXT, adapter_sha256 TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            knowledge_category TEXT NOT NULL DEFAULT 'security_knowledge', prerequisites_json TEXT NOT NULL DEFAULT '[]',
            knowledge_content TEXT NOT NULL DEFAULT '', confidence REAL NOT NULL DEFAULT 0.9,
            version_context TEXT NOT NULL DEFAULT '', retrieval_metadata_json TEXT,
            is_failed_approach INTEGER NOT NULL DEFAULT 0, audit_notes TEXT NOT NULL DEFAULT '', project_id TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE experience_steps (
            step_id TEXT PRIMARY KEY, experience_id TEXT NOT NULL, sequence_number INTEGER NOT NULL,
            action_type TEXT NOT NULL, action_description TEXT NOT NULL, input_summary TEXT,
            output_summary TEXT, verification_result TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE experience_evidence (
            evidence_id TEXT PRIMARY KEY, experience_id TEXT NOT NULL, evidence_type TEXT NOT NULL,
            artifact_reference TEXT, checksum TEXT, verification_details TEXT, timestamp TEXT NOT NULL
        );
        CREATE TABLE experience_tags (
            experience_id TEXT NOT NULL, tag TEXT NOT NULL, tag_type TEXT DEFAULT 'general'
        );
        CREATE TABLE pei_unified_knowledge_model (
            knowledge_id TEXT PRIMARY KEY, source_project TEXT, source_milestone TEXT, unified_categories_json TEXT,
            lifecycle_status TEXT, verification_evidence TEXT, known_limitations_json TEXT, applicable_scope TEXT,
            cross_project_reusable INTEGER, conflict_notes TEXT, source_provenance TEXT, updated_at TEXT,
            evidence_status TEXT, isolation_policy TEXT
        );
        INSERT INTO experiences (experience_id, root_task_id, experience_type, title, problem_description, verification_status, source_type, created_at, updated_at, retrieval_metadata_json)
        VALUES ('exp_null_rmeta', 't1', 'security_knowledge', 'Null rmeta', 'Desc', 'VERIFIED', 'official_curated', '2026-12-26T00:00:00Z', '2026-12-26T00:00:00Z', NULL);
        INSERT INTO pei_unified_knowledge_model (knowledge_id, source_project, source_milestone, unified_categories_json, lifecycle_status, applicable_scope, cross_project_reusable, source_provenance, updated_at, evidence_status, isolation_policy)
        VALUES ('exp_null_rmeta', 'curated_ref', 'M1', '["universal_engineering"]', 'VERIFIED', 'cross_project', 1, 'ref', '2026-12-26T00:00:00Z', 'COMPLETE', 'STANDARD');
        """
    )
    ncon.commit()
    ncon.close()

    exporter = OfficialKnowledgeExporter(db_path)

    # All three valid patterns export cleanly (both experience and unified paths)
    out_ok = tmp_path / "patch4_valid.db"
    patch4_approval = migrate_id_manifest_to_hash_bound(
        db_path,
        OwnerApprovalManifest(
            approval_reference="APR-PATCH4-OK",
            approved_experience_ids=frozenset(
                {"exp_aaa_valid_ordinary", "exp_aaa_valid_nested", "exp_aaa_valid_cross"}
            ),
            approved_unified_knowledge_ids=frozenset(
                {"exp_aaa_valid_ordinary", "exp_aaa_valid_nested", "exp_aaa_valid_cross"}
            ),
        ),
    )
    counts = exporter.export_sqlite_snapshot(
        out_db_path=out_ok,
        approval=patch4_approval,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        key_id="k1",
    )
    assert out_ok.exists()
    assert counts["experiences"] == 3
    assert counts["unified_knowledge"] == 3

    # Every bad case must fail closed on both experience and unified paths with zero partial SQLite output
    for eid in bad_cases:
        out_exp = tmp_path / f"fail_exp_{eid}.db"
        with pytest.raises(OfficialExportSecurityError):
            exporter.export_sqlite_snapshot(
                out_db_path=out_exp,
                approval=OwnerApprovalManifest(
                    approval_reference=f"APR-EXP-{eid}",
                    approved_experience_ids=frozenset({"exp_aaa_valid_ordinary", eid}),
                    record_approvals=patch4_approval.record_approvals,
                ),
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )
        assert not out_exp.exists(), f"Partial SQLite output survived experience failure for {eid}"

        out_uk = tmp_path / f"fail_uk_{eid}.db"
        with pytest.raises(OfficialExportSecurityError):
            exporter.export_sqlite_snapshot(
                out_db_path=out_uk,
                approval=OwnerApprovalManifest(
                    approval_reference=f"APR-UK-{eid}",
                    approved_experience_ids=frozenset({"exp_aaa_valid_ordinary"}),
                    approved_unified_knowledge_ids=frozenset({"exp_aaa_valid_ordinary", eid}),
                    record_approvals=patch4_approval.record_approvals,
                ),
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )
        assert not out_uk.exists(), f"Partial SQLite output survived unified failure for {eid}"

    # SQL NULL fails closed on both experience and unified paths with zero partial output
    null_exporter = OfficialKnowledgeExporter(null_db)
    for mode_name, manifest in (
        (
            "exp",
            OwnerApprovalManifest(
                approval_reference="APR-NULL-EXP",
                approved_experience_ids=frozenset({"exp_null_rmeta"}),
            ),
        ),
        (
            "uk",
            OwnerApprovalManifest(
                approval_reference="APR-NULL-UK",
                approved_unified_knowledge_ids=frozenset({"exp_null_rmeta"}),
            ),
        ),
    ):
        out_null = tmp_path / f"fail_null_{mode_name}.db"
        with pytest.raises(OfficialExportSecurityError):
            null_exporter.export_sqlite_snapshot(
                out_db_path=out_null,
                approval=manifest,
                kb_release_version="1.0.0",
                monotonic_revision=1,
                key_id="k1",
            )
        assert not out_null.exists(), f"Partial SQLite output survived NULL failure ({mode_name})"


def test_finding_a_mandatory_content_hash_binding_rejects_id_only_and_tampered_entities(tmp_path: Path) -> None:
    src_db = tmp_path / "src_finda.db"
    mem = _seed_mixed_source_db(src_db)
    mem.close()
    exporter = OfficialKnowledgeExporter(src_db)

    # 1. Legacy ID-only manifest lacking RecordApprovalEntry must fail closed
    with pytest.raises(OfficialExportApprovalError):
        exporter.export_sqlite_snapshot(
            out_db_path=tmp_path / "id_only_fail.db",
            approval=OwnerApprovalManifest(
                approval_reference="APR-LEGACY-ID-ONLY",
                approved_experience_ids=frozenset({"exp_official_01"}),
                approved_tech_ids=frozenset({"lang_python"}),
            ),
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )

    # 2. Explicitly attempting to disable content-hash binding must fail closed
    with pytest.raises(OfficialExportApprovalError):
        exporter.export_sqlite_snapshot(
            out_db_path=tmp_path / "bypass_flag_fail.db",
            approval=OwnerApprovalManifest(
                approval_reference="APR-BYPASS-TRY",
                approved_experience_ids=frozenset({"exp_official_01"}),
                require_content_hash_binding=False,
            ),
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )

    # 3. Migrated hash-bound manifest succeeds and detects post-approval tampering in auxiliary entities
    migrated = migrate_id_manifest_to_hash_bound(
        src_db,
        OwnerApprovalManifest(
            approval_reference="APR-MIGRATED",
            approved_experience_ids=frozenset({"exp_official_01"}),
            approved_pattern_ids=frozenset({"pat_off_1"}),
            approved_tech_ids=frozenset({"lang_python"}),
        ),
    )
    assert migrated.require_content_hash_binding is True
    assert len(migrated.record_approvals) == 3

    con = sqlite3.connect(str(src_db))
    con.execute("UPDATE pei_cross_project_patterns SET common_principle = 'TAMPERED' WHERE pattern_id = 'pat_off_1'")
    con.commit()
    con.close()
    with pytest.raises(OfficialExportApprovalError):
        exporter.export_sqlite_snapshot(
            out_db_path=tmp_path / "tampered_pat.db",
            approval=migrated,
            kb_release_version="1.0.0",
            monotonic_revision=1,
            key_id="k1",
        )



