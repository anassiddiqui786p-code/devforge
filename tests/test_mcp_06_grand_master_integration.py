"""
DEVFORGE MCP-06 — Cross-Workstream End-to-End Integration Tests (Stage 3 + Track II + Track III)
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tkinter as tk
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from desktop.app_controller import DesktopAppController  # noqa: E402
from desktop.ui_app import DevForgeDesktopApp  # noqa: E402
from mcp_server.auth import RemoteTokenStore  # noqa: E402
from mcp_server.remote_service import RemoteOfficialMcpService  # noqa: E402
from mcp_server.service import DevForgeReadOnlyMcpService  # noqa: E402
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_curation import CurationStagingStore  # noqa: E402
from pei.official_distribution import LocalDirectoryDistributionChannel  # noqa: E402
from pei.official_knowledge_store import OfficialKnowledgeExporter  # noqa: E402
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import TrustRootEntry, TrustRootRing  # noqa: E402
from pei.official_update_manager import OfficialKnowledgeHolder, OfficialKnowledgeUpdateManager  # noqa: E402
from pei.post_project_report import PostProjectLearningReportGenerator  # noqa: E402
from pei.technology_registry import TechnologyRegistry  # noqa: E402


def test_cross_workstream_stage3_track2_track3_end_to_end(tmp_path: Path) -> None:
    # 1. Seed Owner Admin Layer-B DB + User Private Layer-B DB
    admin_layer_b = tmp_path / "admin_personal_pei.db"
    amem = ExperienceMemoryStore(db_path=admin_layer_b, read_only=False)
    areg = TechnologyRegistry(amem)
    CrossProjectSynthesisEngine(amem)
    PostProjectLearningReportGenerator(amem, registry=areg)
    amem.upsert_experience(
        experience_id="exp_sp_ssrf_path_csv_guards",
        root_task_id="t_ssrf",
        experience_type="security_pattern",
        knowledge_category="security_knowledge",
        title="SellerPilot Defense-in-Depth: SSRF CIDR Guard & CSV CWE-1236",
        problem_description="URL fetchers risk SSRF on private CIDRs.",
        solution_summary="Reject private CIDRs via ipaddress and quote-prefix CSV formulas.",
        knowledge_content="Reject private CIDRs via ipaddress and quote-prefix CSV formulas.",
        language="Python",
        framework="FastAPI",
        verification_status="AUDITED",
        source_type="historical_curriculum",
        project_id="sellerpilot",
        tags=["ssrf", "sellerpilot", "security"],
    )
    amem.add_evidence("exp_sp_ssrf_path_csv_guards", evidence_type="audit", artifact_reference="GitHub/SellerPilot/url_extractor.py")
    with amem.lock, amem.connection:
        amem.connection.execute(
            """
            INSERT INTO pei_unified_knowledge_model (
                knowledge_id, source_project, source_milestone, unified_categories_json,
                lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                updated_at, evidence_status, verification_scope, isolation_policy, known_limitations_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "exp_sp_ssrf_path_csv_guards",
                "sellerpilot",
                "PEI-03",
                '["security_pattern", "language_specific"]',
                "AUDITED",
                "cross_project",
                1,
                "GitHub/SellerPilot/url_extractor.py",
                "2026-12-27T00:00:00Z",
                "COMPLETE",
                "PYTHON_FASTAPI_SQLITE_LOCAL_VERIFIED",
                "STANDARD",
                "[]",
            ),
        )
    amem.close()

    # 2. Stage 3 Curation Staging -> Explicit Owner Review -> Hash-Bound ApprovalManifest -> Signed Release
    staging = CurationStagingStore(tmp_path / "curation_staging.db")
    staging.prepare_from_layer_b(admin_layer_b, target_ids=frozenset({"exp_sp_ssrf_path_csv_guards"}))
    cand = staging.list_candidates()[0]
    assert "SellerPilot" not in cand["sanitized_title"]
    assert cand["owner_approved"] == 0

    staging.record_owner_decision(
        curated_candidate_id=cand["curated_candidate_id"],
        decision="APPROVED_FOR_OFFICIAL_CURATION",
        expected_content_hash=cand["content_hash_sha256"],
        reviewed_by="OWNER_ADMIN",
        owner_context="owner_e2e_test",
    )
    manifest = staging.build_owner_approval_manifest(approval_reference="APR-E2E-1")
    mat_src = tmp_path / "materialized_official_src.db"
    staging.materialize_sanitized_export_source(mat_src)

    vault = Ed25519KeyManager(vault_path=tmp_path / "signing_vault.json")
    kreg = vault.init_signing_key("e2e-signing-key")
    ring = TrustRootRing(
        [TrustRootEntry(key_id=kreg.key_id, ed25519_public_key_b64=kreg.ed25519_public_key_b64, status="active")]
    )
    mirror_dir = tmp_path / "public_mirror"
    rel_dir = mirror_dir / "v1.0.0_r1"
    OfficialKnowledgeExporter(mat_src).build_signed_release_bundle(
        out_dir=rel_dir,
        approval=manifest,
        key_manager=vault,
        kb_release_version="1.0.0",
        monotonic_revision=1,
        trust_ring=ring,
        changelog_summary="E2E curated SSRF security knowledge",
    )

    # 3. End-User DevForge instance has PRIVATE Layer-B DB + installs Official KB via Track II channel
    user_ceicle_db = tmp_path / "user_personal.db"
    umem = ExperienceMemoryStore(db_path=user_ceicle_db, read_only=False)
    ureg = TechnologyRegistry(umem)
    CrossProjectSynthesisEngine(umem)
    PostProjectLearningReportGenerator(umem, registry=ureg)
    umem.upsert_experience(
        experience_id="exp_user_private_work_note",
        root_task_id="t_upriv",
        experience_type="project_experience",
        title="User Private Note on SSRF Proxy",
        problem_description="Private company proxy IP list",
        solution_summary="Internal corp secret workaround",
        verification_status="VERIFIED",
        source_type="desktop",
    )
    umem.close()
    user_sha_before = hashlib.sha256(user_ceicle_db.read_bytes()).hexdigest()

    user_official_root = tmp_path / "user_official"
    upd = OfficialKnowledgeUpdateManager(official_root=user_official_root, trust_ring=ring)
    inst = upd.download_and_install_update(LocalDirectoryDistributionChannel(mirror_dir))
    assert inst["installed"] is True

    # 4. Combined Local MCP STDIO Service retrieves BOTH Official sanitized + User private
    local_svc = DevForgeReadOnlyMcpService(
        db_path=user_ceicle_db,
        access_mode="read_only",
        official_root=user_official_root,
        official_trust_ring=ring,
    )
    res_local = local_svc.invoke_tool("devforge_search_knowledge", {"query": "SSRF", "max_items": 10})
    local_ids = {i["experience_id"]: i["knowledge_layer"] for i in res_local["recommended_items"]}
    assert local_ids.get("exp_sp_ssrf_path_csv_guards") == "OFFICIAL"
    assert local_ids.get("exp_user_private_work_note") == "PERSONAL"
    local_svc.close()

    # 5. Track III Remote MCP exposes ONLY Official sanitized knowledge & ZERO Personal PEI
    tok_store = RemoteTokenStore(db_path=tmp_path / "remote_auth.db", expected_audience="https://127.0.0.1/mcp")
    raw_tok, _ = tok_store.issue_opaque_token(sub="ext_dev", client_id="ext_cli", org_id="org_ext", role="AUTHENTICATED_USER")
    principal, _ = tok_store.authenticate_bearer(f"Bearer {raw_tok}")

    remote_svc = RemoteOfficialMcpService(
        official_root=user_official_root,
        trust_ring=ring,
        token_store=tok_store,
        tenant_db_path=tmp_path / "remote_tenant.db",
    )
    res_remote = remote_svc.invoke_tool(principal, "devforge_remote_search_official", {"query": "SSRF", "max_items": 10})
    remote_ids = [i["experience_id"] for i in res_remote["items"]]
    assert "exp_sp_ssrf_path_csv_guards" in remote_ids
    assert "exp_user_private_work_note" not in remote_ids
    assert "SellerPilot" not in json.dumps(res_remote)
    assert "Internal corp secret workaround" not in json.dumps(res_remote)
    remote_svc.close()

    assert hashlib.sha256(user_ceicle_db.read_bytes()).hexdigest() == user_sha_before


def test_desktop_ui_stage3_curation_workbench_renders_cleanly(tmp_path: Path) -> None:
    root = tk.Tk()
    root.withdraw()
    ctrl = DesktopAppController(
        settings_path=tmp_path / "settings.json",
        usage_db_path=tmp_path / "usage.db",
        vault_path=tmp_path / "vault.json",
        session_db_path=tmp_path / "sessions.db",
        ceicle_db_path=tmp_path / "ceicle.db",
        official_root_dir=tmp_path / "official",
        curation_staging_db_path=tmp_path / "curation_staging.db",
        repo_root=ROOT_DIR,
    )
    ctrl.experience_memory.upsert_experience(
        experience_id="exp_ui_test_1",
        root_task_id="t_ui",
        experience_type="security_knowledge",
        knowledge_category="security_knowledge",
        title="SellerPilot Test Pattern",
        problem_description="Test",
        solution_summary="Sanitized test solution",
        knowledge_content="Sanitized test solution",
        language="Python",
        verification_status="AUDITED",
        source_type="historical_curriculum",
    )
    CrossProjectSynthesisEngine(ctrl.experience_memory)
    with ctrl.experience_memory.lock, ctrl.experience_memory.connection:
        ctrl.experience_memory.connection.execute(
            """
            INSERT INTO pei_unified_knowledge_model (
                knowledge_id, source_project, source_milestone, unified_categories_json,
                lifecycle_status, applicable_scope, cross_project_reusable, source_provenance,
                updated_at, evidence_status, verification_scope, isolation_policy, known_limitations_json
            ) VALUES ('exp_ui_test_1', 'sellerpilot', 'PEI-03', '["security_pattern"]', 'AUDITED', 'cross_project', 1, 'cur', '2026-12-27T00:00:00Z', 'COMPLETE', 'PYTHON_FASTAPI_SQLITE_LOCAL_VERIFIED', 'STANDARD', '[]')
            """
        )

    app = DevForgeDesktopApp(ctrl, master=root, auto_poll_resources=False)
    try:
        wb = app._action_open_curation_review_dialog(suppress_dialogs=True)
        # Seed 1 candidate through controller & verify zero silent auto-approvals
        ctrl.prepare_curation_staging(target_ids=frozenset({"exp_ui_test_1"}))
        wb["reload"]()
        cands = ctrl.list_curation_candidates()
        assert len(cands) == 1
        assert cands[0]["owner_approved"] == 0
        assert cands[0]["review_state"] == "PENDING_OWNER_REVIEW"
        wb["window"].destroy()
    finally:
        app.close()
