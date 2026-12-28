"""
DEVFORGE MCP-06 Track I (T1-5) — Dual-Layer Retrieval, Registry Merge & Hot-Reload Tests
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from mcp_server.service import DevForgeReadOnlyMcpService  # noqa: E402
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_knowledge_store import OfficialKnowledgeExporter, OwnerApprovalManifest, migrate_id_manifest_to_hash_bound  # noqa: E402
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import TrustRootEntry, TrustRootRing  # noqa: E402
from pei.official_update_manager import OfficialKnowledgeUpdateManager  # noqa: E402
from pei.post_project_report import PostProjectLearningReportGenerator  # noqa: E402
from pei.technology_registry import TechnologyRegistry  # noqa: E402


def _seed_personal_db(db_path: Path) -> None:
    mem = ExperienceMemoryStore(db_path=db_path, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)

    mem.upsert_experience(
        experience_id="exp_personal_fastapi",
        root_task_id="task_p_1",
        experience_type="implementation_procedure",
        knowledge_category="framework_knowledge",
        title="FastAPI dependency injection personal fix",
        problem_description="Personal project needed custom FastAPI Depends cleanup",
        solution_summary="Yield database session cleanly in FastAPI dependency.",
        language="Python",
        framework="FastAPI",
        verification_status="VERIFIED",
        quality_score=0.88,
        source_type="desktop",
        source_reference="personal_notes",
        tags=["python", "fastapi"],
    )
    # Give Python local practiced L5 override without altering DB during official updates
    reg.register(
        tech_id="lang_python",
        name="Python",
        category="language",
        supported_versions=["3.13"],
        discovery_source="local_practice",
        knowledge_coverage="local custom coverage",
        retrieval_available=True,
        practical_eval_status="LOCAL_PRACTICE_L5",
        status="VERIFIED",
        competence_level=5,
        known_limitations=["Local limitation retained"],
    )
    mem.close()


def _build_official_release(
    tmp_path: Path,
    *,
    vault: Ed25519KeyManager,
    ring: TrustRootRing,
    version: str,
    rev: int,
    extra_title: str,
    tech_lim: str,
    out_name: str,
) -> Path:
    src = tmp_path / f"admin_src_{out_name}.db"
    mem = ExperienceMemoryStore(db_path=src, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)
    mem.upsert_experience(
        experience_id=f"exp_off_{out_name}",
        root_task_id=f"task_off_{out_name}",
        experience_type="security_knowledge",
        knowledge_category="security_knowledge",
        title=extra_title,
        problem_description="FastAPI Python security hardening checklist",
        solution_summary="Validate inputs strictly using Pydantic and bound SQLite parameters.",
        knowledge_content="Strict FastAPI input validation + bound SQL.",
        language="Python",
        framework="FastAPI",
        verification_status="VERIFIED",
        quality_score=0.96,
        source_type="official_curated",
        source_reference="official_guide",
        tags=["python", "fastapi", "security"],
    )
    reg.register(
        tech_id="lang_python",
        name="Python",
        category="language",
        supported_versions=["3.12", "3.13"],
        discovery_source="official_curated",
        knowledge_coverage="official baseline",
        retrieval_available=True,
        practical_eval_status="OFFICIAL_VERIFIED_L4",
        status="VERIFIED",
        competence_level=4,
        known_limitations=[tech_lim],
    )
    mem.close()
    out_dir = tmp_path / f"off_bundle_{out_name}"
    approval = migrate_id_manifest_to_hash_bound(
        src,
        OwnerApprovalManifest(
            approval_reference=f"APR-{version}",
            approved_experience_ids=frozenset({f"exp_off_{out_name}"}),
            approved_tech_ids=frozenset({"lang_python"}),
        ),
    )
    OfficialKnowledgeExporter(src).build_signed_release_bundle(
        out_dir=out_dir,
        approval=approval,
        key_manager=vault,
        kb_release_version=version,
        monotonic_revision=rev,
        trust_ring=ring,
        created_at_utc="2026-12-26T15:30:00Z",
    )
    return out_dir


def test_mcp_dual_layer_retrieval_registry_merge_and_hot_reload(tmp_path: Path) -> None:
    personal_db = tmp_path / "personal_ceicle.db"
    _seed_personal_db(personal_db)
    personal_before = (personal_db.stat().st_size, personal_db.stat().st_mtime_ns)

    official_root = tmp_path / "official"
    vault = Ed25519KeyManager(vault_path=tmp_path / "vault.json")
    kreg = vault.init_signing_key("dual-key-1")
    ring = TrustRootRing(
        [TrustRootEntry(key_id=kreg.key_id, ed25519_public_key_b64=kreg.ed25519_public_key_b64, status="active")]
    )

    b1 = _build_official_release(
        tmp_path,
        vault=vault,
        ring=ring,
        version="1.0.0",
        rev=1,
        extra_title="Official FastAPI Security Baseline v1",
        tech_lim="Official v1 advisory note",
        out_name="v1",
    )
    b2 = _build_official_release(
        tmp_path,
        vault=vault,
        ring=ring,
        version="1.0.1",
        rev=2,
        extra_title="Official FastAPI Security Baseline v2 Update",
        tech_lim="Official v2 advisory note",
        out_name="v2",
    )

    upd = OfficialKnowledgeUpdateManager(official_root=official_root, trust_ring=ring)
    upd.install_from_bundle_dir(b1)

    # Start ONE long-lived read_only MCP service
    svc = DevForgeReadOnlyMcpService(
        db_path=personal_db,
        access_mode="read_only",
        official_root=official_root,
        official_trust_ring=ring,
    )
    try:
        st1 = svc.invoke_tool("devforge_status", {"include_counts": True})
        assert st1["official_knowledge"]["installed"] is True
        assert st1["official_knowledge"]["kb_release_version"] == "1.0.0"
        assert st1["fingerprint"]["restart_recommended"] is False

        # Combined search returns BOTH Official & Personal items cleanly tagged
        res1 = svc.invoke_tool(
            "devforge_search_knowledge",
            {"query": "FastAPI validation dependency Python", "language": "Python", "framework": "FastAPI", "max_items": 8},
        )
        layers = {item["experience_id"]: item["knowledge_layer"] for item in res1["recommended_items"]}
        assert layers["exp_off_v1"] == "OFFICIAL"
        assert layers["exp_personal_fastapi"] == "PERSONAL"

        # Registry merge preserves Personal L5 AND surfaces Official baseline/limitations
        cap1 = svc.invoke_tool("devforge_get_technology_capabilities", {"tech_name_or_id": "lang_python"})
        p1 = cap1["profiles"][0]
        assert p1["knowledge_layer"] == "MERGED"
        assert p1["source_layers"] == ["OFFICIAL", "PERSONAL"]
        assert p1["competence_level"] == 5  # Personal higher competence preserved!
        assert p1["official_baseline"]["competence_level"] == 4
        assert "Official v1 advisory note" in p1["known_limitations"]
        assert "Local limitation retained" in p1["known_limitations"]

        # Hot-install v1.0.1 WHILE MCP service remains running (no restart!)
        upd.install_from_bundle_dir(b2)
        res2 = svc.invoke_tool(
            "devforge_search_knowledge",
            {"query": "FastAPI validation dependency Python", "language": "Python", "framework": "FastAPI", "max_items": 8},
        )
        ids2 = {item["experience_id"] for item in res2["recommended_items"]}
        assert "exp_off_v2" in ids2
        st2 = svc.invoke_tool("devforge_status", {"include_counts": False})
        assert st2["official_knowledge"]["kb_release_version"] == "1.0.1"
        assert st2["official_knowledge"]["hot_reload_count"] >= 1
    finally:
        svc.close()

    # Personal DB remained read-only & untouched throughout!
    personal_after = (personal_db.stat().st_size, personal_db.stat().st_mtime_ns)
    assert personal_before == personal_after
