"""
DEVFORGE MCP-06 Track I (T1-4) — Windows-Safe Atomic Update Manager & Rollback Tests
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import sys
import zipfile
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_knowledge_store import OfficialKnowledgeExporter, OwnerApprovalManifest, migrate_id_manifest_to_hash_bound  # noqa: E402
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import InvalidManifestSignatureError, TrustRootEntry, TrustRootRing  # noqa: E402
from pei.official_update_manager import (  # noqa: E402
    DowngradeRejectedError,
    IncompatibleBundleError,
    OfficialKnowledgeHolder,
    OfficialKnowledgeUpdateManager,
)
from pei.post_project_report import PostProjectLearningReportGenerator  # noqa: E402
from pei.technology_registry import TechnologyRegistry  # noqa: E402


def _make_signed_bundle(
    tmp_path: Path,
    *,
    vault: Ed25519KeyManager,
    ring: TrustRootRing,
    version: str,
    rev: int,
    exp_ids: list[str],
    out_name: str,
) -> Path:
    src = tmp_path / f"src_{out_name}.db"
    mem = ExperienceMemoryStore(db_path=src, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)
    for eid in exp_ids:
        mem.upsert_experience(
            experience_id=eid,
            root_task_id=f"task_{eid}",
            experience_type="implementation_procedure",
            knowledge_category="programming_knowledge",
            title=f"Pattern {eid} guidance",
            problem_description=f"Problem solved by {eid}",
            solution_summary=f"Apply {eid} safely",
            language="Python",
            verification_status="VERIFIED",
            source_type="official_curated",
        )
    mem.close()
    bundle_dir = tmp_path / f"bundle_{out_name}"
    approval = migrate_id_manifest_to_hash_bound(
        src,
        OwnerApprovalManifest(
            approval_reference=f"APR-{version}",
            approved_experience_ids=frozenset(exp_ids),
            approved_tech_ids=frozenset({"lang_python"}),
        ),
    )
    OfficialKnowledgeExporter(src).build_signed_release_bundle(
        out_dir=bundle_dir,
        approval=approval,
        key_manager=vault,
        kb_release_version=version,
        monotonic_revision=rev,
        trust_ring=ring,
        created_at_utc="2026-12-26T15:20:00Z",
    )
    return bundle_dir


def test_atomic_updates_concurrent_reader_rollback_crash_and_guards(tmp_path: Path) -> None:
    vault = Ed25519KeyManager(vault_path=tmp_path / "vault.json")
    reg = vault.init_signing_key("upd-key-1")
    ring = TrustRootRing(
        [TrustRootEntry(key_id=reg.key_id, ed25519_public_key_b64=reg.ed25519_public_key_b64, status="active")]
    )

    b1 = _make_signed_bundle(tmp_path, vault=vault, ring=ring, version="1.0.0", rev=1, exp_ids=["exp_v1"], out_name="b1")
    b2 = _make_signed_bundle(tmp_path, vault=vault, ring=ring, version="1.0.1", rev=2, exp_ids=["exp_v1", "exp_v2"], out_name="b2")

    official_root = tmp_path / "official_root"
    upd = OfficialKnowledgeUpdateManager(official_root=official_root, trust_ring=ring)

    # Seed orphaned crash artifacts BEFORE installing -> must clean cleanly
    orphan_stage = official_root / "staging" / "crashed_tx"
    orphan_stage.mkdir(parents=True, exist_ok=True)
    (orphan_stage / "junk.txt").write_text("partial", encoding="utf-8")
    orphan_ptr = official_root / "active_release.json.tmp.999.abc"
    orphan_ptr.write_text("{bad json", encoding="utf-8")

    # Install v1 via offline zip archive!
    zip_v1 = tmp_path / "offline_v1.zip"
    with zipfile.ZipFile(zip_v1, "w") as zf:
        for p in b1.iterdir():
            if p.is_file():
                zf.write(p, arcname=p.name)

    res1 = upd.install_from_zip(zip_v1)
    assert res1["installed"] is True
    assert res1["release_id"] == "v1.0.0_r1"
    assert not orphan_stage.exists()
    assert not orphan_ptr.exists()

    # Open a live concurrent Windows SQLite reader locking v1's DB file!
    holder = OfficialKnowledgeHolder(official_root=official_root, trust_ring=ring)
    store1 = holder.get_store()
    assert store1 is not None
    assert [e.experience_id for e in store1.memory.list_experiences(limit=10)] == ["exp_v1"]

    # Upgrade v1 -> v2 WHILE store1 holds open Windows lock on releases/v1.0.0_r1/official_knowledge.db!
    res2 = upd.install_from_bundle_dir(b2)
    assert res2["installed"] is True
    assert res2["release_id"] == "v1.0.1_r2"
    assert res2["previous_release_id"] == "v1.0.0_r1"

    # Holder hot-reloads cleanly without process restart
    assert holder.refresh_if_needed() is True
    store2 = holder.get_store()
    assert store2 is not None
    assert sorted(e.experience_id for e in store2.memory.list_experiences(limit=10)) == ["exp_v1", "exp_v2"]
    assert holder.reload_count == 1

    # Downgrade rejection (re-installing v1 over active v2 fails closed!)
    with pytest.raises(DowngradeRejectedError):
        upd.install_from_bundle_dir(b1)
    assert upd.read_active_pointer().active_release_id == "v1.0.1_r2"

    # Verified rollback back to v1.0.0_r1
    rb = upd.rollback_to_previous()
    assert rb["rolled_back"] is True
    assert rb["active_release_id"] == "v1.0.0_r1"
    assert holder.refresh_if_needed() is True
    store_rb = holder.get_store()
    assert [e.experience_id for e in store_rb.memory.list_experiences(limit=10)] == ["exp_v1"]
    assert holder.reload_count == 2

    # Incompatible schema version rejected cleanly (APP_UPGRADE_REQUIRED)
    bad_man = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
    bad_man["kb_format_version"] = 99
    bad_dir = tmp_path / "bad_fmt"
    bad_dir.mkdir()
    for f in b2.iterdir():
        (bad_dir / f.name).write_bytes(f.read_bytes())
    sig_bad = vault.sign_manifest(bad_man)
    (bad_dir / "manifest.json").write_text(json.dumps(bad_man), encoding="utf-8")
    (bad_dir / "manifest.json.sig").write_text(sig_bad, encoding="utf-8")
    with pytest.raises(IncompatibleBundleError):
        upd.install_from_bundle_dir(bad_dir)

    # Tampered signature rejected cleanly
    (bad_dir / "manifest.json.sig").write_text("A" * 86 + "==", encoding="utf-8")
    with pytest.raises(InvalidManifestSignatureError):
        upd.install_from_bundle_dir(bad_dir)

    # Revoked key blocks even loading an already-installed release
    revoked_ring = TrustRootRing(
        [
            TrustRootEntry(
                key_id=reg.key_id,
                ed25519_public_key_b64=reg.ed25519_public_key_b64,
                status="revoked",
                revoked_at_utc="2026-12-26T16:00:00Z",
            )
        ]
    )
    rev_holder = OfficialKnowledgeHolder(official_root=official_root, trust_ring=revoked_ring)
    assert rev_holder.get_store() is None
    assert "RevokedSigningKeyError" in (rev_holder.get_status_snapshot()["trust_error"] or "")

    holder.close()
    rev_holder.close()
