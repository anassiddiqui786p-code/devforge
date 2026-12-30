"""
DEVFORGE MCP-06 Track I (T1-6 & T1-7) — Desktop UI, Sync Migration, Admin CLI & Community Contribution Tests
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tkinter as tk
import zipfile
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import devforge_mcp_admin  # noqa: E402
from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from desktop import DesktopAppController, DevForgeDesktopApp  # noqa: E402
from pei.community_contributor import (  # noqa: E402
    CommunityContributionExporter,
    ContributionConfirmationRequiredError,
    ContributionDisabledError,
)
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import TrustRootEntry, TrustRootRing  # noqa: E402
from pei.official_update_manager import (  # noqa: E402
    MCP06_T1_MIGRATION_ID,
    rollback_mcp06_t1_sync_migration,
)
from pei.post_project_report import PostProjectLearningReportGenerator  # noqa: E402
from pei.technology_registry import TechnologyRegistry  # noqa: E402


def _make_admin_bundle_via_cli(
    tmp_path: Path,
    *,
    vault_path: Path,
    key_id: str,
    version: str,
    rev: int,
    exp_id: str,
    out_dir: Path,
    ring_holder: list[TrustRootRing],
) -> None:
    src_db = tmp_path / f"admin_src_{version}_{rev}.db"
    mem = ExperienceMemoryStore(db_path=src_db, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)
    mem.upsert_experience(
        experience_id=exp_id,
        root_task_id=f"t_{exp_id}",
        experience_type="implementation_procedure",
        knowledge_category="programming_knowledge",
        title=f"Official Curated Lesson {version}",
        problem_description="Prevent unsafe file replacement on Windows",
        solution_summary="Flush, fsync, and use os.replace onto immutable directories.",
        language="Python",
        verification_status="VERIFIED",
        source_type="official_curated",
    )
    mem.close()

    from dataclasses import asdict
    from pei.official_knowledge_store import OwnerApprovalManifest, migrate_id_manifest_to_hash_bound

    migrated = migrate_id_manifest_to_hash_bound(
        src_db,
        OwnerApprovalManifest(
            approval_reference=f"APR-{version}",
            approved_by="OWNER_ADMIN",
            approved_experience_ids=frozenset({exp_id}),
            approved_tech_ids=frozenset({"lang_python"}),
        ),
    )
    approval_file = tmp_path / f"approval_{version}_{rev}.json"
    approval_file.write_text(
        json.dumps(
            {
                "approval_reference": migrated.approval_reference,
                "approved_by": migrated.approved_by,
                "approved_experience_ids": sorted(migrated.approved_experience_ids),
                "approved_tech_ids": sorted(migrated.approved_tech_ids),
                "require_content_hash_binding": True,
                "record_approvals": [asdict(e) for e in migrated.record_approvals],
            }
        ),
        encoding="utf-8",
    )

    rc = devforge_mcp_admin.main(
        [
            "--vault-path",
            str(vault_path),
            "export-official-kb",
            "--source-db",
            str(src_db),
            "--approval-file",
            str(approval_file),
            "--out-dir",
            str(out_dir),
            "--kb-version",
            version,
            "--revision",
            str(rev),
            "--changelog",
            f"Release {version}",
        ],
        trust_ring=ring_holder[0],
    )
    assert rc == 0
    assert (
        devforge_mcp_admin.main(
            ["--vault-path", str(vault_path), "verify-bundle", "--bundle-dir", str(out_dir)],
            trust_ring=ring_holder[0],
        )
        == 0
    )


def test_desktop_controller_ui_sync_migration_and_admin_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vault_path = tmp_path / "admin_vault.json"
    kmgr = Ed25519KeyManager(vault_path=vault_path)
    reg = kmgr.init_signing_key("ui-test-key-1")
    ring = TrustRootRing(
        [TrustRootEntry(key_id=reg.key_id, ed25519_public_key_b64=reg.ed25519_public_key_b64, status="active")]
    )

    b1 = tmp_path / "bundle_v1"
    b2 = tmp_path / "bundle_v2"
    _make_admin_bundle_via_cli(
        tmp_path, vault_path=vault_path, key_id=reg.key_id, version="1.0.0", rev=1, exp_id="exp_cli_v1", out_dir=b1, ring_holder=[ring]
    )
    _make_admin_bundle_via_cli(
        tmp_path, vault_path=vault_path, key_id=reg.key_id, version="1.0.1", rev=2, exp_id="exp_cli_v2", out_dir=b2, ring_holder=[ring]
    )
    capsys.readouterr()

    zip_v2 = tmp_path / "bundle_v2.zip"
    with zipfile.ZipFile(zip_v2, "w") as zf:
        for f in b2.iterdir():
            if f.is_file():
                zf.write(f, arcname=f.name)

    ctrl = DesktopAppController(
        workspace_root=ROOT_DIR,
        settings_path=tmp_path / "settings.json",
        event_log_path=tmp_path / "events.jsonl",
        usage_db_path=tmp_path / "usage.db",
        ceicle_db_path=tmp_path / "ceicle.db",
        official_root_dir=tmp_path / "official_root",
        official_trust_ring=ring,
        repo_root=ROOT_DIR,
    )
    root = tk.Tk()
    root.withdraw()
    app = DevForgeDesktopApp(controller=ctrl, master=root, auto_poll_resources=False)
    try:
        # Community contributions must stay DISABLED by default
        assert ctrl.settings_store.settings.community_contributions_enabled is False
        assert ctrl.settings_store.settings.official_kb_auto_check is False

        app.switch_view("engineering")
        root.update()
        assert hasattr(app, "eng_official_kb_var")
        assert "Not Installed" in app.eng_official_kb_var.get()
        assert app._eng_contrib_btn.cget("text") == "Contribute (Off)"

        # Install v1 via UI action wrapper (dir) then upgrade v2 via UI zip import
        res1 = app._action_import_official_kb(b1)
        assert res1 is not None and res1["release_id"] == "v1.0.0_r1"
        assert "v1.0.0 (r1)" in app.eng_official_kb_var.get()

        res2 = app._action_import_official_kb(zip_v2)
        assert res2 is not None and res2["release_id"] == "v1.0.1_r2"
        assert "v1.0.1 (r2)" in app.eng_official_kb_var.get()

        # Verify Layer-B additive sync state recorded without altering personal tables
        sync_row = ctrl.experience_memory.connection.execute(
            "SELECT kb_release_version, monotonic_revision FROM official_kb_sync_state WHERE state_key='active'"
        ).fetchone()
        assert sync_row is not None and sync_row["kb_release_version"] == "1.0.1" and int(sync_row["monotonic_revision"]) == 2

        # Rollback via UI button action
        rb = app._action_rollback_official_kb(suppress_dialogs=True)
        assert rb is not None and rb["active_release_id"] == "v1.0.0_r1"
        assert "v1.0.0 (r1)" in app.eng_official_kb_var.get()

        # Verify sync migration rollback preserves personal experiences cleanly
        rb_mig = rollback_mcp06_t1_sync_migration(ctrl.experience_memory.connection)
        assert rb_mig["migration_id"] == MCP06_T1_MIGRATION_ID and rb_mig["rolled_back"] is True
        assert ctrl.experience_memory.has_table("experiences") is True
    finally:
        app.close()
        root.destroy()


def test_community_contributor_disabled_by_default_and_redaction_gate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "personal.db"
    mem = ExperienceMemoryStore(db_path=db_path, read_only=False)
    mem.upsert_experience(
        experience_id="exp_priv_contrib",
        root_task_id="task_c1",
        experience_type="debugging_lesson",
        knowledge_category="debugging_lesson",
        title="SQLite busy timeout fix in project C:\\Users\\Alice\\proj",
        problem_description="Contact alice@example.com for token AIzaSyDummySecretKey1234567890",
        solution_summary="Set busy_timeout=10000 cleanly.",
        language="Python",
        verification_status="VERIFIED",
    )

    ctrl = DesktopAppController(
        workspace_root=ROOT_DIR,
        settings_path=tmp_path / "settings.json",
        event_log_path=tmp_path / "events.jsonl",
        usage_db_path=tmp_path / "usage.db",
        ceicle_db_path=db_path,
        official_root_dir=tmp_path / "official_root",
        repo_root=ROOT_DIR,
    )
    try:
        # 1. Default disabled -> fail closed
        with pytest.raises(ContributionDisabledError):
            ctrl.prepare_community_contribution_preview("exp_priv_contrib")

        # 2. Explicit opt-in enables preview preparation (never uploads automatically)
        ctrl.settings_store.settings.community_contributions_enabled = True
        preview = ctrl.prepare_community_contribution_preview("exp_priv_contrib", contributor_alias="alice@example.com")
        assert preview["submission_status"] == "COMMUNITY_CANDIDATE"
        assert preview["auto_uploaded"] is False
        assert preview["requires_owner_review"] is True
        serialized = json.dumps(preview)
        assert "Alice" not in serialized
        assert "alice@example.com" not in serialized
        assert "AIzaSyDummySecretKey" not in serialized

        # 3. Export blocked without explicit user_confirmed=True
        out_cand = tmp_path / "contrib" / "cand_1.json"
        with pytest.raises(ContributionConfirmationRequiredError):
            ctrl.export_community_contribution(preview, out_path=out_cand, user_confirmed=False)
        assert not out_cand.exists()

        # 4. Confirmed export writes local candidate JSON & passes CLI admin review inspection
        res = ctrl.export_community_contribution(preview, out_path=out_cand, user_confirmed=True)
        assert res["exported"] is True
        assert out_cand.is_file()

        assert devforge_mcp_admin.main(["review-contribution", "--candidate-file", str(out_cand)]) == 0
        rev_out = json.loads(capsys.readouterr().out)
        assert rev_out["contribution_review"]["valid_candidate"] is True
        assert rev_out["contribution_review"]["submission_status"] == "COMMUNITY_CANDIDATE"
    finally:
        ctrl.shutdown()
        mem.close()
