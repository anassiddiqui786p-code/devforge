"""
DEVFORGE Phase 6 — Global Three-Channel Update Integration Verification.

Verifies the complete Hybrid Engineering Swarm (`14B.5 + SmolSwarm-9B`) updates through
DevForge's EXISTING Unified Three-Channel Update System in strictly isolated temp directories:
  1. Channel classification, version alignment (0.6.1), and build fingerprint coverage
  2. Desktop signed release packaging (including `swarm/`, `remote_kaggle_worker.py`, `updates/`)
     -> install -> upgrade -> startup import validation -> restart flag -> rollback -> user data preservation
  3. Standalone/Embedded MCP wheel (`devforge-mcp 0.6.1`) containing `swarm` + `inference` + `mcp_server`
     -> clean isolated venv install/upgrade (`0.6.0` -> `0.6.1`) -> real STDIO handshake + tool parity
     -> Antigravity config preservation -> rollback to `0.6.0`
  4. Official Engineering Intelligence curated Hybrid Swarm KB bundle -> Ed25519 sign -> install ->
     hot-reload retrieval -> zero personal PEI leakage -> rollback -> personal DB preservation
  5. Coordinated three-channel execution + `prepare_unified_release_packet` + `authorize_unified_publication` gate
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import venv
import zipfile

import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from desktop.version import (  # noqa: E402
    DESKTOP_APP_VERSION,
    MIN_REQUIRED_MCP_VERSION,
    RETRIEVAL_ENGINE_VERSION,
    SUPPORTED_KB_FORMAT_VERSION,
)
from mcp_server.service import SERVER_VERSION, compute_mcp_build_fingerprint  # noqa: E402
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_knowledge_store import (  # noqa: E402
    OfficialKnowledgeExporter,
    OwnerApprovalManifest,
    migrate_id_manifest_to_hash_bound,
)
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import TrustRootEntry, TrustRootRing  # noqa: E402
from pei.official_update_manager import (  # noqa: E402
    DEFAULT_DEVFORGE_APP_VERSION,
    OfficialKnowledgeHolder,
)
from updates import (  # noqa: E402
    CHANNEL_DESKTOP,
    CHANNEL_INTELLIGENCE,
    CHANNEL_MCP,
    CompatibilityDependency,
    DesktopUpdateAdapter,
    IntelligenceUpdateAdapter,
    McpUpdateAdapter,
    OwnerReleaseApproval,
    ReleaseApprovalError,
    ReleaseValidationEvidence,
    UnifiedUpdateCoordinator,
    UpdateStateStore,
    authorize_unified_publication,
    classify_affected_channels,
    create_signed_owner_approval,
    package_signed_desktop_release,
    prepare_unified_release_packet,
)


def _ephemeral_key_and_ring(tmp_dir: Path) -> tuple[Ed25519KeyManager, TrustRootRing]:
    km = Ed25519KeyManager(vault_path=tmp_dir / "signing_vault.json")
    pub = km.init_signing_key("phase6-test-ed25519-key", notes="Isolated Phase 6 test key")
    ring = TrustRootRing(
        [
            TrustRootEntry(
                key_id=pub.key_id,
                ed25519_public_key_b64=pub.ed25519_public_key_b64,
                status="active",
                valid_from_utc=pub.created_at_utc,
                notes="Isolated Phase 6 test key",
            )
        ]
    )
    return km, ring


def test_phase6_channel_classification_and_version_alignment() -> None:
    assert DESKTOP_APP_VERSION == "0.6.1"
    assert SERVER_VERSION == "0.6.1"
    assert DEFAULT_DEVFORGE_APP_VERSION == "0.6.1"
    assert MIN_REQUIRED_MCP_VERSION == "0.6.0"
    assert SUPPORTED_KB_FORMAT_VERSION == 1
    assert RETRIEVAL_ENGINE_VERSION == "1.0.0"

    pyproj = (ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "0.6.1"' in pyproj
    assert '"swarm"' in pyproj
    assert '"inference"' in pyproj

    assert classify_affected_channels(["hybrid_swarm"]) == [CHANNEL_DESKTOP, CHANNEL_MCP]
    assert classify_affected_channels(changed_paths=["01_SOURCE_CODE/swarm/smolswarm_adapter.py"]) == [
        CHANNEL_DESKTOP,
        CHANNEL_MCP,
    ]
    assert classify_affected_channels(changed_paths=["01_SOURCE_CODE/desktop/remote_kaggle_worker.py"]) == [
        CHANNEL_DESKTOP,
    ]
    assert classify_affected_channels(changed_paths=["01_SOURCE_CODE/mcp_server/service.py"]) == [
        CHANNEL_MCP,
    ]

    fp = compute_mcp_build_fingerprint(ROOT_DIR)
    assert isinstance(fp, str) and len(fp) == 16


def test_phase6_desktop_signed_bundle_includes_swarm_install_upgrade_rollback(tmp_path: Path) -> None:
    km, ring = _ephemeral_key_and_ring(tmp_path)
    mirror = tmp_path / "desktop_mirror"
    compat = CompatibilityDependency(
        min_desktop_version="0.6.0",
        min_mcp_version="0.6.0",
        min_kb_format_version=1,
        max_kb_format_version=1,
        supported_platforms=["win32", "linux", "darwin"],
        supported_arches=["amd64", "arm64", "x86_64"],
    )

    rel_dir = mirror / "desktop-v0.6.1"
    res = package_signed_desktop_release(
        source_root=ROOT_DIR,
        out_dir=rel_dir,
        desktop_version="0.6.1",
        monotonic_revision=2,
        key_manager=km,
        release_notes="Hybrid Engineering Swarm 14B.5 + SmolSwarm-9B v0.6.1",
        compatibility=compat,
        trust_ring=ring,
    )
    assert res["signature_verified"] is True
    bundle_zip = Path(res["bundle_path"])
    assert bundle_zip.is_file()

    with zipfile.ZipFile(bundle_zip, "r") as zf:
        names = set(zf.namelist())
    assert "01_SOURCE_CODE/swarm/smolswarm_adapter.py" in names
    assert "01_SOURCE_CODE/swarm/mcp_dispatch.py" in names
    assert "01_SOURCE_CODE/desktop/remote_kaggle_worker.py" in names
    assert "01_SOURCE_CODE/kaggle_runtime/inference_client.py" in names
    assert "01_SOURCE_CODE/updates/release_pipeline.py" in names
    assert not any(n.endswith((".db", ".safetensors", ".gguf", ".key")) for n in names)

    # Also stage a 0.6.0 baseline Desktop bundle inside mirror for real upgrade -> rollback test
    base_dir = tmp_path / "desktop_base_mirror" / "desktop-v0.6.0"
    package_signed_desktop_release(
        source_root=ROOT_DIR,
        out_dir=base_dir,
        desktop_version="0.6.0",
        monotonic_revision=1,
        key_manager=km,
        release_notes="Baseline 0.6.0",
        compatibility=compat,
        trust_ring=ring,
    )

    user_data_dir = tmp_path / "user_state"
    user_data_dir.mkdir(parents=True, exist_ok=True)
    personal_db = user_data_dir / "ceicle_memory.db"
    personal_db.write_bytes(b"PERSONAL_PEI_SENTINEL")
    user_settings = user_data_dir / "desktop_settings.json"
    user_settings.write_text('{"theme":"dark"}', encoding="utf-8")

    desk_root = tmp_path / "desktop_runtime"

    def _validate_staged(stage_dir: Path, _manifest: dict) -> None:
        src_p = stage_dir / "01_SOURCE_CODE"
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, r'" + str(src_p) + "'); "
                "from swarm.smolswarm_adapter import KAGGLE_SMOLSWARM_PROVIDER_ID; "
                "from desktop.remote_kaggle_worker import SmolSwarmRemoteRuntime; "
                "print(KAGGLE_SMOLSWARM_PROVIDER_ID)",
            ],
            capture_output=True,
            text=True,
            timeout=20.0,
        )
        assert proc.returncode == 0, f"Staged Desktop import check failed: {proc.stderr}"

    adapter_v1 = DesktopUpdateAdapter(
        desktop_root=desk_root,
        app_root=tmp_path / "non_git_app",
        current_version="0.5.9",
        trust_ring=ring,
        mirror_dir=tmp_path / "desktop_base_mirror",
        startup_validator=_validate_staged,
    )
    inst_base = adapter_v1.download_and_install()
    assert inst_base["desktop_version"] == "0.6.0"

    adapter_v2 = DesktopUpdateAdapter(
        desktop_root=desk_root,
        app_root=tmp_path / "non_git_app",
        current_version="0.6.0",
        trust_ring=ring,
        mirror_dir=mirror,
        startup_validator=_validate_staged,
    )
    rec = adapter_v2.check_for_updates(installed_mcp_version="0.6.1")
    assert rec.available_version == "0.6.1"
    inst_new = adapter_v2.download_and_install(installed_mcp_version="0.6.1")
    assert inst_new["desktop_version"] == "0.6.1"
    assert inst_new["restart_required"] is True

    rb = adapter_v2.rollback()
    assert rb["desktop_version"] == "0.6.0"
    assert personal_db.read_bytes() == b"PERSONAL_PEI_SENTINEL"
    assert user_settings.read_text(encoding="utf-8") == '{"theme":"dark"}'


def test_phase6_mcp_wheel_isolated_install_upgrade_stdio_and_rollback(tmp_path: Path) -> None:
    whl_060 = ROOT_DIR / "dist" / "devforge_mcp-0.6.0-py3-none-any.whl"
    whl_061 = ROOT_DIR / "dist" / "staging" / "v0.6.1" / "mcp" / "devforge_mcp-0.6.1-py3-none-any.whl"
    if not whl_060.is_file() or not whl_061.is_file():
        pytest.skip("Built 0.6.0 or staged 0.6.1 wheel not present")

    with zipfile.ZipFile(whl_061, "r") as zf:
        wnames = set(zf.namelist())
    assert "mcp_server/service.py" in wnames
    assert "swarm/mcp_dispatch.py" in wnames
    assert "inference/hydra_gateway.py" in wnames
    forbidden = ("curriculum", "historical_", ".db", "vault", "safetensors", ".key", ".pem")
    assert not [n for n in wnames if any(tok in n.lower() for tok in forbidden)]

    mcp_root = ROOT_DIR / ".venv_mcp"
    mcp_sp = mcp_root / ("Lib/site-packages" if sys.platform.startswith("win") else "lib")
    base_py = mcp_root / ("Scripts/python.exe" if sys.platform.startswith("win") else "bin/python")
    if not base_py.is_file() or not mcp_sp.is_dir():
        pytest.skip(".venv_mcp runtime dependencies unavailable")

    venv_dir = tmp_path / "isolated_mcp_venv"
    venv.EnvBuilder(with_pip=True, system_site_packages=True).create(venv_dir)
    venv_py = venv_dir / ("Scripts/python.exe" if sys.platform.startswith("win") else "bin/python")
    venv_sp = venv_dir / ("Lib/site-packages" if sys.platform.startswith("win") else "lib")
    # Share installed runtime dependencies (mcp, pydantic, anyio, cryptography, httpx, pywin32) offline
    pth_lines = [str(mcp_sp)]
    for sub in ("win32", r"win32\lib", "pythonwin"):
        if (mcp_sp / sub).is_dir():
            pth_lines.append(str(mcp_sp / sub))
    if (mcp_sp / "pywin32_bootstrap.py").is_file() or (mcp_sp / "pywin32_system32").is_dir():
        pth_lines.append("import pywin32_bootstrap")
    (venv_sp / "_devforge_deps.pth").write_text("\n".join(pth_lines) + "\n", encoding="utf-8")

    # Install baseline 0.6.0 offline wheel
    sha_060 = hashlib.sha256(whl_060.read_bytes()).hexdigest()
    sha_061 = hashlib.sha256(whl_061.read_bytes()).hexdigest()
    whl_dir = tmp_path / "whl_mirror"
    whl_dir.mkdir()
    shutil.copy2(whl_060, whl_dir / whl_060.name)
    shutil.copy2(whl_061, whl_dir / whl_061.name)

    req_060 = tmp_path / "req060.txt"
    req_060.write_text(f"devforge-mcp==0.6.0 --hash=sha256:{sha_060}\n", encoding="utf-8")
    p_inst0 = subprocess.run(
        [
            str(venv_py), "-m", "pip", "install", "--no-input", "--upgrade", "--no-deps",
            "--only-binary=:all:", "--require-hashes", "--no-index", "--find-links", str(whl_dir),
            "-r", str(req_060),
        ],
        capture_output=True, text=True, timeout=90.0,
    )
    assert p_inst0.returncode == 0, p_inst0.stderr

    anti_cfg = tmp_path / "mcp_config.json"
    anti_cfg.write_text(json.dumps({"mcpServers": {"devforge": {"command": str(venv_py)}}}, indent=2), encoding="utf-8")
    cfg_sha_before = hashlib.sha256(anti_cfg.read_bytes()).hexdigest()

    km, ring = _ephemeral_key_and_ring(tmp_path)
    signed_app = create_signed_owner_approval(
        channel_id=CHANNEL_MCP,
        target_version="0.6.1",
        artifact_sha256=sha_061,
        key_manager=km,
        release_id="mcp-0.6.1",
    )

    adapter = McpUpdateAdapter(
        standalone_python=venv_py,
        antigravity_config_path=anti_cfg,
        repo_root=tmp_path / "empty_no_repo_src",
        trust_ring=ring,
        require_verified_artifact=True,
    )
    up_res = adapter.upgrade(
        target_version="0.6.1",
        installed_desktop_version="0.6.1",
        expected_sha256=sha_061,
        wheel_path=whl_dir / whl_061.name,
        rollback_sha256=sha_060,
        rollback_wheel_path=whl_dir / whl_060.name,
        signed_owner_approval=signed_app,
    )
    assert up_res["installed_version"] == "0.6.1"
    assert up_res["antigravity_config_preserved"] is True
    assert hashlib.sha256(anti_cfg.read_bytes()).hexdigest() == cfg_sha_before

    # Verify standalone wheel can directly import SwarmMcpDispatcher with zero repo PYTHONPATH
    p_swarm = subprocess.run(
        [
            str(venv_py),
            "-c",
            "from mcp_server.service import SERVER_VERSION; from swarm.mcp_dispatch import SwarmMcpDispatcher; print(SERVER_VERSION)",
        ],
        capture_output=True, text=True, timeout=20.0,
    )
    assert p_swarm.returncode == 0 and p_swarm.stdout.strip() == "0.6.1", p_swarm.stderr

    # Verify rollback cleanly restores 0.6.0
    rb_res = adapter.rollback(
        previous_version="0.6.0",
        expected_sha256=sha_060,
        wheel_path=whl_dir / whl_060.name,
    )
    assert rb_res["rolled_back"] is True
    assert rb_res["restored_version"] == "0.6.0"
    assert rb_res["stdio_verified"] is True


def test_phase6_official_kb_curated_hybrid_swarm_install_hot_reload_and_rollback(tmp_path: Path) -> None:
    km, ring = _ephemeral_key_and_ring(tmp_path)
    mirror = tmp_path / "kb_mirror"

    def _build_kb(ver: str, rev: int, include_hybrid: bool) -> Path:
        src = tmp_path / f"src_{ver}.db"
        mem = ExperienceMemoryStore(db_path=src, read_only=False)
        CrossProjectSynthesisEngine(mem)
        mem.upsert_experience(
            experience_id="exp_core_1",
            root_task_id="t_core_1",
            experience_type="implementation_procedure",
            knowledge_category="programming_knowledge",
            title="SQLite WAL Read-Only Isolation",
            problem_description="Prevent accidental writes from read-only MCP queries",
            solution_summary="Open SQLite with ?mode=ro and PRAGMA query_only=ON.",
            language="Python",
            verification_status="VERIFIED",
            source_type="official_curated",
        )
        approved_ids = {"exp_core_1"}
        if include_hybrid:
            mem.upsert_experience(
                experience_id="exp_hybrid_cuda128_pin",
                root_task_id="t_hybrid_1",
                experience_type="implementation_procedure",
                knowledge_category="security_knowledge",
                title="Kaggle CUDA 13.0 Requires llama.cpp CUDA 12.8 Pair",
                problem_description="Prebuilt CUDA 13.5 binaries fell back to CPU on Kaggle CUDA 13.0 drivers",
                solution_summary="Use b13815 CUDA 12.8 + cudart pair and assert CUDA device in --list-devices.",
                language="Python",
                verification_status="VERIFIED",
                source_type="official_curated",
            )
            approved_ids.add("exp_hybrid_cuda128_pin")
        # Include an unapproved personal record to prove strict allowlist exclusion
        mem.upsert_experience(
            experience_id="exp_private_secret",
            root_task_id="t_priv_1",
            experience_type="project_experience",
            knowledge_category="programming_knowledge",
            title="Private C:\\Users\\secret-owner project note",
            problem_description="Private data that must never leave Layer B",
            solution_summary="Do not export.",
            language="Python",
            verification_status="VERIFIED",
            source_type="project_experience",
        )
        mem.close()

        app = migrate_id_manifest_to_hash_bound(
            src,
            OwnerApprovalManifest(approval_reference=f"OWNER-KB-{ver}", approved_experience_ids=frozenset(approved_ids)),
        )
        out_b = mirror / f"kb-v{ver}"
        OfficialKnowledgeExporter(src).build_signed_release_bundle(
            out_dir=out_b,
            approval=app,
            key_manager=km,
            kb_release_version=ver,
            monotonic_revision=rev,
            trust_ring=ring,
        )
        return out_b

    _build_kb("1.0.0", 1, include_hybrid=False)
    off_root = tmp_path / "official_kb"
    personal_db = tmp_path / "personal_pei.db"
    pmem = ExperienceMemoryStore(db_path=personal_db, read_only=False)
    pmem.upsert_experience(
        experience_id="exp_user_local",
        root_task_id="t_u",
        experience_type="project_experience",
        knowledge_category="programming_knowledge",
        title="Local private personal pattern",
        problem_description="Keep local user data separate",
        solution_summary="Personal only.",
        language="Python",
        verification_status="VERIFIED",
        source_type="project_experience",
    )
    pmem.close()
    personal_sha_before = hashlib.sha256(personal_db.read_bytes()).hexdigest()

    holder = OfficialKnowledgeHolder(official_root=off_root, trust_ring=ring)
    intel = IntelligenceUpdateAdapter(
        official_root=off_root,
        holder=holder,
        trust_ring=ring,
        mirror_dir=mirror,
        app_version="0.6.1",
    )
    try:
        r1 = intel.download_and_install()
        assert r1["kb_release_version"] == "1.0.0"

        _build_kb("1.1.0", 2, include_hybrid=True)
        chk = intel.check_for_updates()
        assert chk.available_version == "1.1.0"
        r2 = intel.download_and_install()
        assert r2["kb_release_version"] == "1.1.0"

        # Hot-reload holder should read new hybrid record cleanly without seeing personal data
        store = holder.get_store()
        assert store is not None
        ids = {r[0] for r in store.memory.connection.execute("SELECT experience_id FROM experiences").fetchall()}
        assert {"exp_core_1", "exp_hybrid_cuda128_pin"}.issubset(ids)
        assert "exp_private_secret" not in ids
        assert "exp_user_local" not in ids

        rb = intel.rollback()
        assert rb["kb_release_version"] == "1.0.0"
        assert hashlib.sha256(personal_db.read_bytes()).hexdigest() == personal_sha_before
    finally:
        holder.close()


def test_phase6_coordinated_matrix_and_release_packet_gate(tmp_path: Path) -> None:
    compat = CompatibilityDependency(
        min_desktop_version="0.6.0",
        min_mcp_version="0.6.0",
        min_kb_format_version=1,
        max_kb_format_version=1,
        supported_platforms=["win32", "linux", "darwin"],
        supported_arches=["amd64", "arm64", "x86_64"],
    )
    evidence = ReleaseValidationEvidence(
        tests_executed=["pytest tests/test_df_swarm_phase6_three_channel_update.py", "devforge_desktop.py --headless-check"],
        tests_passed=True,
        security_audit_passed=True,
        security_audit_summary="Ed25519 trust ring + SHA-256 + consent + archive symlink bounds verified.",
        known_limitations=["Stage 14B.5 1.5B raw patch precision note documented in Phase 5 report."],
    )
    pkt = prepare_unified_release_packet(
        version="0.6.1",
        affected_channels=[CHANNEL_DESKTOP, CHANNEL_MCP, CHANNEL_INTELLIGENCE],
        change_summary="Hybrid Engineering Swarm (14B.5 + SmolSwarm-9B) Global Three-Channel Update",
        release_notes="Aligned 0.6.1 Desktop + MCP wheel (`swarm` + `inference`) + KB v1.1.0 spec.",
        validation=evidence,
        compatibility=compat,
        out_dir=tmp_path / "packet",
    )
    assert pkt["status"] == "READY_FOR_OWNER_APPROVAL"
    assert pkt["publication_authorized"] is False

    with pytest.raises(ReleaseApprovalError):
        authorize_unified_publication(release_packet=pkt, approval=None)

    auth = authorize_unified_publication(
        release_packet=pkt,
        approval=OwnerReleaseApproval(
            approved=True,
            owner_id="anassiddiqui786p-code",
            approval_reference="OWNER-PHASE6-APPROVAL-061",
            approved_channels=[CHANNEL_DESKTOP, CHANNEL_MCP, CHANNEL_INTELLIGENCE],
        ),
    )
    assert auth["publication_authorized"] is True
