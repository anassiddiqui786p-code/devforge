"""
DEVFORGE DF-UPDATE-001 — Comprehensive Three-Channel Unified Update System Tests.

Covers:
  - Workstream A: Desktop Application update discovery, Ed25519 signature, SHA-256,
    platform/arch compatibility, zip-slip/symlink security, atomic staging, restart gate,
    settings/PEI preservation, rollback recovery, and stable vs beta selection.
  - Workstream B: Standalone & Desktop-managed MCP PyPI discovery, isolated venv targeting,
    non-modification of global Python, upgrade + STDIO handshake + interface compatibility diff,
    Antigravity config preservation, and automatic failure rollback.
  - Workstream C: Engineering Intelligence discovery, signature/tamper/downgrade/schema gates,
    Personal PEI isolation, Official retrieval, and Technology Registry consistency.
  - Workstream D: UnifiedUpdateCoordinator & Tkinter UpdateCenterPanel UI across all 3 channels,
    real global status derivation, throttling cache, notifications, deduplication, and offline handling.
  - Workstream E: Owner-controlled release pipeline, channel classification, approval blocking,
    signed release preparation, and `devforge_mcp_admin.py` CLI verification.
"""

from __future__ import annotations

from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import threading
import zipfile

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "01_SOURCE_CODE"
for _p in (str(REPO_ROOT), str(SRC_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from desktop.app_controller import DesktopAppController
from desktop.ui_app import DevForgeDesktopApp
from pei.official_knowledge_store import (
    OfficialKnowledgeExporter,
    OwnerApprovalManifest,
    RecordApprovalEntry,
    migrate_id_manifest_to_hash_bound,
)
from pei.official_signing import Ed25519KeyManager
from pei.official_trust_roots import TrustRootEntry, TrustRootRing
from updates import (
    CHANNEL_DESKTOP,
    CHANNEL_INTELLIGENCE,
    CHANNEL_MCP,
    GLOBAL_ACTION_REQUIRED,
    GLOBAL_ALL_UP_TO_DATE,
    GLOBAL_UPDATES_AVAILABLE,
    STATUS_FAILED,
    STATUS_RESTART_REQUIRED,
    STATUS_UP_TO_DATE,
    STATUS_UPDATE_AVAILABLE,
    CompatibilityDependency,
    CompatibilityResolver,
    DesktopUpdateAdapter,
    DesktopUpdateError,
    IntelligenceUpdateAdapter,
    McpUpdateAdapter,
    McpUpdateError,
    OwnerReleaseApproval,
    ReleaseApprovalError,
    ReleaseValidationEvidence,
    UnifiedUpdateCoordinator,
    UpdatePreferences,
    UpdateStateStore,
    authorize_unified_publication,
    classify_affected_channels,
    is_isolated_venv_python,
    package_signed_desktop_release,
    prepare_unified_release_packet,
)


def _init_test_signing_ring(tmp_path: Path, key_id: str = "test-ed25519-upd-1") -> tuple[Ed25519KeyManager, TrustRootRing]:
    vault = tmp_path / "vault.json"
    km = Ed25519KeyManager(vault_path=vault)
    pub_rec = km.init_signing_key(key_id, notes="Test synthetic updater key")
    ring = TrustRootRing(
        [
            TrustRootEntry(
                key_id=pub_rec.key_id,
                ed25519_public_key_b64=pub_rec.ed25519_public_key_b64,
                status="active",
                valid_from_utc=pub_rec.created_at_utc,
                min_safe_monotonic_revision=0,
                notes="synthetic test root",
            )
        ]
    )
    return km, ring


def _build_signed_desktop_bundle(
    tmp_path: Path,
    km: Ed25519KeyManager,
    ring: TrustRootRing,
    *,
    version: str,
    revision: int,
    stability: str = "stable",
    security_critical: bool = False,
    compatibility: CompatibilityDependency | None = None,
    subdir_name: str | None = None,
) -> Path:
    src = tmp_path / f"src_desk_{version}_{revision}"
    (src / "01_SOURCE_CODE" / "desktop").mkdir(parents=True, exist_ok=True)
    (src / "devforge_desktop.py").write_text(f"DESKTOP_VER = {version!r}\n", encoding="utf-8")
    (src / "01_SOURCE_CODE" / "desktop" / "ui_app.py").write_text("# stub ui\n", encoding="utf-8")

    out_dir = tmp_path / "desk_mirror" / (subdir_name or f"v{version}_r{revision}")
    package_signed_desktop_release(
        source_root=src,
        out_dir=out_dir,
        desktop_version=version,
        monotonic_revision=revision,
        key_manager=km,
        release_notes=f"Desktop improvements {version}",
        compatibility=compatibility or CompatibilityDependency(),
        stability_channel=stability,
        security_critical=security_critical,
        trust_ring=ring,
    )
    return out_dir


def _build_signed_kb_bundle(
    tmp_path: Path,
    km: Ed25519KeyManager,
    ring: TrustRootRing,
    *,
    kb_version: str,
    revision: int,
    min_devforge: str = "0.6.0",
) -> Path:
    src_db = tmp_path / f"src_pei_{revision}.db"
    from ceicle.experience_memory import ExperienceMemoryStore
    from pei.cross_project_synthesis import CrossProjectSynthesisEngine

    mem = ExperienceMemoryStore(db_path=src_db, read_only=False)
    CrossProjectSynthesisEngine(mem)
    try:
        mem.upsert_experience(
            experience_id=f"exp_off_{revision}",
            root_task_id=f"task_{revision}",
            experience_type="implementation",
            title=f"Official Pattern Rev {revision}: Parameterized SQLite WAL Queries",
            problem_description="Prevent SQL injection and lock errors",
            solution_summary="Use bound SQLite parameters and WAL busy_timeout.",
            knowledge_content="Always parameterize SQL and enable WAL mode safely.",
            language="Python",
            framework="SQLite",
            verification_status="VERIFIED",
            quality_score=0.95,
            confidence=0.9,
            source_type="test_eval",
            source_reference="curated_official",
            knowledge_category="programming_knowledge",
            tags=["sqlite", "security"],
            project_id="curated_official",
        )
        with mem.lock, mem.connection:
            mem.connection.execute(
                "UPDATE experiences SET retrieval_metadata_json=? WHERE experience_id=?",
                (json.dumps({"cross_project": True, "project_ids": []}), f"exp_off_{revision}"),
            )
            mem.connection.execute(
                """
                INSERT INTO pei_unified_knowledge_model (
                    knowledge_id, source_project, source_milestone, unified_categories_json,
                    lifecycle_status, verification_evidence, known_limitations_json,
                    applicable_scope, cross_project_reusable, conflict_notes,
                    source_provenance, updated_at, evidence_status, applicable_languages_json,
                    applicable_technologies_json, verification_scope, retrieval_confidence,
                    is_caution, isolation_policy
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"exp_off_{revision}",
                    "curated_official",
                    "MCP-06",
                    json.dumps(["universal_engineering"]),
                    "VERIFIED",
                    "Verified synthetic evidence",
                    json.dumps([]),
                    "cross_project",
                    1,
                    "",
                    "curated_official",
                    "2026-12-29T00:00:00+00:00",
                    "COMPLETE",
                    json.dumps(["Python"]),
                    json.dumps(["SQLite"]),
                    "CROSS_PROJECT_LOCAL_TRANSFER_VERIFIED",
                    0.9,
                    0,
                    "STANDARD",
                ),
            )
            mem.connection.execute(
                "INSERT OR REPLACE INTO pei_knowledge_classifications VALUES (?, ?, ?, ?)",
                (f"exp_off_{revision}", "universal_engineering", "Universal", "2026-12-29T00:00:00+00:00"),
            )
        mem.add_evidence(
            experience_id=f"exp_off_{revision}",
            evidence_type="test_run",
            verification_details="Synthetic evidence passed",
        )
        mem.close()
        approval = migrate_id_manifest_to_hash_bound(
            src_db,
            OwnerApprovalManifest(
                approval_reference=f"TEST-KB-REV-{revision}",
                approved_by="OWNER_ADMIN",
                approved_experience_ids=frozenset({f"exp_off_{revision}"}),
                approved_unified_knowledge_ids=frozenset({f"exp_off_{revision}"}),
            ),
        )
        out_dir = tmp_path / "kb_mirror" / f"v{kb_version}_r{revision}"
        OfficialKnowledgeExporter(src_db).build_signed_release_bundle(
            out_dir=out_dir,
            approval=approval,
            key_manager=km,
            kb_release_version=kb_version,
            monotonic_revision=revision,
            min_devforge_version=min_devforge,
            changelog_summary=f"Synthetic curated KB {kb_version} r{revision}",
            trust_ring=ring,
        )
        return out_dir
    finally:
        mem.close()


# ---------------------------------------------------------------------------
# 1. Workstream A — Desktop Channel Tests
# ---------------------------------------------------------------------------

def test_desktop_channel_full_lifecycle_security_and_rollback(tmp_path: Path) -> None:
    km, ring = _init_test_signing_ring(tmp_path)
    mirror = tmp_path / "desk_mirror"
    b_r1 = _build_signed_desktop_bundle(tmp_path, km, ring, version="0.6.1", revision=1)
    _build_signed_desktop_bundle(tmp_path, km, ring, version="0.7.0b1", revision=2, stability="beta")

    desktop_root = tmp_path / "user_state" / "desktop_runtime"
    user_settings = tmp_path / "user_state" / "settings.json"
    user_settings.parent.mkdir(parents=True, exist_ok=True)
    user_settings.write_text('{"custom_user_pref": "keep_me"}', encoding="utf-8")

    # Stable check filters out 0.7.0b1 and detects 0.6.1
    adapter = DesktopUpdateAdapter(
        desktop_root=desktop_root,
        app_root=tmp_path / "git_checkout",
        current_version="0.6.0",
        trust_ring=ring,
        mirror_dir=mirror,
    )
    rec_stable = adapter.check_for_updates(stability="stable")
    assert rec_stable.status == STATUS_UPDATE_AVAILABLE
    assert rec_stable.available_version == "0.6.1"

    # Beta check sees 0.7.0b1
    rec_beta = adapter.check_for_updates(stability="beta")
    assert rec_beta.status == STATUS_UPDATE_AVAILABLE
    assert rec_beta.available_version == "0.7.0b1"

    # Install 0.6.1 cleanly -> restart required + settings preserved
    res1 = adapter.download_and_install(stability="stable")
    assert res1["installed"] is True
    assert res1["restart_required"] is True
    assert adapter.get_installed_version() == "0.6.1"
    assert json.loads(user_settings.read_text(encoding="utf-8"))["custom_user_pref"] == "keep_me"

    # Build 0.6.2 (r3) and simulate startup validation failure -> prior 0.6.1 stays intact!
    _build_signed_desktop_bundle(tmp_path, km, ring, version="0.6.2", revision=3)
    failing_adapter = DesktopUpdateAdapter(
        desktop_root=desktop_root,
        current_version="0.6.0",
        trust_ring=ring,
        mirror_dir=mirror,
        startup_validator=lambda *_a: (_ for _ in ()).throw(RuntimeError("Simulated smoke boot failure")),
    )
    with pytest.raises(DesktopUpdateError, match="Simulated smoke boot failure"):
        failing_adapter.download_and_install(stability="beta")
    assert failing_adapter.get_installed_version() == "0.6.1"

    # Successful upgrade to 0.6.2 (r3) followed by rollback back to 0.6.1
    res2 = adapter.download_and_install(stability="beta")
    assert res2["desktop_version"] == "0.6.2"
    rb = adapter.rollback()
    assert rb["rolled_back"] is True
    assert rb["desktop_version"] == "0.6.1"
    assert adapter.get_installed_version() == "0.6.1"


def test_desktop_rejects_tampered_wrong_key_unsupported_os_and_zip_slip(tmp_path: Path) -> None:
    km, ring = _init_test_signing_ring(tmp_path)
    mirror = tmp_path / "desk_bad"
    bdir = _build_signed_desktop_bundle(
        tmp_path,
        km,
        ring,
        version="0.6.1",
        revision=1,
        compatibility=CompatibilityDependency(supported_platforms=["solaris_unsupported"]),
    )
    adapter_os = DesktopUpdateAdapter(
        desktop_root=tmp_path / "dr1",
        current_version="0.6.0",
        trust_ring=ring,
        mirror_dir=bdir,
    )
    rec = adapter_os.check_for_updates()
    assert rec.compatibility_status == "incompatible"
    with pytest.raises(DesktopUpdateError, match="Unsupported operating system"):
        adapter_os.download_and_install()

    # Tamper payload SHA-256 mismatch
    bdir2 = _build_signed_desktop_bundle(tmp_path, km, ring, version="0.6.2", revision=2, subdir_name="tamper")
    zip_f = bdir2 / "devforge-desktop-0.6.2.zip"
    zip_f.write_bytes(zip_f.read_bytes() + b"corrupt")
    adapter_tamper = DesktopUpdateAdapter(
        desktop_root=tmp_path / "dr2",
        current_version="0.6.0",
        trust_ring=ring,
        mirror_dir=bdir2,
    )
    with pytest.raises(DesktopUpdateError, match="CHECKSUM_MISMATCH"):
        adapter_tamper.download_and_install()

    # Wrong trust key rejection
    _km2, other_ring = _init_test_signing_ring(tmp_path / "other", key_id="untrusted-key-99")
    adapter_wrong_key = DesktopUpdateAdapter(
        desktop_root=tmp_path / "dr3",
        current_version="0.6.0",
        trust_ring=other_ring,
        mirror_dir=bdir,
    )
    rec_bad = adapter_wrong_key.check_for_updates()
    assert rec_bad.status == STATUS_FAILED

    # Zip-slip traversal attack blocked
    from updates.desktop_adapter import _safe_extract_zip

    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../../escaped.txt", b"pwn")
    with pytest.raises(DesktopUpdateError, match="Path traversal rejected"):
        _safe_extract_zip(evil_zip, tmp_path / "unpack")


def test_desktop_loopback_https_truncated_download_guard(tmp_path: Path) -> None:
    km, ring = _init_test_signing_ring(tmp_path)
    bdir = _build_signed_desktop_bundle(tmp_path, km, ring, version="0.6.1", revision=1)
    man = json.loads((bdir / "desktop_manifest.json").read_text(encoding="utf-8"))
    sig = (bdir / "desktop_manifest.json.sig").read_text(encoding="utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/index.json":
                payload = json.dumps(
                    {
                        "manifest_url": f"http://127.0.0.1:{self.server.server_port}/desktop_manifest.json",
                        "signature_url": f"http://127.0.0.1:{self.server.server_port}/desktop_manifest.json.sig",
                        "bundle_url": f"http://127.0.0.1:{self.server.server_port}/bundle.zip",
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(payload)
            elif self.path == "/desktop_manifest.json":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(json.dumps(man).encode("utf-8"))
            elif self.path == "/desktop_manifest.json.sig":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(sig.encode("utf-8"))
            elif self.path == "/bundle.zip":
                # Serve truncated 10 bytes
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"PK\x03\x04broken")
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *_args: object) -> None:
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        adapter = DesktopUpdateAdapter(
            desktop_root=tmp_path / "dr_http",
            current_version="0.6.0",
            trust_ring=ring,
            index_url=f"http://127.0.0.1:{srv.server_port}/index.json",
            allow_loopback_http=True,
        )
        with pytest.raises(DesktopUpdateError, match="CHECKSUM_MISMATCH"):
            adapter.download_and_install()
        # Staging cleaned up automatically
        assert list((tmp_path / "dr_http" / "staging").iterdir()) == []
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 2. Workstream B — MCP Server Update Adapter Tests
# ---------------------------------------------------------------------------

def test_mcp_isolated_venv_detection_upgrade_stdio_and_rollback(tmp_path: Path) -> None:
    # Create synthetic standalone venv + Antigravity mcp_config.json (never modifies host Python)
    venv_dir = tmp_path / "standalone_venv"
    scripts = venv_dir / "Scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    (venv_dir / "pyvenv.cfg").write_text("home = C:\\Python313\n", encoding="utf-8")
    py_exe = scripts / "python.exe"
    py_exe.write_bytes(b"fake_python_marker")
    assert is_isolated_venv_python(py_exe) is True

    # Global python without pyvenv.cfg must NEVER be marked isolated
    global_py = tmp_path / "global_python" / "python.exe"
    global_py.parent.mkdir(parents=True, exist_ok=True)
    global_py.write_bytes(b"global")
    assert is_isolated_venv_python(global_py) is False

    ag_cfg = tmp_path / "mcp_config.json"
    ag_cfg_bytes = json.dumps({"mcpServers": {"devforge": {"command": str(py_exe), "args": ["--mode", "read_only"]}}}).encode("utf-8")
    ag_cfg.write_bytes(ag_cfg_bytes)

    wheels = {
        "/wheels/0.6.0.whl": b"PK\x03\x04dummy-wheel-0.6.0",
        "/wheels/0.6.1.whl": b"PK\x03\x04dummy-wheel-0.6.1",
        "/wheels/0.7.0b1.whl": b"PK\x03\x04dummy-wheel-0.7.0b1",
    }
    wheel_sha = {k: hashlib.sha256(v).hexdigest() for k, v in wheels.items()}

    class PyPIHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/pypi/devforge-mcp/json":
                base = f"http://127.0.0.1:{self.server.server_port}"
                pypi_doc = {
                    "info": {"version": "0.6.1", "summary": "MCP compatibility & update test"},
                    "releases": {
                        "0.6.0": [{"filename": "devforge_mcp-0.6.0-py3-none-any.whl", "url": f"{base}/wheels/0.6.0.whl", "digests": {"sha256": wheel_sha["/wheels/0.6.0.whl"]}}],
                        "0.6.1": [{"filename": "devforge_mcp-0.6.1-py3-none-any.whl", "url": f"{base}/wheels/0.6.1.whl", "digests": {"sha256": wheel_sha["/wheels/0.6.1.whl"]}}],
                        "0.7.0b1": [{"filename": "devforge_mcp-0.7.0b1-py3-none-any.whl", "url": f"{base}/wheels/0.7.0b1.whl", "digests": {"sha256": wheel_sha["/wheels/0.7.0b1.whl"]}}],
                    },
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(pypi_doc).encode("utf-8"))
            elif self.path in wheels:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(wheels[self.path])
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *_args: object) -> None:
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), PyPIHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    state = {"ver": "0.6.0", "pip_cmds": []}

    def _fake_pip(cmd):
        state["pip_cmds"].append(cmd)
        assert "--require-hashes" in cmd
        assert "--no-deps" in cmd
        assert "--only-binary=:all:" in cmd
        req_idx = cmd.index("-r") + 1
        req_txt = Path(cmd[req_idx]).read_text(encoding="utf-8")
        spec = req_txt.strip().split()[0]
        if "==" in spec:
            state["ver"] = spec.split("==", 1)[1]
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    def _fake_stdio(px):
        if state["ver"] == "0.6.2-broken":
            return {"handshake_ok": False}
        return {
            "handshake_ok": True,
            "server_version": state["ver"],
            "tools": ["devforge_status", "devforge_search_knowledge"],
            "resources": ["devforge://status"],
            "prompts": ["analyze_engineering_task"],
        }

    try:
        adapter = McpUpdateAdapter(
            standalone_python=py_exe,
            antigravity_config_path=ag_cfg,
            pypi_json_url=f"http://127.0.0.1:{srv.server_port}/pypi/devforge-mcp/json",
            allow_loopback_http=True,
            pip_runner=_fake_pip,
            stdio_verifier=_fake_stdio,
            version_prober=lambda _p, _n: state["ver"],
        )
        # Stable vs Beta check
        assert adapter.check_for_updates(stability="stable").available_version == "0.6.1"
        assert adapter.check_for_updates(stability="beta").available_version == "0.7.0b1"

        # Upgrade to 0.6.1 -> STDIO handshake verified & Antigravity config preserved
        up = adapter.upgrade(stability="stable")
        assert up["upgraded"] is True
        assert up["installed_version"] == "0.6.1"
        assert up["stdio_verified"] is True
        assert up["restart_required"] is True
        assert ag_cfg.read_bytes() == ag_cfg_bytes

        # Failed upgrade automatically rolls back cleanly to 0.6.1
        broken_whl = tmp_path / "devforge_mcp-0.6.2-broken-py3-none-any.whl"
        broken_whl.write_bytes(b"PK\x03\x04dummy-wheel-0.6.2-broken")
        broken_sha = hashlib.sha256(broken_whl.read_bytes()).hexdigest()
        with pytest.raises(McpUpdateError, match="rollback_restored=True"):
            adapter.upgrade(target_version="0.6.2-broken", wheel_path=broken_whl, expected_sha256=broken_sha)
        assert state["ver"] == "0.6.1"

        # Refuse modifying non-isolated global Python
        unsafe = McpUpdateAdapter(standalone_python=global_py)
        with pytest.raises(McpUpdateError, match="Safety guard blocked updating a non-isolated/global Python"):
            unsafe.upgrade(target_version="0.6.1")
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 3. Workstream C & D — Intelligence + Unified Coordinator + UI Tests
# ---------------------------------------------------------------------------

def test_unified_coordinator_three_channels_throttling_notifications_and_ui(tmp_path: Path) -> None:
    km, ring = _init_test_signing_ring(tmp_path)
    desk_mirror = tmp_path / "desk_mirror"
    _build_signed_desktop_bundle(tmp_path, km, ring, version="0.6.1", revision=1, security_critical=True)
    kb_mirror = tmp_path / "kb_mirror"
    _build_signed_kb_bundle(tmp_path, km, ring, kb_version="1.0.0", revision=1)

    venv_dir = tmp_path / "mcp_venv"
    (venv_dir / "Scripts").mkdir(parents=True, exist_ok=True)
    (venv_dir / "pyvenv.cfg").write_text("home = C:\\Py\n", encoding="utf-8")
    py_exe = venv_dir / "Scripts" / "python.exe"
    py_exe.write_bytes(b"py")

    off_root = tmp_path / "official"
    settings_path = tmp_path / "state" / "settings.json"
    ceicle_db = tmp_path / "state" / "ceicle_memory.db"
    ctrl = DesktopAppController(
        settings_path=settings_path,
        usage_db_path=tmp_path / "state" / "usage.db",
        vault_path=tmp_path / "state" / "kaggle_vault.json",
        session_db_path=tmp_path / "state" / "sessions.db",
        ceicle_db_path=ceicle_db,
        official_root_dir=off_root,
        official_trust_ring=ring,
        repo_root=REPO_ROOT,
    )
    # Seed a private Layer-B personal experience that must survive every update untouched
    ctrl.experience_memory.upsert_experience(
        experience_id="exp_personal_keep",
        root_task_id="task_p",
        experience_type="implementation",
        title="Private Personal Note",
        problem_description="Private bug",
        solution_summary="Private fix",
        knowledge_content="Private personal knowledge stays private",
        language="Python",
        verification_status="VERIFIED",
        project_id="my_private_app",
    )

    # Wire test-isolated adapters into coordinator (offline PyPI fails MCP while Desktop+KB work cleanly)
    coord = UnifiedUpdateCoordinator(
        state_store=UpdateStateStore(state_dir=tmp_path / "state" / "updates"),
        desktop_adapter=DesktopUpdateAdapter(
            desktop_root=tmp_path / "state" / "desktop_runtime",
            current_version="0.6.0",
            trust_ring=ring,
            mirror_dir=desk_mirror,
        ),
        mcp_adapter=McpUpdateAdapter(
            standalone_python=py_exe,
            pypi_json_url="http://127.0.0.1:9/unreachable",
            allow_loopback_http=True,
            version_prober=lambda _p, _n: "0.6.0",
        ),
        intelligence_adapter=IntelligenceUpdateAdapter(
            official_root=off_root,
            update_manager=ctrl.official_update_manager,
            holder=ctrl.official_holder,
            trust_ring=ring,
            mirror_dir=kb_mirror,
            experience_memory=ctrl.experience_memory,
            technology_registry=ctrl.technology_registry,
        ),
    )
    ctrl.update_coordinator = coord

    snap1 = coord.check_all(manual=True)
    # Desktop (update available) + Intelligence (update available) + MCP (unreachable -> failed) => Action required
    assert snap1["global_status"] == GLOBAL_ACTION_REQUIRED
    assert snap1["channels"][CHANNEL_DESKTOP]["status"] == STATUS_UPDATE_AVAILABLE
    assert snap1["channels"][CHANNEL_INTELLIGENCE]["status"] == STATUS_UPDATE_AVAILABLE
    assert snap1["channels"][CHANNEL_MCP]["status"] == STATUS_FAILED

    # Notifications generated & deduplicated on re-check
    n_count_1 = len(coord.state_store.list_notifications(limit=50))
    assert any(n["category"] == "security_critical" for n in snap1["notifications"])
    coord.check_channel(CHANNEL_DESKTOP, manual=True)
    n_count_2 = len(coord.state_store.list_notifications(limit=50))
    # Desktop security alert for same version is NOT duplicated
    desk_sec_notifs = [n for n in coord.state_store.list_notifications(limit=50) if n["channel_id"] == CHANNEL_DESKTOP and n["category"] == "security_critical"]
    assert len(desk_sec_notifs) == 1
    assert n_count_2 >= n_count_1

    # Install Intelligence update cleanly & verify retrieval + untouched private PEI
    kb_res = coord.update_channel(CHANNEL_INTELLIGENCE)
    assert kb_res["installed"] is True
    assert ctrl.official_holder.get_status_snapshot()["kb_release_version"] == "1.0.0"
    assert ctrl.experience_memory.get_experience("exp_personal_keep") is not None

    # Now make MCP reachable and up to date (`0.6.0`) and install Desktop `0.6.1`
    coord.mcp_adapter = McpUpdateAdapter(
        standalone_python=py_exe,
        pypi_json_url=None,
        version_prober=lambda _p, _n: "0.6.0",
    )
    coord.mcp_adapter.fetch_pypi_metadata = lambda **_k: {"version": "0.6.0", "stability_channel": "stable"}  # type: ignore[method-assign]
    snap_pre = coord.check_all(manual=True)
    assert snap_pre["global_status"] == GLOBAL_UPDATES_AVAILABLE
    assert snap_pre["channels"][CHANNEL_MCP]["status"] == STATUS_UP_TO_DATE
    assert snap_pre["channels"][CHANNEL_INTELLIGENCE]["status"] == STATUS_UP_TO_DATE

    desk_res = coord.update_channel(CHANNEL_DESKTOP)
    assert desk_res["restart_required"] is True
    snap_post = coord.get_cached_snapshot()
    assert snap_post["global_status"] == GLOBAL_ACTION_REQUIRED
    assert snap_post["channels"][CHANNEL_DESKTOP]["status"] == STATUS_RESTART_REQUIRED

    # After restart (`clear_restart_flag`), global status becomes All up to date!
    coord.desktop_adapter.clear_restart_flag()
    snap_final = coord.check_all(manual=True)
    assert snap_final["global_status"] == GLOBAL_ALL_UP_TO_DATE

    # Verify headless Tkinter UpdateCenterPanel works cleanly in Simple & Technical modes
    app = DevForgeDesktopApp(controller=ctrl, auto_poll_resources=False)
    try:
        app.switch_view("updates")
        app.update_center_panel.apply_snapshot(snap_final)
        assert app.active_view_key == "updates"
        assert "All up to date" in app.header_update_var.get()
        app.set_mode("technical")
        app.switch_view("updates")
        app.root.update()
    finally:
        app.close()


# ---------------------------------------------------------------------------
# 4. Workstream E — Owner-Controlled Release Pipeline & CLI Tests
# ---------------------------------------------------------------------------

def test_owner_release_pipeline_enforces_approval_and_cli(tmp_path: Path) -> None:
    km, ring = _init_test_signing_ring(tmp_path)

    assert classify_affected_channels(["desktop_ui"]) == [CHANNEL_DESKTOP]
    assert classify_affected_channels(["mcp_tool"]) == [CHANNEL_MCP]
    assert classify_affected_channels(["knowledge_asset"]) == [CHANNEL_INTELLIGENCE]
    assert classify_affected_channels(["retrieval_engine"]) == [CHANNEL_DESKTOP, CHANNEL_MCP]

    # Missing tests or failed audit blocked at preparation
    with pytest.raises(ReleaseApprovalError, match="verification tests did not pass"):
        prepare_unified_release_packet(
            version="0.6.1",
            affected_channels=[CHANNEL_DESKTOP],
            change_summary="Fix layout",
            release_notes="Layout fix",
            validation=ReleaseValidationEvidence(tests_executed=["pytest"], tests_passed=False, security_audit_passed=True),
        )

    desk_art = _build_signed_desktop_bundle(tmp_path, km, ring, version="0.6.1", revision=1)
    pkt = prepare_unified_release_packet(
        version="0.6.1",
        affected_channels=[CHANNEL_DESKTOP, CHANNEL_MCP],
        change_summary="Updated retrieval and Desktop Update Center",
        release_notes="v0.6.1 brings unified updates.",
        validation=ReleaseValidationEvidence(
            tests_executed=["tests/test_df_update_001_unified_system.py"],
            tests_passed=True,
            security_audit_passed=True,
            security_audit_summary="Audit clean",
        ),
        artifacts={"desktop": {"bundle_path": str(desk_art)}},
        out_dir=tmp_path / "release_stage",
    )
    assert (tmp_path / "release_stage" / "RELEASE_REVIEW_PACKET.json").is_file()
    assert (tmp_path / "release_stage" / "release_compatibility.json").is_file()

    # Unapproved publication MUST fail closed
    with pytest.raises(ReleaseApprovalError, match="PUBLICATION_BLOCKED"):
        authorize_unified_publication(release_packet=pkt, approval=None)
    with pytest.raises(ReleaseApprovalError, match="does not cover affected channels"):
        authorize_unified_publication(
            release_packet=pkt,
            approval=OwnerReleaseApproval(
                approved=True,
                owner_id="OWNER",
                approval_reference="REL-061",
                approved_channels=[CHANNEL_DESKTOP],  # Missing mcp_server!
            ),
        )

    auth = authorize_unified_publication(
        release_packet=pkt,
        approval=OwnerReleaseApproval(
            approved=True,
            owner_id="OWNER",
            approval_reference="REL-061",
            approved_channels=[CHANNEL_DESKTOP, CHANNEL_MCP],
        ),
    )
    assert auth["publication_authorized"] is True
    assert set(auth["approved_channels"]) == {CHANNEL_DESKTOP, CHANNEL_MCP}

    # Test devforge_mcp_admin.py CLI release subcommands with isolated vault
    import devforge_mcp_admin as admin_cli

    cli_stage = tmp_path / "cli_stage"
    rc = admin_cli.main(
        [
            "--vault-path",
            str(km.vault_path),
            "prepare-unified-release",
            "--version",
            "0.6.1",
            "--revision",
            "5",
            "--channels",
            "desktop",
            "--change-summary",
            "UI polish",
            "--release-notes",
            "Polished Update Center",
            "--tests",
            "test_df_update_001",
            "--tests-passed",
            "--audit-passed",
            "--out-dir",
            str(cli_stage),
        ],
        trust_ring=ring,
    )
    assert rc == 0
    assert (cli_stage / "RELEASE_REVIEW_PACKET.json").is_file()
    assert (cli_stage / "desktop" / "desktop_manifest.json.sig").is_file()


def test_audit_remediations_security_and_compatibility(tmp_path: Path) -> None:
    # 1. Secret & <USER_HOME> redaction in UpdateStateStore
    st = UpdateStateStore(state_dir=tmp_path / "upd_state")
    entry = st.append_history(
        channel_id=CHANNEL_DESKTOP,
        action="update",
        status="FAILED",
        details=r"Error opening C:\Users\SecretOwner\app.db with sk-secret1234567890abcdef",
    )
    assert "SecretOwner" not in entry["details"]
    assert "sk-secret1234567890abcdef" not in entry["details"]
    assert "<USER_HOME>" in entry["details"]
    assert "<REDACTED_TOKEN>" in entry["details"]

    # 2. Breaking MCP tool removal rejected & auto-rolled back
    venv_dir = tmp_path / "brk_venv"
    scripts = venv_dir / "Scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    (venv_dir / "pyvenv.cfg").write_text("home = C:\\Py\n", encoding="utf-8")
    py_exe = scripts / "python.exe"
    py_exe.write_bytes(b"py")
    state = {"ver": "0.6.0"}

    def _pip(cmd):
        assert "--require-hashes" in cmd
        req_txt = Path(cmd[cmd.index("-r") + 1]).read_text(encoding="utf-8")
        spec = req_txt.strip().split()[0]
        if "==" in spec:
            state["ver"] = spec.split("==", 1)[1]
        return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

    def _stdio(_px):
        if state["ver"] == "0.6.1":
            return {"handshake_ok": True, "server_version": "0.6.1", "tools": ["devforge_status"], "resources": [], "prompts": []}
        return {"handshake_ok": True, "server_version": "0.6.0", "tools": ["devforge_status", "devforge_search_knowledge"], "resources": [], "prompts": []}

    whl_dir = tmp_path / "brk_wheels"
    whl_dir.mkdir(parents=True, exist_ok=True)
    whl_060 = whl_dir / "devforge_mcp-0.6.0-py3-none-any.whl"
    whl_061 = whl_dir / "devforge_mcp-0.6.1-py3-none-any.whl"
    whl_060.write_bytes(b"PK\x03\x04brk-0.6.0")
    whl_061.write_bytes(b"PK\x03\x04brk-0.6.1")
    sha_060 = hashlib.sha256(whl_060.read_bytes()).hexdigest()
    sha_061 = hashlib.sha256(whl_061.read_bytes()).hexdigest()

    mcp_ad = McpUpdateAdapter(
        standalone_python=py_exe,
        find_links_dir=whl_dir,
        pip_runner=_pip,
        stdio_verifier=_stdio,
        version_prober=lambda _p, _n: state["ver"],
    )
    with pytest.raises(McpUpdateError, match="Breaking MCP contract change detected"):
        mcp_ad.upgrade(target_version="0.6.1", expected_sha256=sha_061, rollback_sha256=sha_060)
    assert state["ver"] == "0.6.0"

    # 3. `resolve_active_desktop_source_dir` verifies Ed25519 release outside `.git`
    km, ring = _init_test_signing_ring(tmp_path)
    mirror = tmp_path / "desk_mirror"
    _build_signed_desktop_bundle(tmp_path, km, ring, version="0.6.1", revision=1)
    desk_root = tmp_path / "desk_runtime"
    da = DesktopUpdateAdapter(desktop_root=desk_root, current_version="0.6.0", trust_ring=ring, mirror_dir=mirror)
    da.download_and_install()
    from updates.desktop_adapter import resolve_active_desktop_source_dir

    standalone_app = tmp_path / "standalone_app"
    standalone_app.mkdir()
    assert resolve_active_desktop_source_dir(standalone_app, desktop_root=desk_root, trust_ring=ring) is not None
    git_app = tmp_path / "git_app"
    (git_app / ".git").mkdir(parents=True)
    assert resolve_active_desktop_source_dir(git_app, desktop_root=desk_root, trust_ring=ring) is None

    # 4. Intelligence `get_registry_capability_summary()` + `INCOMPATIBLE_APP_VERSION` status accuracy
    from ceicle.experience_memory import ExperienceMemoryStore
    from pei.technology_registry import TechnologyRegistry

    mem = ExperienceMemoryStore(db_path=tmp_path / "pei_reg.db", read_only=False)
    try:
        reg = TechnologyRegistry(mem)
        kb_dir = _build_signed_kb_bundle(tmp_path, km, ring, kb_version="2.0.0", revision=1, min_devforge="9.0.0")
        ia = IntelligenceUpdateAdapter(
            official_root=tmp_path / "off_incompat",
            trust_ring=ring,
            mirror_dir=kb_dir,
            app_version="0.6.0",
            technology_registry=reg,
        )
        reg_sum = ia.get_registry_capability_summary()
        assert reg_sum["available"] is True and reg_sum["total"] > 0
        incompat_rec = ia.check_for_updates()
        assert incompat_rec.status == STATUS_FAILED
        assert incompat_rec.compatibility_status == "incompatible"
    finally:
        mem.close()

    # 5. CLI prepare-unified-release refuses packaging before validation pass
    import devforge_mcp_admin as admin_cli

    blocked_out = tmp_path / "blocked_cli"
    with pytest.raises(ReleaseApprovalError, match="verification tests did not pass"):
        admin_cli.main(
            [
                "--vault-path",
                str(km.vault_path),
                "prepare-unified-release",
                "--version",
                "0.6.1",
                "--revision",
                "1",
                "--channels",
                "desktop",
                "--change-summary",
                "Fix",
                "--release-notes",
                "Fix",
                "--tests",
                "test_df",
                "--out-dir",
                str(blocked_out),
            ],
            trust_ring=ring,
        )
    assert not (blocked_out / "desktop").exists()

    # 6. `UpdateCenterPanel` action handlers invoke `_run_async(..., label=...)` cleanly
    ctrl = DesktopAppController(
        settings_path=tmp_path / "ui_state" / "settings.json",
        usage_db_path=tmp_path / "ui_state" / "usage.db",
        vault_path=tmp_path / "ui_state" / "kv.json",
        session_db_path=tmp_path / "ui_state" / "sess.db",
        ceicle_db_path=tmp_path / "ui_state" / "ceicle.db",
        official_root_dir=tmp_path / "ui_state" / "official",
        official_trust_ring=ring,
        repo_root=REPO_ROOT,
    )
    app = DevForgeDesktopApp(controller=ctrl, auto_poll_resources=False)
    try:
        app.switch_view("updates")
        seen_labels = []
        app.update_center_panel._run_async = lambda fn, cb, *, label="": seen_labels.append(label)  # type: ignore[method-assign]
        app.update_center_panel.action_check_updates()
        assert seen_labels == ["Checking Updates"]
    finally:
        app.close()

