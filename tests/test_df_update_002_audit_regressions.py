"""
DEVFORGE DF-UPDATE-002 — Regression Tests for Audit Remediations (DF-BUG-001, DF-BUG-002, DF-BUG-003).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "01_SOURCE_CODE"
for _p in (str(REPO_ROOT), str(SRC_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from desktop.app_controller import DesktopAppController
from desktop.ui_app import DevForgeDesktopApp
from pei.official_signing import Ed25519KeyManager
from pei.official_trust_roots import TrustRootEntry, TrustRootRing
from updates.release_pipeline import package_signed_desktop_release
from updates.storage import UpdateStateStore


def test_df_bug_001_packaged_desktop_bundle_boots_standalone_outside_repo(tmp_path: Path) -> None:
    """
    DF-BUG-001 regression:
    A signed Desktop `.zip` created by `package_signed_desktop_release` extracted into an empty
    non-`.git` user folder without `REPO_ROOT` on sys.path must boot `devforge_desktop.py --headless-check` cleanly.
    """
    km = Ed25519KeyManager(tmp_path / "vault.json")
    pub = km.init_signing_key("df-bug-001-key")
    ring = TrustRootRing([
        TrustRootEntry(key_id=pub.key_id, ed25519_public_key_b64=pub.ed25519_public_key_b64, status="active")
    ])
    out_dir = tmp_path / "dist_rel"
    pkg = package_signed_desktop_release(
        source_root=REPO_ROOT,
        out_dir=out_dir,
        desktop_version="0.6.1",
        monotonic_revision=2,
        key_manager=km,
        release_notes="Standalone boot test",
        trust_ring=ring,
    )

    install_dir = tmp_path / "CleanUserInstall"
    install_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(pkg["bundle_path"], "r") as zf:
        zf.extractall(install_dir)

    assert (install_dir / "candidate_validator.py").is_file()
    assert (install_dir / "schemas.py").is_file()
    assert (install_dir / "01_SOURCE_CODE" / "mcp_server" / "service.py").is_file()

    iso_home = tmp_path / "CleanUserHome"
    iso_home.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["USERPROFILE"] = str(iso_home)
    env["HOME"] = str(iso_home)

    proc = subprocess.run(
        [sys.executable, str(install_dir / "devforge_desktop.py"), "--headless-check"],
        cwd=str(install_dir),
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert proc.returncode == 0, f"Standalone Desktop headless boot failed:\nSTDERR:\n{proc.stderr}\nSTDOUT:\n{proc.stdout}"


def test_df_bug_002_update_center_scrollable_on_compact_window(tmp_path: Path) -> None:
    """
    DF-BUG-002 regression:
    Update Center renders a scrollable Canvas viewport so the 3rd channel card (`Engineering Intelligence`)
    and its action button remain reachable at 1024x680 without clipping.
    """
    ctrl = DesktopAppController(
        settings_path=tmp_path / "desktop_settings.json",
        usage_db_path=tmp_path / "usage.db",
        vault_path=tmp_path / "vault.json",
        session_db_path=tmp_path / "sess.db",
        ceicle_db_path=tmp_path / "ceicle.db",
        official_root_dir=tmp_path / "official",
        curation_staging_db_path=tmp_path / "curation.db",
        repo_root=REPO_ROOT,
    )
    app = DevForgeDesktopApp(controller=ctrl, auto_poll_resources=False)
    try:
        app.switch_view("updates")
        pnl = app.update_center_panel
        app.root.geometry("1024x680")
        app.root.update_idletasks()
        app.root.update()
        pnl._cards_canvas.yview_moveto(1.0)
        app.root.update_idletasks()
        app.root.update()
        btn = pnl._channel_widgets["engineering_intelligence"]["primary_btn"]
        canvas_top = pnl._cards_canvas.winfo_rooty()
        canvas_bottom = canvas_top + pnl._cards_canvas.winfo_height()
        assert btn.winfo_rooty() >= canvas_top
        assert (btn.winfo_rooty() + btn.winfo_height()) <= canvas_bottom + 2
    finally:
        app.close()


def test_df_bug_003_cross_process_update_state_store_no_lost_writes(tmp_path: Path) -> None:
    """
    DF-BUG-003 regression:
    Concurrent subprocesses writing `updates_state.json` serialize cleanly via OS file locking
    with zero `PermissionError` failures and zero lost history entries.
    """
    state_dir = tmp_path / "concurrent_state"
    worker = tmp_path / "worker.py"
    worker.write_text(
        f"""
import sys
sys.path.insert(0, r"{SRC_ROOT}")
from pathlib import Path
from updates.storage import UpdateStateStore
store = UpdateStateStore(state_dir=Path(r"{state_dir}"))
tag = sys.argv[1]
for i in range(25):
    store.append_history(channel_id="desktop", action="race", status="SUCCESS", details=f"{{tag}}:{{i}}")
""",
        encoding="utf-8",
    )
    p1 = subprocess.Popen([sys.executable, str(worker), "A"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = subprocess.Popen([sys.executable, str(worker), "B"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    _, err1 = p1.communicate(timeout=30)
    _, err2 = p2.communicate(timeout=30)
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2

    st = UpdateStateStore(state_dir=state_dir)
    hist = st.load().get("history") or []
    assert len(hist) == 50
    assert sum(1 for h in hist if h.get("details", "").startswith("A:")) == 25
    assert sum(1 for h in hist if h.get("details", "").startswith("B:")) == 25
