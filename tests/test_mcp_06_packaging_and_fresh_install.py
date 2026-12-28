"""
DEVFORGE MCP-06 Track II — PyPI Package, CLI (`devforge-kb`), and Fresh-User Distribution Tests
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import zipfile
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from mcp_server.cli_kb import main as kb_cli_main  # noqa: E402
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_knowledge_store import (  # noqa: E402
    OfficialKnowledgeExporter,
    OwnerApprovalManifest,
    migrate_id_manifest_to_hash_bound,
)
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import TrustRootEntry, TrustRootRing  # noqa: E402


def test_built_wheel_and_sdist_exclude_private_and_dev_artifacts() -> None:
    whls = sorted((ROOT_DIR / "dist").glob("devforge_mcp-*.whl"))
    sdists = sorted((ROOT_DIR / "dist").glob("devforge_mcp-*.tar.gz"))
    assert whls, "Built wheel not found in dist/"
    assert sdists, "Built sdist not found in dist/"

    with zipfile.ZipFile(whls[-1]) as zf:
        wnames = zf.namelist()
    with tarfile.open(sdists[-1], "r:gz") as tf:
        snames = tf.getnames()

    forbidden_tokens = ("curriculum", "historical_", ".db", "vault", "safetensors", ".key", ".pem")
    bad = [n for n in (wnames + snames) if any(tok in n.lower() for tok in forbidden_tokens)]
    assert not bad, f"Unexpected private/dev artifact inside package archive: {bad}"
    assert any(n.endswith("mcp_server/cli_kb.py") for n in wnames)
    assert any(n.endswith("mcp_server/__main__.py") for n in wnames)


def test_devforge_kb_cli_install_status_rollback_and_isolation(tmp_path: Path, capsys) -> None:
    # Seed synthetic mirror releases using an isolated temporary key/ring (does not touch live keys or DBs)
    vault = Ed25519KeyManager(vault_path=tmp_path / "vault.json")
    reg = vault.init_signing_key("cli-kb-test")
    ring = TrustRootRing([TrustRootEntry(key_id=reg.key_id, ed25519_public_key_b64=reg.ed25519_public_key_b64, status="active")])

    def _build(ver: str, rev: int, eid: str, out_d: Path) -> None:
        src = tmp_path / f"src_{ver}.db"
        mem = ExperienceMemoryStore(db_path=src, read_only=False)
        CrossProjectSynthesisEngine(mem)
        mem.upsert_experience(
            experience_id=eid,
            root_task_id=f"t_{eid}",
            experience_type="implementation_procedure",
            knowledge_category="programming_knowledge",
            title=f"Pattern {eid}",
            problem_description=f"Problem {eid}",
            solution_summary=f"Solution {eid}",
            language="Python",
            verification_status="VERIFIED",
            source_type="official_curated",
        )
        mem.close()
        app = migrate_id_manifest_to_hash_bound(
            src,
            OwnerApprovalManifest(approval_reference=f"APR-{ver}", approved_experience_ids=frozenset({eid})),
        )
        OfficialKnowledgeExporter(src).build_signed_release_bundle(
            out_dir=out_d,
            approval=app,
            key_manager=vault,
            kb_release_version=ver,
            monotonic_revision=rev,
            trust_ring=ring,
        )

    b1 = tmp_path / "b1"
    b2 = tmp_path / "b2"
    _build("1.0.0", 1, "exp_cli_1", b1)
    _build("1.0.1", 2, "exp_cli_2", b2)

    off_root = tmp_path / "user_official"
    personal_db = tmp_path / "user_personal.db"
    pmem = ExperienceMemoryStore(db_path=personal_db, read_only=False)
    pmem.upsert_experience(
        experience_id="exp_priv_only",
        root_task_id="t_p",
        experience_type="project_experience",
        title="Private Personal Entry",
        problem_description="Stay private",
        solution_summary="Never touched by KB updates",
        language="Python",
        verification_status="VERIFIED",
        source_type="desktop",
    )
    pmem.close()
    personal_sha = hashlib.sha256(personal_db.read_bytes()).hexdigest()

    # Patch embedded trust ring cleanly for synthetic key and test CLI flows
    from unittest.mock import patch

    with patch("pei.official_update_manager.get_embedded_trust_ring", return_value=ring), patch(
        "mcp_server.cli_kb.get_embedded_trust_ring", return_value=ring
    ):
        assert kb_cli_main(["--official-root", str(off_root), "install-dir", str(b1)]) == 0
        out1 = json.loads(capsys.readouterr().out)
        assert out1["install"]["release_id"] == "v1.0.0_r1"

        assert kb_cli_main(["--official-root", str(off_root), "install-dir", str(b2)]) == 0
        out2 = json.loads(capsys.readouterr().out)
        assert out2["install"]["release_id"] == "v1.0.1_r2"

        assert kb_cli_main(["--official-root", str(off_root), "status"]) == 0
        st = json.loads(capsys.readouterr().out)
        assert st["sync_report"]["active_release"]["active_release_id"] == "v1.0.1_r2"

        assert kb_cli_main(["--official-root", str(off_root), "rollback"]) == 0
        rb = json.loads(capsys.readouterr().out)
        assert rb["rollback"]["active_release_id"] == "v1.0.0_r1"

        assert kb_cli_main(["--official-root", str(off_root), "--db-path", str(personal_db), "doctor"]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["doctor"]["personal_pei_integrity"] == "ok"
        assert doc["doctor"]["official_kb"]["active_release_id"] == "v1.0.0_r1"

    assert hashlib.sha256(personal_db.read_bytes()).hexdigest() == personal_sha
