"""
DEVFORGE MCP-06 Track II — Public Official Knowledge Distribution & Update Manager Tests

Covers all 17 Part 4 B7 test scenarios using synthetic signed bundles and a local
loopback HTTP server mocking GitHub Releases API & HTTPS static manifest fallback.
"""

from __future__ import annotations

import errno
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
from unittest.mock import patch
import zipfile
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ceicle.experience_memory import ExperienceMemoryStore  # noqa: E402
from pei.community_contributor import CommunityContributionExporter, ContributionDisabledError  # noqa: E402
from pei.cross_project_synthesis import CrossProjectSynthesisEngine  # noqa: E402
from pei.official_distribution import (  # noqa: E402
    DistributionChannelError,
    GitHubReleasesDistributionChannel,
    HttpManifestDistributionChannel,
    LocalDirectoryDistributionChannel,
    TransportPolicyError,
    build_registry_server_json,
    validate_registry_server_json,
)
from pei.official_knowledge_store import (  # noqa: E402
    OfficialExportSecurityError,
    OfficialKnowledgeExporter,
    OwnerApprovalManifest,
    migrate_id_manifest_to_hash_bound,
)
from pei.official_signing import Ed25519KeyManager  # noqa: E402
from pei.official_trust_roots import (  # noqa: E402
    InvalidManifestSignatureError,
    RevokedSigningKeyError,
    TrustRootEntry,
    TrustRootRing,
    UntrustedSigningKeyError,
)
from pei.official_update_manager import (  # noqa: E402
    DowngradeRejectedError,
    IncompatibleBundleError,
    OfficialKnowledgeHolder,
    OfficialKnowledgeUpdateManager,
    OfficialUpdateError,
)
from pei.post_project_report import PostProjectLearningReportGenerator  # noqa: E402
from pei.technology_registry import TechnologyRegistry  # noqa: E402


def _make_bundle(
    tmp_path: Path,
    *,
    vault: Ed25519KeyManager,
    ring: TrustRootRing,
    version: str,
    rev: int,
    exp_ids: list[str],
    name: str,
    min_ver: str = "0.6.0",
    max_ver: str = "",
) -> Path:
    src = tmp_path / f"src_{name}.db"
    mem = ExperienceMemoryStore(db_path=src, read_only=False)
    reg = TechnologyRegistry(mem)
    CrossProjectSynthesisEngine(mem)
    PostProjectLearningReportGenerator(mem, registry=reg)
    for eid in exp_ids:
        mem.upsert_experience(
            experience_id=eid,
            root_task_id=f"t_{eid}",
            experience_type="implementation_procedure",
            knowledge_category="programming_knowledge",
            title=f"Curated {eid}",
            problem_description=f"Problem {eid}",
            solution_summary=f"Solution {eid}",
            language="Python",
            verification_status="VERIFIED",
            source_type="official_curated",
        )
    mem.close()
    out = tmp_path / f"bundle_{name}"
    approval = migrate_id_manifest_to_hash_bound(
        src,
        OwnerApprovalManifest(
            approval_reference=f"APR-{name}",
            approved_experience_ids=frozenset(exp_ids),
            approved_tech_ids=frozenset({"lang_python"}),
        ),
    )
    OfficialKnowledgeExporter(src).build_signed_release_bundle(
        out_dir=out,
        approval=approval,
        key_manager=vault,
        kb_release_version=version,
        monotonic_revision=rev,
        min_devforge_version=min_ver,
        max_devforge_version=max_ver,
        changelog_summary=f"Release {version} (rev {rev})",
        trust_ring=ring,
        created_at_utc="2026-12-27T12:00:00Z",
    )
    return out


class _MockReleaseHTTP:
    def __init__(self) -> None:
        self.routes: dict[str, tuple[int, bytes, str]] = {}
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def do_GET(self) -> None:
                item = outer.routes.get(self.path)
                if item is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                code, body, ctype = item
                if code == 500:
                    # Simulate interrupted/truncated transfer if desired via custom route
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(body) + 500))
                    self.end_headers()
                    self.wfile.write(body[:16])
                    return
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_port)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def host_bundle(self, prefix: str, tag: str, bdir: Path, *, corrupt_gz: bool = False, interrupt_gz: bool = False) -> None:
        man = json.loads((bdir / "manifest.json").read_text(encoding="utf-8"))
        sig_bytes = (bdir / "manifest.json.sig").read_bytes()
        gz_name = man["bundle_filename"]
        gz_bytes = (bdir / gz_name).read_bytes()
        if corrupt_gz:
            gz_bytes = b"not-valid-gzip-corrupt-bytes"
        self.routes[f"/{prefix}/manifest.json"] = (200, (bdir / "manifest.json").read_bytes(), "application/json")
        self.routes[f"/{prefix}/manifest.json.sig"] = (200, sig_bytes, "text/plain")
        self.routes[f"/{prefix}/{gz_name}"] = (500 if interrupt_gz else 200, gz_bytes, "application/gzip")

        gh_rel = {
            "tag_name": tag,
            "published_at": "2026-12-27T12:00:00Z",
            "body": man.get("release_notes", ""),
            "assets": [
                {"name": "manifest.json", "browser_download_url": f"{self.base_url}/{prefix}/manifest.json"},
                {"name": "manifest.json.sig", "browser_download_url": f"{self.base_url}/{prefix}/manifest.json.sig"},
                {"name": gz_name, "browser_download_url": f"{self.base_url}/{prefix}/{gz_name}"},
            ],
        }
        self.routes["/repos/owner/devforge/releases/latest"] = (200, json.dumps(gh_rel).encode("utf-8"), "application/json")

        idx = {
            "tag_name": tag,
            "kb_release_version": man["kb_release_version"],
            "monotonic_revision": man["monotonic_revision"],
            "bundle_filename": gz_name,
            "bundle_url": f"{self.base_url}/{prefix}/{gz_name}",
            "manifest_url": f"{self.base_url}/{prefix}/manifest.json",
            "signature_url": f"{self.base_url}/{prefix}/manifest.json.sig",
            "min_devforge_version": man["min_devforge_version"],
            "max_devforge_version": man.get("max_devforge_version", ""),
            "kb_format_version": man["kb_format_version"],
            "key_id": man["key_id"],
            "bundle_sha256": man["bundle_sha256"],
            "release_notes": man.get("release_notes", ""),
        }
        self.routes["/static/latest_release.json"] = (200, json.dumps(idx).encode("utf-8"), "application/json")

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def test_track2_github_http_offline_updates_failures_and_isolation(tmp_path: Path) -> None:
    vault = Ed25519KeyManager(vault_path=tmp_path / "admin_vault.json")
    reg = vault.init_signing_key("t2-key-active")
    rev_vault = Ed25519KeyManager(vault_path=tmp_path / "rev_vault.json")
    reg_rev = rev_vault.init_signing_key("t2-key-revoked")
    unk_vault = Ed25519KeyManager(vault_path=tmp_path / "unk_vault.json")
    unk_vault.init_signing_key("t2-key-unknown")

    ring = TrustRootRing(
        [
            TrustRootEntry(key_id=reg.key_id, ed25519_public_key_b64=reg.ed25519_public_key_b64, status="active"),
            TrustRootEntry(key_id=reg_rev.key_id, ed25519_public_key_b64=reg_rev.ed25519_public_key_b64, status="revoked", revoked_at_utc="2026-12-27T00:00:00Z"),
        ]
    )

    b1 = _make_bundle(tmp_path, vault=vault, ring=ring, version="1.0.0", rev=1, exp_ids=["exp_t2_1"], name="v1")
    b2 = _make_bundle(tmp_path, vault=vault, ring=ring, version="1.1.0", rev=2, exp_ids=["exp_t2_1", "exp_t2_2"], name="v2")
    b3_incompat = _make_bundle(tmp_path, vault=vault, ring=ring, version="2.0.0", rev=3, exp_ids=["exp_t2_1"], name="v3_min", min_ver="9.9.0")
    b4_max = _make_bundle(tmp_path, vault=vault, ring=ring, version="2.1.0", rev=4, exp_ids=["exp_t2_1"], name="v4_max", max_ver="0.5.0")
    b_revoked = _make_bundle(
        tmp_path, vault=rev_vault,
        ring=TrustRootRing([TrustRootEntry(key_id=reg_rev.key_id, ed25519_public_key_b64=reg_rev.ed25519_public_key_b64, status="active")]),
        version="3.0.0", rev=5, exp_ids=["exp_t2_1"], name="v5_rev",
    )
    b_unknown = _make_bundle(
        tmp_path, vault=unk_vault,
        ring=TrustRootRing([TrustRootEntry(key_id="t2-key-unknown", ed25519_public_key_b64=unk_vault.read_public_metadata()["ed25519_public_key_b64"], status="active")]),
        version="3.1.0", rev=6, exp_ids=["exp_t2_1"], name="v6_unk",
    )

    # Personal PEI DB completely isolated and verified unchanged throughout
    personal_db = tmp_path / "personal_ceicle.db"
    pmem = ExperienceMemoryStore(db_path=personal_db, read_only=False)
    pmem.upsert_experience(
        experience_id="exp_user_private_only",
        root_task_id="t_priv",
        experience_type="project_experience",
        title="Private User Lesson",
        problem_description="Personal",
        solution_summary="Keep private",
        verification_status="VERIFIED",
        source_type="desktop",
    )
    pmem.close()
    personal_sha_before = hashlib.sha256(personal_db.read_bytes()).hexdigest()

    # Non-loopback plain HTTP must fail closed
    with pytest.raises(TransportPolicyError):
        GitHubReleasesDistributionChannel("owner", "devforge", api_base="http://evil.example.com")
    with pytest.raises(TransportPolicyError):
        HttpManifestDistributionChannel("http://evil.example.com/latest.json")

    http_srv = _MockReleaseHTTP()
    official_root = tmp_path / "official_root"
    upd = OfficialKnowledgeUpdateManager(official_root=official_root, trust_ring=ring, app_version="0.6.0")
    gh = GitHubReleasesDistributionChannel("owner", "devforge", api_base=http_srv.base_url, allow_loopback_http=True)
    fb = HttpManifestDistributionChannel(f"{http_srv.base_url}/static/latest_release.json", allow_loopback_http=True)

    try:
        # No release -> graceful
        assert upd.check_for_updates(gh)["status"] == "NO_RELEASE_AVAILABLE"

        # 1. First install via GitHub Releases channel
        http_srv.host_bundle("v1", "kb-v1.0.0", b1)
        chk1 = upd.check_for_updates(gh)
        assert chk1["status"] == "UPDATE_AVAILABLE"
        assert chk1["available_revision"] == 1
        r1 = upd.download_and_install_update(gh)
        assert r1["installed"] is True
        assert r1["release_id"] == "v1.0.0_r1"

        # 2. No-update state
        assert upd.check_for_updates(gh)["status"] == "UP_TO_DATE"

        # Open concurrent reader while subsequent failures & updates run
        holder = OfficialKnowledgeHolder(official_root=official_root, trust_ring=ring)
        assert [e.experience_id for e in holder.get_store().memory.list_experiences(limit=10)] == ["exp_t2_1"]

        # 3. Interrupted download & corrupt artifact preserve active release
        http_srv.host_bundle("v2_int", "kb-v1.1.0", b2, interrupt_gz=True)
        with pytest.raises(DistributionChannelError):
            upd.download_and_install_update(gh)
        assert upd.read_active_pointer().active_release_id == "v1.0.0_r1"

        http_srv.host_bundle("v2_corrupt", "kb-v1.1.0", b2, corrupt_gz=True)
        with pytest.raises(OfficialUpdateError):
            upd.download_and_install_update(fb)
        assert upd.read_active_pointer().active_release_id == "v1.0.0_r1"

        # 4. Normal update via fallback HTTP channel while concurrent reader open
        http_srv.host_bundle("v2", "kb-v1.1.0", b2)
        r2 = upd.download_and_install_update(fb)
        assert r2["release_id"] == "v1.1.0_r2"
        assert holder.refresh_if_needed() is True
        assert sorted(e.experience_id for e in holder.get_store().memory.list_experiences(limit=10)) == ["exp_t2_1", "exp_t2_2"]

        # 5. Revoked key, unknown key, version bounds, and disk ENOSPC failure all retain v1.1.0_r2
        http_srv.host_bundle("v_rev", "kb-v3.0.0", b_revoked)
        with pytest.raises(RevokedSigningKeyError):
            upd.download_and_install_update(gh)
        http_srv.host_bundle("v_unk", "kb-v3.1.0", b_unknown)
        with pytest.raises(UntrustedSigningKeyError):
            upd.download_and_install_update(gh)
        http_srv.host_bundle("v_min", "kb-v2.0.0", b3_incompat)
        assert upd.check_for_updates(gh)["status"] == "INCOMPATIBLE_APP_VERSION"
        with pytest.raises(IncompatibleBundleError):
            upd.download_and_install_update(gh)
        with pytest.raises(IncompatibleBundleError):
            upd.install_from_bundle_dir(b4_max)

        # Simulate disk failure during staged bundle write on fresh revision 7
        b7_disk = _make_bundle(tmp_path, vault=vault, ring=ring, version="1.2.0", rev=7, exp_ids=["exp_t2_1"], name="v7_disk")
        http_srv.host_bundle("v7_diskfail", "kb-v1.2.0", b7_disk)
        with patch("pathlib.Path.write_bytes", side_effect=OSError(errno.ENOSPC, "No space left on device")):
            with pytest.raises(OSError):
                upd.download_and_install_update(gh)
        assert upd.read_active_pointer().active_release_id == "v1.1.0_r2"

        # 6. Downgrade & rollback + sync report
        with pytest.raises(DowngradeRejectedError):
            upd.install_from_bundle_dir(b1)
        rb = upd.rollback_to_previous()
        assert rb["active_release_id"] == "v1.0.0_r1"
        assert holder.refresh_if_needed() is True

        sync = upd.get_sync_report()
        assert sync["history_count"] >= 5
        assert sync["last_failure_reason"] is not None

        # 7. Offline mirror directory installation on fresh official root
        mirror_dir = tmp_path / "offline_mirror"
        mirror_dir.mkdir()
        sub = mirror_dir / "v1.1.0_r2"
        sub.mkdir()
        for fp in b2.iterdir():
            (sub / fp.name).write_bytes(fp.read_bytes())
        upd_offline = OfficialKnowledgeUpdateManager(official_root=tmp_path / "off_root_2", trust_ring=ring)
        res_off = upd_offline.download_and_install_update(LocalDirectoryDistributionChannel(mirror_dir))
        assert res_off["release_id"] == "v1.1.0_r2"

        # 8. Community contributions stay isolated and disabled by default
        with pytest.raises(ContributionDisabledError):
            CommunityContributionExporter(enabled_by_policy=False).prepare_candidate_preview(
                ExperienceMemoryStore(db_path=personal_db, read_only=True),
                "exp_user_private_only",
            )

        # 9. Registry server.json metadata valid and prohibits packages/PyPI
        sdoc = build_registry_server_json(
            github_username="anassiddiqui786p-code",
            remote_mcp_url="https://mcp.example.org/mcp",
            version="1.0.0",
        )
        validate_registry_server_json(sdoc)
        assert "packages" not in sdoc
        sdoc_bad = dict(sdoc, packages=[{"registry_type": "pypi"}])
        with pytest.raises(ValueError):
            validate_registry_server_json(sdoc_bad)

        holder.close()
    finally:
        http_srv.close()

    assert hashlib.sha256(personal_db.read_bytes()).hexdigest() == personal_sha_before


def test_track2_audit_hardening_regressions(tmp_path: Path) -> None:
    from pei.official_distribution import DistributionReleaseInfo

    vault = Ed25519KeyManager(vault_path=tmp_path / "v_aud.json")
    reg = vault.init_signing_key("t2-aud-key")
    other_vault = Ed25519KeyManager(vault_path=tmp_path / "v_other.json")
    other_vault.init_signing_key("t2-other-key")

    key_entry = TrustRootEntry(key_id=reg.key_id, ed25519_public_key_b64=reg.ed25519_public_key_b64, status="active")
    ring = TrustRootRing([key_entry])

    b1 = _make_bundle(tmp_path, vault=vault, ring=ring, version="1.0.0", rev=1, exp_ids=["exp_aud_1"], name="b_ok")
    b2 = _make_bundle(tmp_path, vault=vault, ring=ring, version="1.1.0", rev=2, exp_ids=["exp_aud_1"], name="b_v2")

    # 1. Single-segment bundle_filename rejects path traversal at schema & download time
    gh = GitHubReleasesDistributionChannel("owner", "devforge", api_base="https://api.github.com")
    with pytest.raises(TransportPolicyError):
        DistributionReleaseInfo(
            channel_name="github_releases",
            tag_name="kb-v1.0.0",
            kb_release_version="1.0.0",
            monotonic_revision=1,
            bundle_filename="../evil.db.gz",
            bundle_url="https://github.com/owner/devforge/releases/download/kb-v1.0.0/evil.db.gz",
            manifest_url="https://github.com/owner/devforge/releases/download/kb-v1.0.0/manifest.json",
            signature_url="https://github.com/owner/devforge/releases/download/kb-v1.0.0/manifest.json.sig",
        )
    ok_info = DistributionReleaseInfo(
        channel_name="github_releases",
        tag_name="kb-v1.1.0",
        kb_release_version="1.1.0",
        monotonic_revision=2,
        bundle_filename="official_knowledge_v1.1.0.db.gz",
        bundle_url="https://github.com/owner/devforge/releases/download/kb-v1.1.0/official_knowledge_v1.1.0.db.gz",
        manifest_url="https://github.com/owner/devforge/releases/download/kb-v1.1.0/manifest.json",
        signature_url="https://github.com/owner/devforge/releases/download/kb-v1.1.0/manifest.json.sig",
    )
    mut_info = DistributionReleaseInfo(**ok_info.to_dict())
    object.__setattr__(mut_info, "bundle_filename", "../evil.db.gz")
    with pytest.raises(TransportPolicyError):
        gh.download_payload(mut_info, tmp_path / "dl_trav")

    # 2. Pre-payload signature verification stops untrusted manifest BEFORE download_payload is called
    class _SplitChannel:
        channel_name = "mock_split"

        def fetch_latest_release(self) -> DistributionReleaseInfo:
            return ok_info

        def download_manifest_and_sig(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
            dest_dir.mkdir(parents=True, exist_ok=True)
            untrusted_man = json.loads((b2 / "manifest.json").read_text(encoding="utf-8"))
            untrusted_man["key_id"] = "t2-other-key"
            (dest_dir / "manifest.json").write_text(json.dumps(untrusted_man, indent=2), encoding="utf-8")
            other_sig = other_vault.sign_manifest(untrusted_man)
            (dest_dir / "manifest.json.sig").write_text(other_sig + "\n", encoding="utf-8")
            return dest_dir

        def download_payload(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
            raise AssertionError("Payload must never be downloaded after invalid signature!")

    off_root = tmp_path / "off_root"
    upd = OfficialKnowledgeUpdateManager(official_root=off_root, trust_ring=ring, app_version="0.6.0")
    with pytest.raises(UntrustedSigningKeyError):
        upd.download_and_install_update(_SplitChannel())

    # 3. Corrupt active_release.json fails strict install instead of acting like revision 0
    upd.install_from_bundle_dir(b1)
    upd.pointer_path.write_text("{CORRUPT_JSON", encoding="utf-8")
    with pytest.raises(OfficialUpdateError):
        upd.install_from_bundle_dir(b2)

    # Restore valid b1 and test OfficialKnowledgeHolder containment + live key revocation
    upd.pointer_path.unlink()
    clean_root = tmp_path / "holder_root"
    upd2 = OfficialKnowledgeUpdateManager(official_root=clean_root, trust_ring=ring, app_version="0.6.0")
    upd2.install_from_bundle_dir(b1)
    holder = OfficialKnowledgeHolder(official_root=clean_root, trust_ring=ring)
    assert holder.get_store() is not None

    # Live key revocation blocks subsequent get_store() immediately even if pointer file didn't change
    holder.trust_ring = TrustRootRing(
        [
            TrustRootEntry(
                key_id=reg.key_id,
                ed25519_public_key_b64=reg.ed25519_public_key_b64,
                status="revoked",
                revoked_at_utc="2026-12-27T01:00:00Z",
            )
        ]
    )
    assert holder.get_store() is None
    assert "RevokedSigningKeyError" in (holder.get_status_snapshot()["trust_error"] or "")

    # Path traversal in active_db_relpath is rejected by Holder
    holder.trust_ring = ring
    ptr_dict = json.loads(upd2.pointer_path.read_text(encoding="utf-8"))
    ptr_dict["active_db_relpath"] = "../outside.db"
    upd2.pointer_path.write_text(json.dumps(ptr_dict), encoding="utf-8")
    holder2 = OfficialKnowledgeHolder(official_root=clean_root, trust_ring=ring)
    assert holder2.get_store() is None
    assert holder2.get_status_snapshot()["trust_error"] is not None
    holder.close()
    holder2.close()


def test_track2_finding_b_safe_release_selection_skips_corrupt_higher_revision(tmp_path: Path) -> None:
    vault = Ed25519KeyManager(vault_path=tmp_path / "v_findb.json")
    reg = vault.init_signing_key("t2-findb-key")
    other_vault = Ed25519KeyManager(vault_path=tmp_path / "v_findb_bad.json")
    other_vault.init_signing_key("t2-findb-untrusted")
    ring = TrustRootRing([TrustRootEntry(key_id=reg.key_id, ed25519_public_key_b64=reg.ed25519_public_key_b64, status="active")])

    b1 = _make_bundle(tmp_path, vault=vault, ring=ring, version="1.0.0", rev=1, exp_ids=["exp_fb_1"], name="fb_v1")
    b2 = _make_bundle(tmp_path, vault=vault, ring=ring, version="1.1.0", rev=2, exp_ids=["exp_fb_1", "exp_fb_2"], name="fb_v2")
    b3_corrupt = _make_bundle(tmp_path, vault=vault, ring=ring, version="1.2.0", rev=3, exp_ids=["exp_fb_1"], name="fb_v3_corrupt")
    b4_untrusted = _make_bundle(
        tmp_path, vault=other_vault,
        ring=TrustRootRing([TrustRootEntry(key_id="t2-findb-untrusted", ed25519_public_key_b64=other_vault.read_public_metadata()["ed25519_public_key_b64"], status="active")]),
        version="1.3.0", rev=4, exp_ids=["exp_fb_1"], name="fb_v4_untrusted",
    )

    mirror = tmp_path / "shared_mirror"
    mirror.mkdir()
    for src_d, sub in ((b1, "rel_r1"), (b2, "rel_r2"), (b3_corrupt, "rel_r3_bad_sha"), (b4_untrusted, "rel_r4_untrusted")):
        d = mirror / sub
        d.mkdir()
        for f in src_d.iterdir():
            (d / f.name).write_bytes(f.read_bytes())

    # Corrupt r3's payload SHA-256 without updating manifest -> higher rev invalid, MUST NOT block r2!
    (mirror / "rel_r3_bad_sha" / "devforge-official-kb-1.2.0.db.gz").write_bytes(b"corrupted_bytes")

    # Even standalone channel selection verifies signatures + checksums BEFORE selecting highest valid release
    ch = LocalDirectoryDistributionChannel(mirror, trust_ring=ring, app_version="0.6.0")
    chosen = ch.fetch_latest_release()
    assert chosen is not None
    assert chosen.monotonic_revision == 2
    assert chosen.kb_release_version == "1.1.0"
    assert len(ch.last_rejected_candidates) == 2

    # End-to-end OfficialKnowledgeUpdateManager update succeeds by skipping invalid r3 & r4 and installing r2
    upd = OfficialKnowledgeUpdateManager(official_root=tmp_path / "off_findb", trust_ring=ring, app_version="0.6.0")
    res = upd.download_and_install_update(LocalDirectoryDistributionChannel(mirror))
    assert res["release_id"] == "v1.1.0_r2"
