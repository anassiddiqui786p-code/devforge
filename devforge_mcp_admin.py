#!/usr/bin/env python3
"""
DEVFORGE MCP-06 Track I — Protected OWNER_ADMIN Key & Official Knowledge CLI

Handles local DPAPI signing-key lifecycle, passphrase-protected offline backups,
and trust-root inspection without exposing secrets or private keys to stdout/logs.
"""

from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
import sys
from typing import Any, Callable, List, Optional

BASE_DIR = Path(__file__).resolve().parent
SRC_DIR = BASE_DIR / "01_SOURCE_CODE"
for _p in (str(BASE_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from pei.community_contributor import inspect_submission_file  # noqa: E402
from pei.official_curation import (  # noqa: E402
    CurationStagingStore,
    default_curation_staging_db_path,
)
from pei.official_distribution import (  # noqa: E402
    GitHubReleasesDistributionChannel,
    HttpManifestDistributionChannel,
    LocalDirectoryDistributionChannel,
    build_registry_server_json,
)
from pei.official_knowledge_store import (  # noqa: E402
    OfficialKnowledgeExporter,
    OwnerApprovalManifest,
    RecordApprovalEntry,
    verify_signed_bundle_directory,
)
from pei.official_update_manager import OfficialKnowledgeUpdateManager  # noqa: E402
from pei.official_signing import Ed25519KeyManager, default_signing_vault_path  # noqa: E402
from pei.official_trust_roots import TrustRootRing, get_embedded_trust_ring  # noqa: E402
from updates.release_pipeline import (  # noqa: E402
    OwnerReleaseApproval,
    ReleaseValidationEvidence,
    authorize_unified_publication,
    classify_affected_channels,
    package_signed_desktop_release,
    prepare_unified_release_packet,
)


def _prompt_new_passphrase(reader: Callable[[str], str] = getpass.getpass) -> str:
    p1 = reader("Enter offline recovery passphrase (min 12 chars): ")
    p2 = reader("Confirm offline recovery passphrase: ")
    if p1 != p2:
        raise ValueError("Passphrases did not match.")
    return p1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="DevForge Official Knowledge Admin CLI (Local-Only)")
    parser.add_argument(
        "--vault-path",
        type=str,
        default=None,
        help=f"Override signing vault path (default: {default_signing_vault_path()})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-signing-key", help="Generate DPAPI-protected Ed25519 signing keypair locally")
    p_init.add_argument("--key-id", required=True, help="Unique key identifier, e.g. devforge-official-ed25519-2026-01")
    p_init.add_argument("--notes", default="", help="Optional non-secret metadata note")
    p_init.add_argument("--force", action="store_true", help="Overwrite an existing signing key vault")

    p_bak = sub.add_parser("backup-signing-key", help="Export encrypted offline PBKDF2+AES-GCM recovery backup")
    p_bak.add_argument("--out", required=True, help="Destination offline backup file path (e.g. USB drive path)")

    p_ver = sub.add_parser("verify-signing-backup", help="Verify an encrypted offline recovery backup without modifying vault")
    p_ver.add_argument("--backup-file", required=True, help="Path to encrypted recovery backup JSON")

    p_res = sub.add_parser("restore-signing-key", help="Restore an offline recovery backup into local DPAPI vault")
    p_res.add_argument("--backup-file", required=True, help="Path to encrypted recovery backup JSON")
    p_res.add_argument("--force", action="store_true", help="Overwrite an existing signing key vault")

    sub.add_parser("show-trust-roots", help="Print embedded pinned public keys and local vault non-secret metadata")

    p_exp = sub.add_parser("export-official-kb", help="Build a strictly allowlisted, owner-approved, signed Layer-A KB bundle")
    p_exp.add_argument("--source-db", required=True, help="Source PEI SQLite DB opened strictly read-only")
    p_exp.add_argument("--approval-file", required=True, help="JSON file specifying explicit OWNER_APPROVED_OFFICIAL IDs")
    p_exp.add_argument("--out-dir", required=True, help="Output bundle directory")
    p_exp.add_argument("--kb-version", required=True, help="Semantic release version, e.g. 1.0.0")
    p_exp.add_argument("--revision", type=int, required=True, help="Monotonic integer revision (>= 1)")
    p_exp.add_argument("--changelog", default="", help="Short release changelog summary")

    p_vb = sub.add_parser("verify-bundle", help="Verify Ed25519 signature, SHA-256 hashes, and SQLite integrity of a bundle directory")
    p_vb.add_argument("--bundle-dir", required=True, help="Signed bundle directory to verify")

    p_rc = sub.add_parser("review-contribution", help="Inspect a COMMUNITY_CANDIDATE JSON submission locally (read-only)")
    p_rc.add_argument("--candidate-file", required=True, help="Path to exported COMMUNITY_CANDIDATE JSON file")

    # Stage 3 Owner Curation & Approval CLI subcommands
    p_st = sub.add_parser("prepare-curation-staging", help="Read Layer B ?mode=ro and stage anonymized drafts (NOT owner approved)")
    p_st.add_argument("--source-db", required=True, help="Source Layer-B SQLite DB opened read-only")
    p_st.add_argument("--staging-db", default=None, help=f"Layer-C staging DB (default: {default_curation_staging_db_path()})")
    p_st.add_argument("--packet-out", default=None, help="Optional JSON human review packet output path")

    p_cs = sub.add_parser("curation-status", help="Show Layer-C curation candidate counts by review state")
    p_cs.add_argument("--staging-db", default=None, help=f"Layer-C staging DB (default: {default_curation_staging_db_path()})")

    p_rev = sub.add_parser("review-candidate", help="Record explicit OWNER_ADMIN review decision bound to exact content hash")
    p_rev.add_argument("--staging-db", default=None)
    p_rev.add_argument("--candidate-id", required=True)
    p_rev.add_argument("--decision", required=True, choices=["APPROVED_FOR_OFFICIAL_CURATION", "REJECTED_BY_OWNER", "CHANGES_REQUESTED", "KEEP_PERSONAL", "INSUFFICIENT_EVIDENCE", "EXCLUDED_FOR_PRIVACY"])
    p_rev.add_argument("--content-hash", required=True, help="Exact SHA-256 content_hash_sha256 shown in review packet")
    p_rev.add_argument("--owner-context", default="owner_cli_interactive")
    p_rev.add_argument("--note", default="")

    p_rvk = sub.add_parser("revoke-candidate-approval", help="Revoke prior owner approval on a curated candidate")
    p_rvk.add_argument("--staging-db", default=None)
    p_rvk.add_argument("--candidate-id", required=True)
    p_rvk.add_argument("--reason", default="Owner revoked approval")

    p_eam = sub.add_parser("export-approval-manifest", help="Generate content-hash-bound OwnerApprovalManifest JSON for approved candidates only")
    p_eam.add_argument("--staging-db", default=None)
    p_eam.add_argument("--reference", required=True)
    p_eam.add_argument("--out-file", required=True)

    # Track II Public Distribution CLI commands
    p_cu = sub.add_parser("check-kb-updates", help="Check GitHub Releases / HTTPS manifest / local mirror for signed Official KB updates")
    p_cu.add_argument("--official-root", default=None)
    p_cu.add_argument("--github-repo", default=None, help="owner/repo for GitHub Releases")
    p_cu.add_argument("--index-url", default=None, help="Fallback static HTTPS latest_release.json URL")
    p_cu.add_argument("--mirror-dir", default=None, help="Local directory mirror path")

    p_iu = sub.add_parser("install-kb-update", help="Download, verify signature/checksum/schema, and atomically install latest Official KB")
    p_iu.add_argument("--official-root", default=None)
    p_iu.add_argument("--github-repo", default=None)
    p_iu.add_argument("--index-url", default=None)
    p_iu.add_argument("--mirror-dir", default=None)

    p_ss = sub.add_parser("kb-sync-status", help="Inspect current Official KB version, trust status, and update history")
    p_ss.add_argument("--official-root", default=None)

    p_sj = sub.add_parser("generate-server-json", help="Generate & validate Official MCP Registry server.json (remote streamable-http only)")
    p_sj.add_argument("--github-username", required=True)
    p_sj.add_argument("--repo-name", default="devforge")
    p_sj.add_argument("--remote-url", required=True)
    p_sj.add_argument("--version", default="1.0.0")
    p_sj.add_argument("--out-file", required=True)

    # DF-UPDATE-001 Owner-Controlled Multi-Channel Release Commands
    p_crc = sub.add_parser("classify-release-channels", help="Classify which distribution channels are affected by owner changes")
    p_crc.add_argument("--categories", default="", help="Comma-separated change categories")
    p_crc.add_argument("--paths", default="", help="Comma-separated changed paths")

    p_pur = sub.add_parser("prepare-unified-release", help="Prepare multi-channel release artifacts and owner review packet")
    p_pur.add_argument("--version", required=True)
    p_pur.add_argument("--revision", type=int, required=True)
    p_pur.add_argument("--channels", required=True, help="Comma-separated channels: desktop,mcp_server,engineering_intelligence")
    p_pur.add_argument("--change-summary", required=True)
    p_pur.add_argument("--release-notes", required=True)
    p_pur.add_argument("--tests", required=True, help="Comma-separated executed test suites")
    p_pur.add_argument("--tests-passed", action="store_true")
    p_pur.add_argument("--audit-passed", action="store_true")
    p_pur.add_argument("--audit-summary", default="Independent QA and security audit passed")
    p_pur.add_argument("--out-dir", required=True)

    p_aur = sub.add_parser("authorize-unified-release", help="Validate explicit owner approval against prepared release packet")
    p_aur.add_argument("--packet-file", required=True)
    p_aur.add_argument("--owner-id", required=True)
    p_aur.add_argument("--reference", required=True)
    p_aur.add_argument("--approved-channels", required=True)
    p_aur.add_argument("--approve", action="store_true")
    return parser


def main(
    argv: Optional[List[str]] = None,
    *,
    passphrase_reader: Callable[[str], str] = getpass.getpass,
    trust_ring: Optional[TrustRootRing] = None,
) -> int:
    args = build_parser().parse_args(argv)
    vault_path = Path(args.vault_path) if args.vault_path else None
    mgr = Ed25519KeyManager(vault_path=vault_path)

    if args.command == "init-signing-key":
        rec = mgr.init_signing_key(args.key_id, overwrite=bool(args.force), notes=args.notes)
        print(json.dumps({"status": "OK", "public_key_registration": rec.to_dict()}, indent=2))
        return 0

    if args.command == "backup-signing-key":
        pw = _prompt_new_passphrase(passphrase_reader)
        meta = mgr.export_offline_recovery_backup(Path(args.out), pw)
        print(json.dumps({"status": "OK", "recovery_backup": meta}, indent=2))
        return 0

    if args.command == "verify-signing-backup":
        pw = passphrase_reader("Enter offline recovery passphrase: ")
        meta = mgr.verify_offline_recovery_backup(Path(args.backup_file), pw)
        print(json.dumps({"status": "OK", "verification": meta}, indent=2))
        return 0

    if args.command == "restore-signing-key":
        pw = passphrase_reader("Enter offline recovery passphrase: ")
        rec = mgr.restore_from_offline_backup(Path(args.backup_file), pw, overwrite=bool(args.force))
        print(json.dumps({"status": "OK", "restored": rec.to_dict()}, indent=2))
        return 0

    if args.command == "show-trust-roots":
        ring = get_embedded_trust_ring()
        out: dict[str, Any] = {
            "embedded_trust_roots": [e.to_dict() for e in ring.list_entries()],
            "local_vault_metadata": mgr.read_public_metadata(),
        }
        print(json.dumps(out, indent=2))
        return 0

    if args.command == "export-official-kb":
        app_doc = json.loads(Path(args.approval_file).read_text(encoding="utf-8"))
        raw_entries = app_doc.get("record_approvals") or []
        parsed_entries = tuple(
            RecordApprovalEntry(
                approval_id=str(e["approval_id"]),
                original_record_id=str(e["original_record_id"]),
                curated_candidate_id=str(e["curated_candidate_id"]),
                entity_type=str(e.get("entity_type") or "experience_and_unified"),
                content_hash_sha256=str(e["content_hash_sha256"]),
                approved_at_utc=str(e["approved_at_utc"]),
                approved_by=str(e.get("approved_by") or "OWNER_ADMIN"),
                approval_context=str(e.get("approval_context") or ""),
                transformation_version=str(e.get("transformation_version") or "2.0.0"),
                evidence_classification=str(e.get("evidence_classification") or ""),
                review_status=str(e.get("review_status") or "APPROVED_FOR_OFFICIAL_CURATION"),
                revoked=bool(e.get("revoked", False)),
            )
            for e in raw_entries
        )
        approval = OwnerApprovalManifest(
            approval_reference=str(app_doc.get("approval_reference") or ""),
            approved_by=str(app_doc.get("approved_by") or "OWNER_ADMIN"),
            approved_experience_ids=frozenset(app_doc.get("approved_experience_ids") or ()),
            approved_unified_knowledge_ids=frozenset(app_doc.get("approved_unified_knowledge_ids") or ()),
            approved_relationship_ids=frozenset(app_doc.get("approved_relationship_ids") or ()),
            approved_pattern_ids=frozenset(app_doc.get("approved_pattern_ids") or ()),
            approved_tech_ids=frozenset(app_doc.get("approved_tech_ids") or ()),
            approved_tech_version_keys=frozenset(app_doc.get("approved_tech_version_keys") or ()),
            approved_report_ids=frozenset(app_doc.get("approved_report_ids") or ()),
            record_approvals=parsed_entries,
            require_content_hash_binding=bool(app_doc.get("require_content_hash_binding", True)),
        )
        res = OfficialKnowledgeExporter(Path(args.source_db)).build_signed_release_bundle(
            out_dir=Path(args.out_dir),
            approval=approval,
            key_manager=mgr,
            kb_release_version=str(args.kb_version),
            monotonic_revision=int(args.revision),
            changelog_summary=str(args.changelog),
            trust_ring=trust_ring,
        )
        print(json.dumps({"status": "OK", "release": res}, indent=2))
        return 0

    if args.command == "verify-bundle":
        res = verify_signed_bundle_directory(Path(args.bundle_dir), trust_ring=trust_ring)
        print(json.dumps({"status": "OK", "bundle_verification": res}, indent=2))
        return 0

    if args.command == "review-contribution":
        res = inspect_submission_file(Path(args.candidate_file))
        print(json.dumps({"status": "OK", "contribution_review": res}, indent=2))
        return 0

    if args.command == "prepare-curation-staging":
        st = CurationStagingStore(Path(args.staging_db) if args.staging_db else None)
        res = st.prepare_from_layer_b(Path(args.source_db))
        if args.packet_out:
            st.generate_review_packet(Path(args.packet_out))
        print(json.dumps({"status": "OK", "staging": res}, indent=2))
        return 0

    if args.command == "curation-status":
        st = CurationStagingStore(Path(args.staging_db) if args.staging_db else None)
        print(json.dumps({"status": "OK", "counts": st.get_counts_by_state()}, indent=2))
        return 0

    if args.command == "review-candidate":
        st = CurationStagingStore(Path(args.staging_db) if args.staging_db else None)
        res = st.record_owner_decision(
            curated_candidate_id=args.candidate_id,
            decision=args.decision,
            expected_content_hash=args.content_hash,
            reviewed_by="OWNER_ADMIN",
            owner_context=args.owner_context,
            review_note=args.note,
        )
        print(json.dumps({"status": "OK", "decision": res}, indent=2))
        return 0

    if args.command == "revoke-candidate-approval":
        st = CurationStagingStore(Path(args.staging_db) if args.staging_db else None)
        res = st.revoke_approval(args.candidate_id, reason=args.reason)
        print(json.dumps({"status": "OK", "revocation": res}, indent=2))
        return 0

    if args.command == "export-approval-manifest":
        from dataclasses import asdict

        st = CurationStagingStore(Path(args.staging_db) if args.staging_db else None)
        man = st.build_owner_approval_manifest(approval_reference=args.reference)
        out_doc = {
            "approval_reference": man.approval_reference,
            "approved_by": man.approved_by,
            "approved_experience_ids": sorted(man.approved_experience_ids),
            "approved_unified_knowledge_ids": sorted(man.approved_unified_knowledge_ids),
            "require_content_hash_binding": man.require_content_hash_binding,
            "record_approvals": [asdict(e) for e in man.record_approvals],
        }
        out_p = Path(args.out_file)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(out_doc, indent=2), encoding="utf-8")
        print(json.dumps({"status": "OK", "manifest_path": str(out_p), "approved_count": len(man.record_approvals)}, indent=2))
        return 0

    def _build_channel(cmd_args: Any):
        if getattr(cmd_args, "github_repo", None):
            parts = str(cmd_args.github_repo).split("/", 1)
            if len(parts) != 2:
                raise ValueError("--github-repo must be owner/repo.")
            return GitHubReleasesDistributionChannel(parts[0], parts[1])
        if getattr(cmd_args, "index_url", None):
            return HttpManifestDistributionChannel(str(cmd_args.index_url))
        if getattr(cmd_args, "mirror_dir", None):
            return LocalDirectoryDistributionChannel(Path(cmd_args.mirror_dir))
        raise ValueError("Specify --github-repo, --index-url, or --mirror-dir.")

    if args.command == "check-kb-updates":
        upd = OfficialKnowledgeUpdateManager(
            official_root=Path(args.official_root) if args.official_root else None,
            trust_ring=trust_ring,
        )
        res = upd.check_for_updates(_build_channel(args))
        print(json.dumps({"status": "OK", "update_check": res}, indent=2))
        return 0

    if args.command == "install-kb-update":
        upd = OfficialKnowledgeUpdateManager(
            official_root=Path(args.official_root) if args.official_root else None,
            trust_ring=trust_ring,
        )
        res = upd.download_and_install_update(_build_channel(args))
        print(json.dumps({"status": "OK", "update_install": res}, indent=2))
        return 0

    if args.command == "kb-sync-status":
        upd = OfficialKnowledgeUpdateManager(
            official_root=Path(args.official_root) if args.official_root else None,
            trust_ring=trust_ring,
        )
        print(json.dumps({"status": "OK", "sync_report": upd.get_sync_report()}, indent=2))
        return 0

    if args.command == "generate-server-json":
        doc = build_registry_server_json(
            github_username=args.github_username,
            repo_name=args.repo_name,
            remote_mcp_url=args.remote_url,
            version=args.version,
        )
        out_s = Path(args.out_file)
        out_s.parent.mkdir(parents=True, exist_ok=True)
        out_s.write_text(json.dumps(doc, indent=2), encoding="utf-8")
        print(json.dumps({"status": "OK", "server_json": doc, "out_file": str(out_s)}, indent=2))
        return 0

    if args.command == "classify-release-channels":
        cats = [c.strip() for c in args.categories.split(",") if c.strip()]
        paths = [p.strip() for p in args.paths.split(",") if p.strip()]
        print(json.dumps({"status": "OK", "affected_channels": classify_affected_channels(cats, paths)}, indent=2))
        return 0

    if args.command == "prepare-unified-release":
        chans = [c.strip() for c in args.channels.split(",") if c.strip()]
        tests = [t.strip() for t in args.tests.split(",") if t.strip()]
        validation = ReleaseValidationEvidence(
            tests_executed=tests,
            tests_passed=bool(args.tests_passed),
            security_audit_passed=bool(args.audit_passed),
            security_audit_summary=args.audit_summary,
        )
        validation.validate()
        out_dir = Path(args.out_dir)
        artifacts: dict[str, Any] = {}
        if "desktop" in chans:
            artifacts["desktop"] = package_signed_desktop_release(
                source_root=BASE_DIR,
                out_dir=out_dir / "desktop",
                desktop_version=args.version,
                monotonic_revision=args.revision,
                key_manager=mgr,
                release_notes=args.release_notes,
                trust_ring=trust_ring,
            )
        pkt = prepare_unified_release_packet(
            version=args.version,
            affected_channels=chans,
            change_summary=args.change_summary,
            release_notes=args.release_notes,
            validation=validation,
            artifacts=artifacts,
            out_dir=out_dir,
        )
        print(json.dumps({"status": "OK", "release_packet": pkt}, indent=2))
        return 0

    if args.command == "authorize-unified-release":
        pkt = json.loads(Path(args.packet_file).read_text(encoding="utf-8"))
        app_chs = [c.strip() for c in args.approved_channels.split(",") if c.strip()]
        res = authorize_unified_publication(
            release_packet=pkt,
            approval=OwnerReleaseApproval(
                approved=bool(args.approve),
                owner_id=args.owner_id,
                approval_reference=args.reference,
                approved_channels=app_chs,
            ),
        )
        print(json.dumps({"status": "OK", "authorization": res}, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
