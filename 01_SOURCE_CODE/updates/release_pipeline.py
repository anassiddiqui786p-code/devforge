"""
DEVFORGE Unified Update System — Workstream E: Owner-Controlled Multi-Channel Release Pipeline.

Provides:
  - Channel impact classification from change categories and/or changed file paths
  - Explicit cross-channel compatibility matrix generation
  - Staging & artifact preparation (signed Desktop .zip bundles, MCP PyPI build checks, KB bundle checks)
  - Non-bypassable Owner Approval Gate requiring passing tests, security audit pass, and explicit sign-off
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
import zipfile

from pei.official_signing import Ed25519KeyManager
from pei.official_trust_roots import get_embedded_trust_ring, verify_manifest_signature

from .models import (
    ALL_CHANNELS,
    CHANNEL_DESKTOP,
    CHANNEL_INTELLIGENCE,
    CHANNEL_MCP,
    CompatibilityDependency,
    utc_now_iso,
    validate_single_filename,
)


class ReleaseApprovalError(RuntimeError):
    """Raised whenever release preparation or publication violates owner-approval or test/audit gates."""


_CHANGE_TYPE_TO_CHANNELS = {
    "desktop_ui": [CHANNEL_DESKTOP],
    "desktop_feature": [CHANNEL_DESKTOP],
    "desktop_fix": [CHANNEL_DESKTOP],
    "mcp_tool": [CHANNEL_MCP],
    "mcp_protocol": [CHANNEL_MCP],
    "knowledge_asset": [CHANNEL_INTELLIGENCE],
    "official_kb": [CHANNEL_INTELLIGENCE],
    "learning_report": [CHANNEL_INTELLIGENCE],
    "retrieval_engine": [CHANNEL_DESKTOP, CHANNEL_MCP],
    "pei_core": [CHANNEL_DESKTOP, CHANNEL_MCP],
    "default_config": [CHANNEL_DESKTOP, CHANNEL_MCP],
    "update_engine": [CHANNEL_DESKTOP, CHANNEL_MCP],
    "security_fix": [CHANNEL_DESKTOP, CHANNEL_MCP],
    "hybrid_swarm": [CHANNEL_DESKTOP, CHANNEL_MCP],
    "swarm_orchestration": [CHANNEL_DESKTOP, CHANNEL_MCP],
}


@dataclass(frozen=True)
class OwnerReleaseApproval:
    approved: bool
    owner_id: str
    approval_reference: str
    approved_channels: List[str]
    reviewed_at_utc: str = ""
    notes: str = ""

    def validate(self, required_channels: Sequence[str]) -> None:
        if not self.approved:
            raise ReleaseApprovalError("PUBLICATION_BLOCKED: owner approval flag is False.")
        if not str(self.owner_id or "").strip():
            raise ReleaseApprovalError("PUBLICATION_BLOCKED: missing owner_id.")
        if not str(self.approval_reference or "").strip():
            raise ReleaseApprovalError("PUBLICATION_BLOCKED: missing explicit approval_reference.")
        missing = sorted(set(required_channels) - set(self.approved_channels or []))
        if missing:
            raise ReleaseApprovalError(
                f"PUBLICATION_BLOCKED: owner approval does not cover affected channels {missing}."
            )


@dataclass
class ReleaseValidationEvidence:
    tests_executed: List[str] = field(default_factory=list)
    tests_passed: bool = False
    security_audit_passed: bool = False
    security_audit_summary: str = ""
    known_limitations: List[str] = field(default_factory=list)

    def validate(self) -> None:
        clean_tests = [str(t or "").strip() for t in (self.tests_executed or []) if str(t or "").strip()]
        if not clean_tests:
            raise ReleaseApprovalError("RELEASE_BLOCKED: no verification tests recorded.")
        if not self.tests_passed:
            raise ReleaseApprovalError("RELEASE_BLOCKED: verification tests did not pass.")
        if not self.security_audit_passed:
            raise ReleaseApprovalError("RELEASE_BLOCKED: security audit status has not passed.")


def classify_affected_channels(
    change_categories: Optional[Sequence[str]] = None,
    changed_paths: Optional[Sequence[str]] = None,
) -> List[str]:
    """Deterministically derive which DevForge distribution channels are affected."""
    channels = set()
    for cat in (change_categories or []):
        for ch in _CHANGE_TYPE_TO_CHANNELS.get(str(cat).strip().lower(), []):
            channels.add(ch)
    shared_desktop_pkgs = (
        "01_source_code/desktop/",
        "01_source_code/connectors/",
        "01_source_code/inference/",
        "01_source_code/dataset_studio/",
        "01_source_code/kaggle_runtime/",
        "01_source_code/training_lifecycle/",
    )
    shared_both_pkgs = (
        "01_source_code/updates/",
        "01_source_code/pei/",
        "01_source_code/ceicle/",
        "01_source_code/research/",
        "01_source_code/swarm/",
    )
    for rel in (changed_paths or []):
        norm = str(rel or "").replace("\\", "/").lower()
        if any(norm.startswith(p) for p in shared_desktop_pkgs) or norm in ("devforge_desktop.py",):
            channels.add(CHANNEL_DESKTOP)
        elif norm.startswith("01_source_code/mcp_server/") or norm in ("devforge_mcp.py", "pyproject.toml"):
            channels.add(CHANNEL_MCP)
        elif any(norm.startswith(p) for p in shared_both_pkgs) or norm == "01_source_code/redactor.py":
            channels.add(CHANNEL_DESKTOP)
            channels.add(CHANNEL_MCP)
        elif norm.startswith("dist/releases/kb-") or "curation" in norm:
            channels.add(CHANNEL_INTELLIGENCE)
    return [ch for ch in ALL_CHANNELS if ch in channels]


def package_signed_desktop_release(
    *,
    source_root: Path,
    out_dir: Path,
    desktop_version: str,
    monotonic_revision: int,
    key_manager: Ed25519KeyManager,
    release_notes: str,
    compatibility: Optional[CompatibilityDependency] = None,
    stability_channel: str = "stable",
    security_critical: bool = False,
    trust_ring: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Build a cleanly allowlisted, signed Desktop release `.zip` + `desktop_manifest.json`
    + `desktop_manifest.json.sig` + `SHA256SUMS.txt` without exposing secrets or personal PEI.
    """
    src = Path(source_root)
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    pub_meta = key_manager.read_public_metadata()
    if not pub_meta or not pub_meta.get("key_id"):
        raise ReleaseApprovalError("Signing key vault must be initialized before packaging Desktop release.")

    safe_ver = validate_single_filename(str(desktop_version))
    bundle_name = validate_single_filename(f"devforge-desktop-{safe_ver}.zip")
    zip_path = (target.resolve() / bundle_name).resolve()
    if zip_path.parent != target.resolve():
        raise ReleaseApprovalError(f"Output path escape rejected for desktop_version={desktop_version!r}")
    compat = compatibility or CompatibilityDependency()

    included_files: List[Path] = []
    # Top-level launcher and root runtime modules imported cleanly by `devforge_desktop.py` / `ceicle`
    for root_name in (
        "devforge_desktop.py",
        "candidate_validator.py",
        "code_validator.py",
        "config.py",
        "dataset_exporter.py",
        "drive_storage.py",
        "schemas.py",
        "security_validator.py",
    ):
        cand_file = src / root_name
        if cand_file.is_file():
            included_files.append(cand_file)

    src_code_dir = src / "01_SOURCE_CODE"
    if src_code_dir.is_dir():
        for pyf in sorted(src_code_dir.glob("*.py")):
            low = pyf.name.lower()
            if low.startswith("test_") or "curriculum" in low or low.startswith("historical_"):
                continue
            included_files.append(pyf)

    for pkg in (
        "desktop",
        "swarm",
        "updates",
        "pei",
        "ceicle",
        "research",
        "connectors",
        "inference",
        "dataset_studio",
        "kaggle_runtime",
        "training_lifecycle",
        "mcp_server",
    ):
        pdir = src_code_dir / pkg
        if pdir.is_dir():
            for pyf in sorted(pdir.rglob("*.py")):
                if "__pycache__" in pyf.parts or "tests" in pyf.parts:
                    continue
                low = pyf.name.lower()
                if "curriculum" in low or low.startswith("historical_"):
                    continue
                included_files.append(pyf)

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in included_files:
            rel = fpath.relative_to(src).as_posix()
            zi = zipfile.ZipInfo(rel, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, fpath.read_bytes())
        meta_zi = zipfile.ZipInfo("desktop_release_metadata.json", date_time=(2026, 1, 1, 0, 0, 0))
        meta_zi.compress_type = zipfile.ZIP_DEFLATED
        zf.writestr(
            meta_zi,
            json.dumps({"desktop_version": desktop_version, "monotonic_revision": monotonic_revision}, indent=2),
        )

    bundle_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest().lower()
    manifest = {
        "manifest_format_version": 1,
        "channel_id": CHANNEL_DESKTOP,
        "release_id": f"desktop_v{desktop_version}_r{monotonic_revision}",
        "desktop_version": str(desktop_version),
        "kb_release_version": str(desktop_version),  # Compatibility field expected by shared verifier
        "monotonic_revision": int(monotonic_revision),
        "stability_channel": str(stability_channel),
        "security_critical": bool(security_critical),
        "created_at_utc": utc_now_iso(),
        "key_id": str(pub_meta["key_id"]),
        "bundle_filename": bundle_name,
        "bundle_sha256": bundle_sha,
        "release_notes": str(release_notes),
        "compatibility": compat.to_dict(),
    }
    sig_b64 = key_manager.sign_manifest(manifest)
    ring = trust_ring if trust_ring is not None else get_embedded_trust_ring()
    ver = verify_manifest_signature(manifest, sig_b64, trust_ring=ring)

    man_path = target / "desktop_manifest.json"
    sig_path = target / "desktop_manifest.json.sig"
    sums_path = target / "SHA256SUMS.txt"
    man_path.write_bytes(json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"))
    sig_path.write_bytes((sig_b64.strip() + "\n").encode("utf-8"))
    man_sha = hashlib.sha256(man_path.read_bytes()).hexdigest()
    sig_sha = hashlib.sha256(sig_path.read_bytes()).hexdigest()
    sums_path.write_bytes(
        f"{bundle_sha}  {bundle_name}\n{man_sha}  desktop_manifest.json\n{sig_sha}  desktop_manifest.json.sig\n".encode("utf-8")
    )
    return {
        "out_dir": str(target),
        "bundle_path": str(zip_path),
        "bundle_sha256": bundle_sha,
        "manifest_path": str(man_path),
        "signature_path": str(sig_path),
        "sha256sums_path": str(sums_path),
        "manifest": manifest,
        "signature_verified": ver.verified,
        "file_count": len(included_files),
    }


def prepare_unified_release_packet(
    *,
    version: str,
    affected_channels: Sequence[str],
    change_summary: str,
    release_notes: str,
    validation: ReleaseValidationEvidence,
    compatibility: Optional[CompatibilityDependency] = None,
    artifacts: Optional[Dict[str, Dict[str, Any]]] = None,
    out_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Build the mandatory pre-publication review packet for owner inspection.
    Fails closed if tests or security audit have not passed.
    """
    channels = list(dict.fromkeys(str(c) for c in affected_channels if c in ALL_CHANNELS))
    if not channels:
        raise ReleaseApprovalError("At least one valid affected channel must be specified.")
    validation.validate()
    compat = compatibility or CompatibilityDependency()
    packet = {
        "schema_version": 1,
        "status": "READY_FOR_OWNER_APPROVAL",
        "version": str(version),
        "affected_channels": channels,
        "change_summary": str(change_summary),
        "release_notes": str(release_notes),
        "compatibility": compat.to_dict(),
        "artifacts": dict(artifacts or {}),
        "tests_executed": list(validation.tests_executed),
        "tests_passed": bool(validation.tests_passed),
        "security_audit_passed": bool(validation.security_audit_passed),
        "security_audit_summary": str(validation.security_audit_summary),
        "known_limitations": list(validation.known_limitations),
        "prepared_at_utc": utc_now_iso(),
        "publication_authorized": False,
    }
    if out_dir is not None:
        out_p = Path(out_dir)
        out_p.mkdir(parents=True, exist_ok=True)
        (out_p / "RELEASE_REVIEW_PACKET.json").write_bytes(
            json.dumps(packet, indent=2, sort_keys=True).encode("utf-8")
        )
        (out_p / "release_compatibility.json").write_bytes(
            json.dumps(compat.to_dict(), indent=2, sort_keys=True).encode("utf-8")
        )
    return packet


def authorize_unified_publication(
    *,
    release_packet: Dict[str, Any],
    approval: Optional[OwnerReleaseApproval],
) -> Dict[str, Any]:
    """
    Strict fail-closed gate before any public GitHub/PyPI publication may proceed.
    """
    if approval is None:
        raise ReleaseApprovalError("PUBLICATION_BLOCKED: explicit OwnerReleaseApproval is required.")
    if release_packet.get("status") != "READY_FOR_OWNER_APPROVAL":
        raise ReleaseApprovalError("PUBLICATION_BLOCKED: release packet is not in READY_FOR_OWNER_APPROVAL state.")
    if not release_packet.get("tests_passed") or not release_packet.get("security_audit_passed"):
        raise ReleaseApprovalError("PUBLICATION_BLOCKED: tests and security audit must both pass prior to approval.")
    channels = list(release_packet.get("affected_channels") or [])
    approval.validate(channels)
    return {
        "publication_authorized": True,
        "version": release_packet["version"],
        "approved_channels": list(channels),
        "owner_id": approval.owner_id,
        "approval_reference": approval.approval_reference,
        "authorized_at_utc": utc_now_iso(),
        "notes": approval.notes,
    }
