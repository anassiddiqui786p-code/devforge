"""
DEVFORGE Unified Update System — Cryptographic Trust Boundary (Stage 30B FND-28-01).

Replaces spoofable cached JSON booleans (`verified`, `attestation_verified`, `owner_approved`)
with live cryptographic verification at planning and execution time:
  1. Ed25519 Signed Owner Approvals bound to channel, package, version, 64-hex SHA-256,
     release_id, unique replay-protected nonce, and UTC expiry.
  2. Live Ed25519 manifest signature re-verification for Desktop & Official Knowledge releases.
  3. Fail-closed PyPI PEP 740 / Sigstore provenance verification requiring real installed
     `sigstore` + `pypi-attestations` (or an explicit cryptographic verifier callable in tests)
     and rejecting label-only or cached-boolean metadata.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib.util
import os
import re
import secrets
from typing import Any, Callable, Dict, Iterable, Optional, Sequence, Tuple

from pei.official_signing import Ed25519KeyManager
from pei.official_trust_roots import (
    TrustRootError,
    TrustRootRing,
    get_embedded_trust_ring,
    verify_manifest_signature,
)

from .models import (
    CHANNEL_DESKTOP,
    CHANNEL_INTELLIGENCE,
    CHANNEL_MCP,
    ChannelUpdateRecord,
    utc_now_iso,
)

OWNER_APPROVAL_SCHEMA = "devforge.owner_update_approval.v1"
OFFICIAL_PYPI_PACKAGE = "devforge-mcp"
OFFICIAL_GITHUB_REPOSITORY = "anassiddiqui786p-code/devforge"
OFFICIAL_PYPI_WORKFLOWS = ("publish-pypi.yml", ".github/workflows/publish-pypi.yml")

CHANNEL_DEFAULT_PACKAGES: Dict[str, str] = {
    CHANNEL_DESKTOP: "devforge-desktop",
    CHANNEL_MCP: OFFICIAL_PYPI_PACKAGE,
    CHANNEL_INTELLIGENCE: "devforge-official-kb",
}

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class UpdateTrustError(RuntimeError):
    """Raised when cryptographic update trust or owner-approval verification fails closed."""


def is_valid_sha256_hex(value: Any) -> bool:
    return bool(isinstance(value, str) and _SHA256_RE.match(value.strip().lower()))


def _parse_iso_utc(raw: Any, *, field_name: str) -> datetime:
    text = str(raw or "").strip()
    if not text:
        raise UpdateTrustError(f"Missing required UTC timestamp field {field_name!r}.")
    norm = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        dt = datetime.fromisoformat(norm)
    except ValueError as exc:
        raise UpdateTrustError(f"Invalid ISO-8601 timestamp in {field_name!r}: {text!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_pep740_runtime_capabilities() -> Dict[str, Any]:
    """Report real local availability of PEP 740 / Sigstore verification dependencies."""
    sigstore_spec = importlib.util.find_spec("sigstore")
    pypi_att_spec = importlib.util.find_spec("pypi_attestations")
    crypto_spec = importlib.util.find_spec("cryptography")
    sigstore_ok = sigstore_spec is not None
    pypi_att_ok = pypi_att_spec is not None
    return {
        "sigstore_installed": sigstore_ok,
        "pypi_attestations_installed": pypi_att_ok,
        "cryptography_installed": crypto_spec is not None,
        "pep740_builtin_ready": bool(sigstore_ok and pypi_att_ok),
    }


def create_signed_owner_approval(
    *,
    channel_id: str,
    target_version: str,
    artifact_sha256: str,
    key_manager: Ed25519KeyManager,
    package_name: Optional[str] = None,
    release_id: Optional[str] = None,
    key_id: Optional[str] = None,
    nonce: Optional[str] = None,
    issued_at_utc: Optional[str] = None,
    expires_in_seconds: int = 86400,
    expires_at_utc: Optional[str] = None,
    owner_notes: str = "",
) -> Dict[str, Any]:
    """
    Create a non-transferable, Ed25519-signed Owner Approval payload bound to
    channel, package, exact version, 64-hex SHA-256 digest, release ID, nonce, and UTC expiry.
    """
    ch = str(channel_id or "").strip()
    if ch not in CHANNEL_DEFAULT_PACKAGES:
        raise UpdateTrustError(f"Unsupported update channel for owner approval: {ch!r}")
    ver = str(target_version or "").strip()
    if not ver:
        raise UpdateTrustError("Owner approval requires a non-empty target_version.")
    sha_norm = str(artifact_sha256 or "").strip().lower()
    if not is_valid_sha256_hex(sha_norm):
        raise UpdateTrustError("Owner approval requires a valid 64-hex artifact_sha256.")

    pkg = str(package_name or CHANNEL_DEFAULT_PACKAGES[ch]).strip()
    rel = str(release_id or f"{pkg}-{ver}").strip()
    if not rel:
        raise UpdateTrustError("Owner approval requires a non-empty release_id.")
    nonce_val = str(nonce or f"own_{secrets.token_hex(12)}").strip()
    if len(nonce_val) < 12:
        raise UpdateTrustError("Owner approval nonce must be at least 12 characters.")

    issued_dt = _parse_iso_utc(issued_at_utc or utc_now_iso(), field_name="issued_at_utc")
    if expires_at_utc:
        exp_dt = _parse_iso_utc(expires_at_utc, field_name="expires_at_utc")
    else:
        ttl = max(60, int(expires_in_seconds))
        exp_dt = issued_dt + timedelta(seconds=ttl)
    if exp_dt <= issued_dt:
        raise UpdateTrustError("Owner approval expires_at_utc must be strictly after issued_at_utc.")

    pub_meta = key_manager.read_public_metadata() or {}
    resolved_key_id = str(key_id or pub_meta.get("key_id") or "").strip()
    if not resolved_key_id:
        raise UpdateTrustError("Ed25519KeyManager has no active signing key_id.")

    payload: Dict[str, Any] = {
        "approval_schema": OWNER_APPROVAL_SCHEMA,
        "channel_id": ch,
        "package_name": pkg,
        "target_version": ver,
        "artifact_sha256": sha_norm,
        "release_id": rel,
        "nonce": nonce_val,
        "issued_at_utc": issued_dt.isoformat().replace("+00:00", "Z"),
        "expires_at_utc": exp_dt.isoformat().replace("+00:00", "Z"),
        "key_id": resolved_key_id,
    }
    if owner_notes:
        payload["owner_notes"] = str(owner_notes)

    sig_b64 = key_manager.sign_manifest(payload)
    return {
        "approval": payload,
        "signature_b64": sig_b64,
    }


def verify_signed_owner_approval(
    signed_approval: Any,
    *,
    expected_channel_id: str,
    expected_version: str,
    expected_sha256: str,
    expected_package_name: Optional[str] = None,
    expected_release_id: Optional[str] = None,
    trust_ring: Optional[TrustRootRing] = None,
    now_utc: Optional[datetime] = None,
    consumed_nonces: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """
    Verify an Ed25519-signed Owner Approval strictly against trusted pinned keys,
    target binding fields, expiry, and consumed replay nonces. Fails closed on any mismatch.
    """
    if not isinstance(signed_approval, dict):
        raise UpdateTrustError("Signed owner approval must be a JSON object.")
    payload = signed_approval.get("approval")
    sig_b64 = signed_approval.get("signature_b64")
    if not isinstance(payload, dict) or not isinstance(sig_b64, str) or not sig_b64.strip():
        raise UpdateTrustError("Signed owner approval missing 'approval' object or 'signature_b64'.")

    if str(payload.get("approval_schema") or "") != OWNER_APPROVAL_SCHEMA:
        raise UpdateTrustError(f"Unsupported owner approval schema: {payload.get('approval_schema')!r}")

    ch = str(payload.get("channel_id") or "").strip()
    if ch != expected_channel_id:
        raise UpdateTrustError(f"Owner approval channel mismatch: expected {expected_channel_id!r}, got {ch!r}")

    exp_pkg = str(expected_package_name or CHANNEL_DEFAULT_PACKAGES.get(expected_channel_id, "")).strip()
    got_pkg = str(payload.get("package_name") or "").strip()
    if exp_pkg and got_pkg != exp_pkg:
        raise UpdateTrustError(f"Owner approval package mismatch: expected {exp_pkg!r}, got {got_pkg!r}")

    got_ver = str(payload.get("target_version") or "").strip()
    if not expected_version or got_ver != str(expected_version).strip():
        raise UpdateTrustError(
            f"Owner approval version mismatch: expected {expected_version!r}, got {got_ver!r}"
        )

    exp_sha = str(expected_sha256 or "").strip().lower()
    got_sha = str(payload.get("artifact_sha256") or "").strip().lower()
    if not is_valid_sha256_hex(exp_sha) or not is_valid_sha256_hex(got_sha) or got_sha != exp_sha:
        raise UpdateTrustError("Owner approval artifact_sha256 missing, invalid, or mismatched.")

    got_rel = str(payload.get("release_id") or "").strip()
    if not got_rel or (expected_release_id and got_rel != str(expected_release_id).strip()):
        raise UpdateTrustError(
            f"Owner approval release_id mismatch: expected {expected_release_id!r}, got {got_rel!r}"
        )

    nonce_val = str(payload.get("nonce") or "").strip()
    if len(nonce_val) < 12:
        raise UpdateTrustError("Owner approval nonce is missing or shorter than 12 characters.")
    if consumed_nonces is not None and nonce_val in set(consumed_nonces):
        raise UpdateTrustError(f"REPLAY_BLOCKED: Owner approval nonce {nonce_val!r} already consumed.")

    issued_dt = _parse_iso_utc(payload.get("issued_at_utc"), field_name="issued_at_utc")
    exp_dt = _parse_iso_utc(payload.get("expires_at_utc"), field_name="expires_at_utc")
    now_dt = (now_utc or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if exp_dt <= issued_dt:
        raise UpdateTrustError("Owner approval expires_at_utc must be after issued_at_utc.")
    if exp_dt <= now_dt:
        raise UpdateTrustError(f"APPROVAL_EXPIRED: Owner approval expired at {payload.get('expires_at_utc')}.")
    if issued_dt > now_dt + timedelta(seconds=300):
        raise UpdateTrustError("Owner approval issued_at_utc is unreasonably far in the future.")

    ring = trust_ring if trust_ring is not None else get_embedded_trust_ring()
    try:
        verified_root = verify_manifest_signature(payload, sig_b64.strip(), trust_ring=ring)
    except TrustRootError as exc:
        raise UpdateTrustError(f"UNTRUSTED_OWNER_APPROVAL: {exc}") from exc

    return {
        "verified": True,
        "auth_method": "signed_owner_approval",
        "key_id": verified_root.key_id,
        "nonce": nonce_val,
        "channel_id": ch,
        "package_name": got_pkg,
        "target_version": got_ver,
        "artifact_sha256": got_sha,
        "release_id": got_rel,
        "expires_at_utc": payload.get("expires_at_utc"),
    }


def _has_cryptographic_bundle_structure(bundle: Any) -> bool:
    if isinstance(bundle, (bytes, bytearray)) and len(bundle) >= 64:
        return True
    if not isinstance(bundle, dict):
        return False
    if isinstance(bundle.get("attestation_bundles"), list) and bundle["attestation_bundles"]:
        return True
    if isinstance(bundle.get("verification_material"), dict) and (
        isinstance(bundle.get("dsseEnvelope"), dict) or isinstance(bundle.get("messageSignature"), dict)
    ):
        return True
    return False


def verify_pypi_pep740_attestation(
    *,
    package_name: str,
    version: str,
    artifact_sha256: str,
    artifact_filename: str = "",
    provenance_bundle: Any = None,
    expected_repository: str = OFFICIAL_GITHUB_REPOSITORY,
    expected_workflows: Sequence[str] = OFFICIAL_PYPI_WORKFLOWS,
    verifier_fn: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Verify PyPI PEP 740 / Sigstore provenance cryptographically.
    Fails closed when `sigstore` / `pypi-attestations` are unavailable or when only raw JSON flags
    without cryptographic proof are supplied.
    """
    pkg = str(package_name or "").strip()
    ver = str(version or "").strip()
    sha_norm = str(artifact_sha256 or "").strip().lower()
    if pkg != OFFICIAL_PYPI_PACKAGE:
        raise UpdateTrustError(f"PEP740_UNEXPECTED_PACKAGE: {pkg!r} != {OFFICIAL_PYPI_PACKAGE!r}")
    if not ver:
        raise UpdateTrustError("PEP740_MISSING_VERSION: version is required.")
    if not is_valid_sha256_hex(sha_norm):
        raise UpdateTrustError("PEP740_INVALID_SHA256: valid 64-hex artifact digest is required.")
    if not _has_cryptographic_bundle_structure(provenance_bundle):
        raise UpdateTrustError(
            "PEP740_MISSING_CRYPTOGRAPHIC_PROOF: Provenance payload lacks real PEP 740/Sigstore bundle structure."
        )

    if verifier_fn is not None:
        raw_res = dict(
            verifier_fn(
                package_name=pkg,
                version=ver,
                artifact_filename=artifact_filename,
                artifact_sha256=sha_norm,
                provenance_bundle=provenance_bundle,
                expected_repository=expected_repository,
                expected_workflows=tuple(expected_workflows),
            )
            or {}
        )
        if raw_res.get("attestation_verified") is not True or raw_res.get("cryptographic_proof_verified") is not True:
            raise UpdateTrustError("PEP740_VERIFICATION_FAILED: Cryptographic attestation proof did not verify.")
        got_sha = str(raw_res.get("sha256") or "").strip().lower()
        got_pkg = str(raw_res.get("package") or "").strip()
        got_ver = str(raw_res.get("version") or "").strip()
        got_repo = str(raw_res.get("repository") or "").strip()
        got_wf = str(raw_res.get("workflow") or "").strip()
        if (
            got_pkg != pkg
            or got_ver != ver
            or got_sha != sha_norm
            or got_repo != expected_repository
            or got_wf not in set(expected_workflows)
        ):
            raise UpdateTrustError("PEP740_CLAIM_MISMATCH: Attestation claims do not match expected repo/workflow/package/digest.")
        return {
            "verified": True,
            "auth_method": "pypi_pep740_sigstore",
            "package": got_pkg,
            "version": got_ver,
            "sha256": got_sha,
            "repository": got_repo,
            "workflow": got_wf,
        }

    caps = get_pep740_runtime_capabilities()
    if not caps["pep740_builtin_ready"]:
        raise UpdateTrustError(
            "MISSING_VERIFICATION_DEPENDENCY: Built-in PyPI PEP 740 / Sigstore verification requires "
            "'sigstore' and 'pypi-attestations' (not installed). Supply a valid Ed25519 signed Owner Approval "
            "or install verified PEP 740 verification dependencies."
        )

    # Real runtime verification path when both `pypi-attestations` and `sigstore` are installed.
    try:
        from pypi_attestations import Distribution, Provenance  # type: ignore

        prov = (
            Provenance.model_validate_json(provenance_bundle)
            if isinstance(provenance_bundle, (bytes, bytearray))
            else Provenance.model_validate(provenance_bundle)
        )
        dist = Distribution(
            name=artifact_filename or f"{pkg.replace('-', '_')}-{ver}-py3-none-any.whl",
            digest=sha_norm,
        )
        verified = False
        matched_publisher: Dict[str, Any] = {}
        for bundle in getattr(prov, "attestation_bundles", []):
            pub = getattr(bundle, "publisher", None)
            repo = str(getattr(pub, "repository", "") or "")
            wf = str(getattr(pub, "workflow", "") or "")
            if repo != expected_repository or wf not in set(expected_workflows):
                continue
            for att in getattr(bundle, "attestations", []):
                att.verify(pub, dist)
                verified = True
                matched_publisher = {"repository": repo, "workflow": wf}
                break
            if verified:
                break
        if not verified:
            raise UpdateTrustError("PEP740_PUBLISHER_OR_SIGNATURE_INVALID: No valid attestation matched official publisher.")
        return {
            "verified": True,
            "auth_method": "pypi_pep740_sigstore",
            "package": pkg,
            "version": ver,
            "sha256": sha_norm,
            **matched_publisher,
        }
    except UpdateTrustError:
        raise
    except Exception as exc:
        raise UpdateTrustError(f"PEP740_VERIFICATION_FAILED: {exc}") from exc


def verify_ed25519_release_manifest(
    manifest: Any,
    signature_b64: Any,
    *,
    expected_channel_id: str,
    expected_version: str,
    expected_sha256: str,
    trust_ring: Optional[TrustRootRing] = None,
) -> Dict[str, Any]:
    """Cryptographically re-verify a Desktop or Official Knowledge Ed25519 manifest."""
    if not isinstance(manifest, dict) or not isinstance(signature_b64, str) or not signature_b64.strip():
        raise UpdateTrustError("Release metadata lacks verifiable Ed25519 'manifest' and 'signature_b64'.")
    ring = trust_ring if trust_ring is not None else get_embedded_trust_ring()
    try:
        entry = verify_manifest_signature(manifest, signature_b64.strip(), trust_ring=ring)
    except TrustRootError as exc:
        raise UpdateTrustError(f"UNTRUSTED_RELEASE_SIGNATURE: {exc}") from exc

    exp_sha = str(expected_sha256 or "").strip().lower()
    if expected_channel_id == CHANNEL_DESKTOP:
        man_ch = str(manifest.get("channel_id") or "")
        man_ver = str(manifest.get("desktop_version") or "").strip()
        man_sha = str(manifest.get("bundle_sha256") or "").strip().lower()
        if man_ch != CHANNEL_DESKTOP or man_ver != str(expected_version).strip() or not is_valid_sha256_hex(man_sha) or man_sha != exp_sha:
            raise UpdateTrustError("Desktop release manifest fields do not match update record.")
    elif expected_channel_id == CHANNEL_INTELLIGENCE:
        man_ver = str(manifest.get("kb_release_version") or "").strip()
        man_sha = str(manifest.get("sqlite_sha256") or manifest.get("bundle_sha256") or "").strip().lower()
        if man_ver != str(expected_version).strip():
            raise UpdateTrustError("Official Knowledge manifest version does not match update record.")
        # Accept either uncompressed sqlite_sha256 or gz bundle_sha256 if bound in manifest, requiring 64-hex
        if exp_sha and is_valid_sha256_hex(exp_sha):
            bundle_gz = str(manifest.get("bundle_sha256") or "").strip().lower()
            if exp_sha not in {man_sha, bundle_gz}:
                raise UpdateTrustError("Official Knowledge manifest digest does not match update record.")
    else:
        raise UpdateTrustError(f"Unsupported manifest channel {expected_channel_id!r}.")

    return {
        "verified": True,
        "auth_method": "ed25519_release_manifest",
        "key_id": entry.key_id,
    }


def verify_channel_release_trust(
    rec: ChannelUpdateRecord,
    *,
    trust_ring: Optional[TrustRootRing] = None,
    signed_approval: Optional[Dict[str, Any]] = None,
    consumed_nonces: Optional[Iterable[str]] = None,
    pep740_verifier: Optional[Callable[..., Dict[str, Any]]] = None,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Live, zero-cached-boolean trust verification for any ChannelUpdateRecord.
    Completely ignores raw cached booleans (`verified`, `attestation_verified`, `owner_approved`).
    """
    if (
        not isinstance(rec.extra, dict)
        or not isinstance(rec.signature_info, dict)
        or rec.extra.get("_malformed")
        or rec.signature_info.get("_malformed")
    ):
        raise UpdateTrustError(f"{rec.channel_id}: malformed update authorization metadata rejected fail-closed.")

    sig = rec.signature_info
    extra = rec.extra
    if bool(sig.get("rejected")) or bool(sig.get("untrusted")) or extra.get("owner_approved") is False:
        raise UpdateTrustError(f"{rec.channel_id}: release explicitly marked untrusted or owner-rejected.")

    # 1. Explicit Ed25519-signed Owner Approval (passed to coordinator OR attached safely in record.extra)
    candidate_approval = signed_approval if signed_approval is not None else extra.get("signed_owner_approval")
    if candidate_approval is not None:
        return verify_signed_owner_approval(
            candidate_approval,
            expected_channel_id=rec.channel_id,
            expected_version=rec.available_version or rec.installed_version,
            expected_sha256=rec.artifact_sha256,
            expected_release_id=rec.release_id or None,
            trust_ring=trust_ring,
            now_utc=now_utc,
            consumed_nonces=consumed_nonces,
        )

    # 2. Live Ed25519 Release Manifest Signature (Desktop / Official Intelligence)
    if rec.channel_id in {CHANNEL_DESKTOP, CHANNEL_INTELLIGENCE}:
        manifest = sig.get("manifest")
        sig_b64 = sig.get("signature_b64")
        if manifest is not None and sig_b64 is not None:
            return verify_ed25519_release_manifest(
                manifest,
                sig_b64,
                expected_channel_id=rec.channel_id,
                expected_version=rec.available_version or rec.installed_version,
                expected_sha256=rec.artifact_sha256,
                trust_ring=trust_ring,
            )
        raise UpdateTrustError(
            f"{rec.channel_id}: cached signature booleans are not accepted; verifiable Ed25519 manifest+signature or signed owner approval required."
        )

    # 3. PyPI PEP 740 / Sigstore Cryptographic Verification (MCP channel)
    if rec.channel_id == CHANNEL_MCP:
        prov_bundle = sig.get("provenance_bundle")
        return verify_pypi_pep740_attestation(
            package_name=str(sig.get("package") or OFFICIAL_PYPI_PACKAGE),
            version=str(rec.available_version or rec.installed_version or ""),
            artifact_sha256=rec.artifact_sha256,
            artifact_filename=str(extra.get("bundle_filename") or ""),
            provenance_bundle=prov_bundle,
            verifier_fn=pep740_verifier,
        )

    raise UpdateTrustError(f"Unsupported update channel {rec.channel_id!r}.")
