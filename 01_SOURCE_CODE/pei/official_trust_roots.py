"""
DEVFORGE MCP-06 Track I (T1-2) — Pinned Ed25519 Trust Roots, Rotation & Revocation

Maintains the embedded public-key trust ring for verifying Official Layer-A
DevForge knowledge bundles (`manifest.json` + `.sig`). Private keys are NEVER
stored or referenced here.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


VALID_KEY_STATUSES = frozenset({"active", "grace", "revoked"})


class TrustRootError(Exception):
    """Base error for trust-root and cryptographic verification failures."""


class UntrustedSigningKeyError(TrustRootError):
    """Raised when a manifest references an unknown or malformed key_id."""


class RevokedSigningKeyError(TrustRootError):
    """Raised when a manifest was signed by a revoked signing key."""


class CompromisedRevisionError(TrustRootError):
    """Raised when a revision falls below min_safe_monotonic_revision."""


class InvalidManifestSignatureError(TrustRootError):
    """Raised when canonical manifest Ed25519 signature verification fails."""


def canonical_manifest_bytes(manifest: Dict[str, Any]) -> bytes:
    """Return canonical UTF-8 sorted-keys JSON bytes used for signing and verifying."""
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object dictionary.")
    return json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


@dataclass(frozen=True)
class TrustRootEntry:
    """Pinned Ed25519 public key entry with rotation and revocation metadata."""

    key_id: str
    ed25519_public_key_b64: str
    status: str = "active"
    valid_from_utc: str = ""
    revoked_at_utc: str = ""
    min_safe_monotonic_revision: int = 0
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.key_id or not isinstance(self.key_id, str):
            raise ValueError("key_id must be a non-empty string.")
        if self.status not in VALID_KEY_STATUSES:
            raise ValueError(f"Unsupported key status {self.status!r}; expected {sorted(VALID_KEY_STATUSES)}.")
        raw = base64.b64decode(self.ed25519_public_key_b64.encode("ascii"), validate=True)
        if len(raw) != 32:
            raise ValueError("Ed25519 public key must decode to exactly 32 raw bytes.")

    def raw_public_bytes(self) -> bytes:
        return base64.b64decode(self.ed25519_public_key_b64.encode("ascii"), validate=True)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


# Embedded public-key pins registered by OWNER_ADMIN.
# Strictly public identity metadata only (never private keys).
EMBEDDED_TRUST_ROOTS: Dict[str, TrustRootEntry] = {
    "devforge-official-ed25519-2026-12": TrustRootEntry(
        key_id="devforge-official-ed25519-2026-12",
        ed25519_public_key_b64="W36ctzWgiqa2IytcHZ1Jd3XfJqvSuOnzhaLtbuZv4zk=",
        status="active",
        valid_from_utc="2026-12-26T14:58:17.510379+00:00",
        min_safe_monotonic_revision=0,
        notes="Owner primary signing key",
    ),
}


class TrustRootRing:
    """Resolves pinned public keys, enforces active/grace/revoked rules, and supports rotation."""

    def __init__(self, entries: Optional[Iterable[TrustRootEntry]] = None) -> None:
        source = EMBEDDED_TRUST_ROOTS.values() if entries is None else entries
        self._entries: Dict[str, TrustRootEntry] = {}
        for entry in source:
            self.register(entry)

    def register(self, entry: TrustRootEntry) -> None:
        self._entries[entry.key_id] = entry

    def get(self, key_id: str) -> Optional[TrustRootEntry]:
        return self._entries.get(key_id)

    def list_entries(self) -> List[TrustRootEntry]:
        return list(self._entries.values())

    def check_key_allowed(self, key_id: str, monotonic_revision: Optional[int] = None) -> TrustRootEntry:
        entry = self._entries.get(key_id)
        if entry is None:
            raise UntrustedSigningKeyError(
                f"Signing key_id {key_id!r} is not pinned in DevForge trust roots."
            )
        if entry.status == "revoked":
            raise RevokedSigningKeyError(
                f"Signing key_id {key_id!r} is REVOKED (revoked_at={entry.revoked_at_utc or 'unspecified'})."
            )
        if entry.status not in ("active", "grace"):
            raise UntrustedSigningKeyError(f"Unsupported key state {entry.status!r} for {key_id!r}.")
        if monotonic_revision is not None and int(monotonic_revision) < int(entry.min_safe_monotonic_revision):
            raise CompromisedRevisionError(
                f"Manifest monotonic_revision={monotonic_revision} is below safe threshold "
                f"{entry.min_safe_monotonic_revision} for key_id {key_id!r}."
            )
        return entry


@dataclass(frozen=True)
class TrustVerificationResult:
    """Structured result returned after verifying a signed Official manifest."""

    verified: bool
    key_id: str
    key_status: str
    kb_release_version: str
    monotonic_revision: Optional[int]
    manifest_sha256: str


def verify_manifest_signature(
    manifest: Dict[str, Any],
    signature_b64: str,
    *,
    trust_ring: Optional[TrustRootRing] = None,
) -> TrustVerificationResult:
    """Verify a manifest dict and Base64 Ed25519 signature against pinned trust roots."""
    if not isinstance(manifest, dict):
        raise InvalidManifestSignatureError("Manifest payload must be a JSON object.")
    key_id = str(manifest.get("key_id") or "").strip()
    if not key_id:
        raise InvalidManifestSignatureError("Manifest missing required 'key_id'.")
    mono_raw = manifest.get("monotonic_revision")
    monotonic_rev: Optional[int] = int(mono_raw) if mono_raw is not None else None

    ring = trust_ring if trust_ring is not None else get_embedded_trust_ring()
    entry = ring.check_key_allowed(key_id, monotonic_revision=monotonic_rev)

    try:
        sig_bytes = base64.b64decode(str(signature_b64).strip().encode("ascii"), validate=True)
    except Exception as exc:
        raise InvalidManifestSignatureError("Malformed Base64 signature.") from exc
    if len(sig_bytes) != 64:
        raise InvalidManifestSignatureError("Ed25519 signature must decode to 64 bytes.")

    payload = canonical_manifest_bytes(manifest)
    try:
        Ed25519PublicKey.from_public_bytes(entry.raw_public_bytes()).verify(sig_bytes, payload)
    except TrustRootError:
        raise
    except Exception as exc:
        raise InvalidManifestSignatureError(
            f"Ed25519 verification failed for key_id {key_id!r}."
        ) from exc

    return TrustVerificationResult(
        verified=True,
        key_id=key_id,
        key_status=entry.status,
        kb_release_version=str(manifest.get("kb_release_version") or ""),
        monotonic_revision=monotonic_rev,
        manifest_sha256=hashlib.sha256(payload).hexdigest(),
    )


def get_embedded_trust_ring() -> TrustRootRing:
    """Return a TrustRootRing initialized from DevForge's embedded public-key pins."""
    return TrustRootRing(EMBEDDED_TRUST_ROOTS.values())
