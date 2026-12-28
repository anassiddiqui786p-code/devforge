"""
DEVFORGE MCP-06 Track I (T1-2) — Ed25519 Signing, DPAPI Vault, Recovery & Trust-Root Tests
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import sys
import pytest

ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "01_SOURCE_CODE"
for _p in (str(ROOT_DIR), str(SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import devforge_mcp_admin  # noqa: E402
from pei.official_signing import (  # noqa: E402
    Ed25519KeyManager,
    RecoveryBackupError,
    verify_manifest_signature,
)
from pei.official_trust_roots import (  # noqa: E402
    CompromisedRevisionError,
    InvalidManifestSignatureError,
    RevokedSigningKeyError,
    TrustRootEntry,
    TrustRootRing,
    UntrustedSigningKeyError,
)


def _sample_manifest(key_id: str, rev: int = 1) -> dict:
    return {
        "manifest_format_version": 1,
        "kb_release_version": f"1.0.{rev}",
        "monotonic_revision": rev,
        "key_id": key_id,
        "bundle_sha256": "a" * 64,
    }


def test_ed25519_dpapi_signing_and_tamper_rejection(tmp_path: Path) -> None:
    vault_path = tmp_path / "admin" / "signing_key_vault.json"
    mgr = Ed25519KeyManager(vault_path=vault_path)
    assert mgr.persistence_supported is True

    reg = mgr.init_signing_key("devforge-test-key-v1", notes="Track I unit test")
    assert reg.key_id == "devforge-test-key-v1"
    assert vault_path.is_file()

    # Vault on disk must never contain plaintext private key DER headers or plaintext PKCS8 blob
    raw_vault_text = vault_path.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" not in raw_vault_text
    assert "pkcs8_der_b64" not in raw_vault_text
    meta = mgr.read_public_metadata()
    assert meta is not None and meta["has_encrypted_key"] is True
    assert meta["ed25519_public_key_b64"] == reg.ed25519_public_key_b64

    ring = TrustRootRing(
        [
            TrustRootEntry(
                key_id=reg.key_id,
                ed25519_public_key_b64=reg.ed25519_public_key_b64,
                status="active",
            )
        ]
    )

    manifest = _sample_manifest(reg.key_id, rev=3)
    sig_b64 = mgr.sign_manifest(manifest)

    res = verify_manifest_signature(manifest, sig_b64, trust_ring=ring)
    assert res.verified is True
    assert res.key_id == reg.key_id
    assert res.monotonic_revision == 3

    # 1-byte tamper in manifest -> fail closed
    tampered_manifest = dict(manifest)
    tampered_manifest["bundle_sha256"] = "b" + ("a" * 63)
    with pytest.raises(InvalidManifestSignatureError):
        verify_manifest_signature(tampered_manifest, sig_b64, trust_ring=ring)

    # 1-byte tamper in signature -> fail closed
    sig_raw = bytearray(base64.b64decode(sig_b64))
    sig_raw[0] ^= 0x01
    with pytest.raises(InvalidManifestSignatureError):
        verify_manifest_signature(manifest, base64.b64encode(bytes(sig_raw)).decode("ascii"), trust_ring=ring)

    # Unknown key_id -> rejected
    unknown_manifest = _sample_manifest("unpinned-key", rev=3)
    with pytest.raises(UntrustedSigningKeyError):
        verify_manifest_signature(unknown_manifest, sig_b64, trust_ring=ring)


def test_key_rotation_grace_revocation_and_compromise_floor(tmp_path: Path) -> None:
    m1 = Ed25519KeyManager(vault_path=tmp_path / "k1.json")
    m2 = Ed25519KeyManager(vault_path=tmp_path / "k2.json")
    r1 = m1.init_signing_key("key-v1")
    r2 = m2.init_signing_key("key-v2")

    man_v1 = _sample_manifest("key-v1", rev=5)
    sig_v1 = m1.sign_manifest(man_v1)
    man_v2 = _sample_manifest("key-v2", rev=6)
    sig_v2 = m2.sign_manifest(man_v2)

    # Overlap rotation: key-v1 in grace, key-v2 active -> both verify cleanly
    ring_grace = TrustRootRing(
        [
            TrustRootEntry(key_id="key-v1", ed25519_public_key_b64=r1.ed25519_public_key_b64, status="grace"),
            TrustRootEntry(key_id="key-v2", ed25519_public_key_b64=r2.ed25519_public_key_b64, status="active"),
        ]
    )
    assert verify_manifest_signature(man_v1, sig_v1, trust_ring=ring_grace).key_status == "grace"
    assert verify_manifest_signature(man_v2, sig_v2, trust_ring=ring_grace).key_status == "active"

    # Compromise / post-grace revocation of key-v1 + safe revision floor on key-v2
    ring_revoked = TrustRootRing(
        [
            TrustRootEntry(
                key_id="key-v1",
                ed25519_public_key_b64=r1.ed25519_public_key_b64,
                status="revoked",
                revoked_at_utc="2026-12-26T15:00:00Z",
            ),
            TrustRootEntry(
                key_id="key-v2",
                ed25519_public_key_b64=r2.ed25519_public_key_b64,
                status="active",
                min_safe_monotonic_revision=6,
            ),
        ]
    )
    with pytest.raises(RevokedSigningKeyError):
        verify_manifest_signature(man_v1, sig_v1, trust_ring=ring_revoked)

    assert verify_manifest_signature(man_v2, sig_v2, trust_ring=ring_revoked).verified is True

    man_v2_old = _sample_manifest("key-v2", rev=4)
    sig_v2_old = m2.sign_manifest(man_v2_old)
    with pytest.raises(CompromisedRevisionError):
        verify_manifest_signature(man_v2_old, sig_v2_old, trust_ring=ring_revoked)


def test_offline_recovery_backup_wrong_passphrase_and_cli_roundtrip(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    vault_a = tmp_path / "vault_a.json"
    vault_b = tmp_path / "vault_b.json"
    backup_file = tmp_path / "usb_offline" / "devforge_recovery.enc.json"
    pw = "CorrectHorse!Battery2026"

    # Exercise CLI init -> backup -> verify -> restore -> show-trust-roots without leaking secrets
    assert devforge_mcp_admin.main(
        ["--vault-path", str(vault_a), "init-signing-key", "--key-id", "owner-key-2026"]
    ) == 0
    out_init = json.loads(capsys.readouterr().out)
    pub_b64 = out_init["public_key_registration"]["ed25519_public_key_b64"]

    assert devforge_mcp_admin.main(
        ["--vault-path", str(vault_a), "backup-signing-key", "--out", str(backup_file)],
        passphrase_reader=lambda _p: pw,
    ) == 0
    capsys.readouterr()

    backup_raw = backup_file.read_text(encoding="utf-8")
    assert pw not in backup_raw
    assert "pkcs8_der_b64" not in backup_raw

    # Wrong passphrase fails closed
    mgr_b = Ed25519KeyManager(vault_path=vault_b)
    with pytest.raises(RecoveryBackupError):
        mgr_b.verify_offline_recovery_backup(backup_file, "WrongPassphrase!123")

    # CLI verify + restore into vault_b
    assert devforge_mcp_admin.main(
        ["--vault-path", str(vault_b), "verify-signing-backup", "--backup-file", str(backup_file)],
        passphrase_reader=lambda _p: pw,
    ) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["verification"]["verified"] is True
    assert ver_out["verification"]["ed25519_public_key_b64"] == pub_b64

    assert devforge_mcp_admin.main(
        ["--vault-path", str(vault_b), "restore-signing-key", "--backup-file", str(backup_file)],
        passphrase_reader=lambda _p: pw,
    ) == 0
    capsys.readouterr()

    # Restored key in vault_b produces verifiable signatures matching vault_a public key
    ring = TrustRootRing([TrustRootEntry(key_id="owner-key-2026", ed25519_public_key_b64=pub_b64, status="active")])
    man = _sample_manifest("owner-key-2026", rev=1)
    sig_b = mgr_b.sign_manifest(man)
    assert verify_manifest_signature(man, sig_b, trust_ring=ring).verified is True

    assert devforge_mcp_admin.main(["--vault-path", str(vault_b), "show-trust-roots"]) == 0
    roots_out = json.loads(capsys.readouterr().out)
    assert roots_out["local_vault_metadata"]["key_id"] == "owner-key-2026"
