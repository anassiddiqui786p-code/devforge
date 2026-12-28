"""
DEVFORGE MCP-06 Track I (T1-2) — Ed25519 Signing, DPAPI Key Vault & Recovery Backup

Manages local OWNER_ADMIN Ed25519 signing keys encrypted at rest with Windows DPAPI
(`WindowsDpapiCipher`), passphrase-protected offline PBKDF2+AES-GCM recovery backups,
and canonical manifest signing / verification.
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import threading
from typing import TYPE_CHECKING, Any, Dict, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

if TYPE_CHECKING:
    from kaggle_runtime.credential_vault import VaultCipher

from .official_trust_roots import (
    InvalidManifestSignatureError,
    TrustRootError,
    TrustRootRing,
    TrustVerificationResult,
    canonical_manifest_bytes,
    get_embedded_trust_ring,
    verify_manifest_signature,
)


_ADMIN_DPAPI_ENTROPY = b"DEVFORGE_MCP06_ADMIN_SIGNER_V1"
_RECOVERY_BACKUP_FORMAT = "devforge-ed25519-recovery-v1"
_RECOVERY_PBKDF2_ITERATIONS = 600_000
_MIN_PASSPHRASE_LENGTH = 12


class SigningVaultError(Exception):
    """Raised on local DPAPI signing vault configuration or access errors."""


class RecoveryBackupError(Exception):
    """Raised when an offline recovery backup fails creation, decryption, or validation."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_admin_dir() -> Path:
    return Path.home() / ".devforge_admin"


def default_signing_vault_path() -> Path:
    return default_admin_dir() / "signing_key_vault.json"


@dataclass(frozen=True)
class PublicKeyRegistrationRecord:
    """Non-secret public identity output safe to inspect, pin, and display."""

    key_id: str
    ed25519_public_key_b64: str
    created_at_utc: str
    cipher_scheme: str
    vault_path: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f"{path.suffix}.tmp.{os.getpid()}")
    data = json.dumps(payload, indent=2, sort_keys=True)
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _derive_backup_key(passphrase: str, salt: bytes, iterations: int) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase.encode("utf-8"))


class Ed25519KeyManager:
    """Encrypted local lifecycle manager for the OWNER_ADMIN Ed25519 signing key."""

    def __init__(
        self,
        vault_path: Optional[Path] = None,
        *,
        cipher: Optional["VaultCipher"] = None,
    ) -> None:
        self.vault_path = Path(vault_path) if vault_path is not None else default_signing_vault_path()
        self._lock = threading.RLock()
        if cipher is not None:
            self._cipher: Optional["VaultCipher"] = cipher
        elif sys.platform.startswith("win"):
            from kaggle_runtime.credential_vault import WindowsDpapiCipher

            self._cipher = WindowsDpapiCipher(entropy=_ADMIN_DPAPI_ENTROPY)
        else:
            self._cipher = None

    @property
    def persistence_supported(self) -> bool:
        return self._cipher is not None

    def _require_cipher(self) -> VaultCipher:
        if self._cipher is None:
            raise SigningVaultError(
                "Windows DPAPI (or an explicit VaultCipher) is required; refusing plaintext key storage."
            )
        return self._cipher

    def _save_private_pkcs8(
        self,
        *,
        key_id: str,
        pkcs8_der: bytes,
        public_key_b64: str,
        created_at_utc: str,
        notes: str = "",
    ) -> PublicKeyRegistrationRecord:
        cipher = self._require_cipher()
        secret_payload = json.dumps(
            {
                "key_id": key_id,
                "pkcs8_der_b64": base64.b64encode(pkcs8_der).decode("ascii"),
                "ed25519_public_key_b64": public_key_b64,
                "created_at_utc": created_at_utc,
            }
        ).encode("utf-8")
        encrypted_b64 = base64.b64encode(cipher.encrypt(secret_payload)).decode("ascii")
        wrapper = {
            "schema_version": 1,
            "cipher": getattr(cipher, "scheme_name", "custom"),
            "key_id": key_id,
            "ed25519_public_key_b64": public_key_b64,
            "created_at_utc": created_at_utc,
            "notes": notes,
            "encrypted_private_key_blob": encrypted_b64,
        }
        with self._lock:
            _atomic_write_json(self.vault_path, wrapper)
        return PublicKeyRegistrationRecord(
            key_id=key_id,
            ed25519_public_key_b64=public_key_b64,
            created_at_utc=created_at_utc,
            cipher_scheme=str(wrapper["cipher"]),
            vault_path=str(self.vault_path),
        )

    def init_signing_key(
        self,
        key_id: str,
        *,
        overwrite: bool = False,
        notes: str = "",
    ) -> PublicKeyRegistrationRecord:
        clean_id = str(key_id or "").strip()
        if not clean_id or len(clean_id) > 64:
            raise ValueError("key_id must be 1..64 non-empty characters.")
        with self._lock:
            if self.vault_path.exists() and not overwrite:
                raise FileExistsError(
                    f"Signing key vault already exists at {self.vault_path}; pass overwrite=True only for deliberate rotation."
                )
            priv = Ed25519PrivateKey.generate()
            pub_raw = priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            pkcs8_der = priv.private_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_b64 = base64.b64encode(pub_raw).decode("ascii")
            return self._save_private_pkcs8(
                key_id=clean_id,
                pkcs8_der=pkcs8_der,
                public_key_b64=pub_b64,
                created_at_utc=_utc_now_iso(),
                notes=notes,
            )

    def read_public_metadata(self) -> Optional[Dict[str, Any]]:
        """Read non-secret key metadata from vault without decrypting private material."""
        with self._lock:
            if not self.vault_path.exists():
                return None
            wrapper = json.loads(self.vault_path.read_text(encoding="utf-8"))
            return {
                "schema_version": wrapper.get("schema_version", 1),
                "cipher": wrapper.get("cipher"),
                "key_id": wrapper.get("key_id", ""),
                "ed25519_public_key_b64": wrapper.get("ed25519_public_key_b64", ""),
                "created_at_utc": wrapper.get("created_at_utc", ""),
                "notes": wrapper.get("notes", ""),
                "has_encrypted_key": bool(wrapper.get("encrypted_private_key_blob")),
                "vault_path": str(self.vault_path),
            }

    def _load_private_key_locked(self) -> tuple[str, Ed25519PrivateKey, str, str]:
        cipher = self._require_cipher()
        if not self.vault_path.exists():
            raise SigningVaultError(f"Signing key vault not found: {self.vault_path}")
        wrapper = json.loads(self.vault_path.read_text(encoding="utf-8"))
        blob_b64 = wrapper.get("encrypted_private_key_blob")
        if not blob_b64:
            raise SigningVaultError("Signing vault missing encrypted_private_key_blob.")
        raw = cipher.decrypt(base64.b64decode(blob_b64.encode("ascii"), validate=True))
        inner = json.loads(raw.decode("utf-8"))
        pkcs8 = base64.b64decode(inner["pkcs8_der_b64"].encode("ascii"), validate=True)
        priv = serialization.load_der_private_key(pkcs8, password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise SigningVaultError("Stored private key is not an Ed25519PrivateKey.")
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        pub_b64 = base64.b64encode(pub_raw).decode("ascii")
        if pub_b64 != inner.get("ed25519_public_key_b64"):
            raise SigningVaultError("Decrypted signing key public fingerprint mismatch.")
        return str(inner["key_id"]), priv, pub_b64, str(inner.get("created_at_utc") or "")

    def sign_manifest(self, manifest: Dict[str, Any]) -> str:
        """Sign canonical manifest bytes with the vault's Ed25519 private key and return Base64 signature."""
        with self._lock:
            vault_key_id, priv, _pub, _created = self._load_private_key_locked()
            manifest_key_id = manifest.get("key_id")
            if manifest_key_id and manifest_key_id != vault_key_id:
                raise SigningVaultError(
                    f"Manifest key_id {manifest_key_id!r} does not match active vault key_id {vault_key_id!r}."
                )
            if not manifest_key_id:
                manifest["key_id"] = vault_key_id
            payload = canonical_manifest_bytes(manifest)
            sig = priv.sign(payload)
            return base64.b64encode(sig).decode("ascii")

    def export_offline_recovery_backup(self, backup_path: Path, passphrase: str) -> Dict[str, Any]:
        """Encrypt the signing keypair with PBKDF2-SHA256 + AES-256-GCM for offline recovery."""
        if not isinstance(passphrase, str) or len(passphrase) < _MIN_PASSPHRASE_LENGTH:
            raise RecoveryBackupError(
                f"Recovery passphrase must be at least {_MIN_PASSPHRASE_LENGTH} characters."
            )
        with self._lock:
            key_id, priv, pub_b64, created_at_utc = self._load_private_key_locked()
            pkcs8 = priv.private_bytes(
                encoding=serialization.Encoding.DER,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            salt = os.urandom(16)
            nonce = os.urandom(12)
            aes_key = _derive_backup_key(passphrase, salt, _RECOVERY_PBKDF2_ITERATIONS)
            aad = f"{_RECOVERY_BACKUP_FORMAT}:{key_id}".encode("utf-8")
            plaintext = json.dumps(
                {
                    "key_id": key_id,
                    "ed25519_public_key_b64": pub_b64,
                    "pkcs8_der_b64": base64.b64encode(pkcs8).decode("ascii"),
                    "created_at_utc": created_at_utc,
                }
            ).encode("utf-8")
            ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
            backup_doc = {
                "format": _RECOVERY_BACKUP_FORMAT,
                "kdf": "PBKDF2-HMAC-SHA256",
                "iterations": _RECOVERY_PBKDF2_ITERATIONS,
                "cipher": "AES-256-GCM",
                "key_id": key_id,
                "ed25519_public_key_b64": pub_b64,
                "salt_b64": base64.b64encode(salt).decode("ascii"),
                "nonce_b64": base64.b64encode(nonce).decode("ascii"),
                "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
                "exported_at_utc": _utc_now_iso(),
            }
            out_path = Path(backup_path)
            _atomic_write_json(out_path, backup_doc)
            return {
                "format": _RECOVERY_BACKUP_FORMAT,
                "key_id": key_id,
                "ed25519_public_key_b64": pub_b64,
                "backup_path": str(out_path),
                "exported_at_utc": backup_doc["exported_at_utc"],
            }

    @staticmethod
    def _decrypt_backup(backup_path: Path, passphrase: str) -> Dict[str, Any]:
        p = Path(backup_path)
        if not p.is_file():
            raise RecoveryBackupError(f"Recovery backup file not found: {p}")
        doc = json.loads(p.read_text(encoding="utf-8"))
        if doc.get("format") != _RECOVERY_BACKUP_FORMAT:
            raise RecoveryBackupError(f"Unsupported backup format: {doc.get('format')!r}")
        key_id = str(doc.get("key_id") or "")
        salt = base64.b64decode(doc["salt_b64"].encode("ascii"), validate=True)
        nonce = base64.b64decode(doc["nonce_b64"].encode("ascii"), validate=True)
        ct = base64.b64decode(doc["ciphertext_b64"].encode("ascii"), validate=True)
        iterations = int(doc["iterations"])
        if iterations < 100_000:
            raise RecoveryBackupError("Insecure PBKDF2 iteration count in backup.")
        aes_key = _derive_backup_key(passphrase, salt, iterations)
        aad = f"{_RECOVERY_BACKUP_FORMAT}:{key_id}".encode("utf-8")
        try:
            pt = AESGCM(aes_key).decrypt(nonce, ct, aad)
        except Exception as exc:
            raise RecoveryBackupError("Failed to decrypt recovery backup (wrong passphrase or tampered file).") from exc
        inner = json.loads(pt.decode("utf-8"))
        pkcs8 = base64.b64decode(inner["pkcs8_der_b64"].encode("ascii"), validate=True)
        priv = serialization.load_der_private_key(pkcs8, password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise RecoveryBackupError("Decrypted backup key is not Ed25519PrivateKey.")
        pub_raw = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        pub_b64 = base64.b64encode(pub_raw).decode("ascii")
        if pub_b64 != inner.get("ed25519_public_key_b64") or pub_b64 != doc.get("ed25519_public_key_b64"):
            raise RecoveryBackupError("Backup public-key consistency check failed.")
        return {
            "key_id": str(inner["key_id"]),
            "public_key_b64": pub_b64,
            "pkcs8_der": pkcs8,
            "created_at_utc": str(inner.get("created_at_utc") or ""),
            "private_key": priv,
        }

    def verify_offline_recovery_backup(self, backup_path: Path, passphrase: str) -> Dict[str, Any]:
        """Decrypt and cryptographically test a recovery backup without mutating the local vault."""
        dec = self._decrypt_backup(backup_path, passphrase)
        probe = b"devforge-recovery-backup-self-check"
        priv: Ed25519PrivateKey = dec["private_key"]
        sig = priv.sign(probe)
        Ed25519PublicKey.from_public_bytes(
            base64.b64decode(dec["public_key_b64"].encode("ascii"), validate=True)
        ).verify(sig, probe)
        return {
            "verified": True,
            "key_id": dec["key_id"],
            "ed25519_public_key_b64": dec["public_key_b64"],
            "created_at_utc": dec["created_at_utc"],
        }

    def restore_from_offline_backup(
        self,
        backup_path: Path,
        passphrase: str,
        *,
        overwrite: bool = False,
        notes: str = "Restored from encrypted offline recovery backup",
    ) -> PublicKeyRegistrationRecord:
        """Restore a verified offline backup into the local DPAPI-protected vault."""
        dec = self._decrypt_backup(backup_path, passphrase)
        with self._lock:
            if self.vault_path.exists() and not overwrite:
                raise FileExistsError(
                    f"Vault already exists at {self.vault_path}; pass overwrite=True to replace."
                )
            return self._save_private_pkcs8(
                key_id=dec["key_id"],
                pkcs8_der=dec["pkcs8_der"],
                public_key_b64=dec["public_key_b64"],
                created_at_utc=dec["created_at_utc"] or _utc_now_iso(),
                notes=notes,
            )
