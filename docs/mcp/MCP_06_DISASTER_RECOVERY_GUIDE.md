# DEVFORGE MCP-06 — Disaster Recovery & Operations Guide

## 1. Protected Databases & Cryptographic Stores
| Component | Location | Protection Mechanism |
| :--- | :--- | :--- |
| Personal PEI | `%USERPROFILE%\.devforge\ceicle_memory.db` | Opened `?mode=ro` in `read_only` MCP; WAL-aware `.backup()` copies in `~/.devforge_backups/` |
| Usage Telemetry | `%USERPROFILE%\.devforge\devforge_usage.db` | Local desktop execution metrics; backup preserved in `~/.devforge_backups/` |
| Stage 3 Curation Staging | `%USERPROFILE%\.devforge_admin\curation_staging.db` | Isolated Layer-C DB; immutable review audit log in `curation_audit_history` |
| Signing Key Vault | `%USERPROFILE%\.devforge_admin\signing_key_vault.json` | Windows DPAPI cipher (`devforge-official-ed25519-2026-12`) |
| Offline Recovery Backup | `%USERPROFILE%\.devforge_backups\devforge_signing_recovery_2026-12.enc.json` | PBKDF2-HMAC-SHA256 (600k) + AES-GCM passphrase encrypted |
| Installed Official KB | `~/.devforge/official/` | Immutable `releases/v<ver>_r<rev>/` + atomic `active_release.json` |

## 2. Database Corruption or Interrupted Update Recovery
- **Official KB update interrupted mid-write:** `OfficialKnowledgeUpdateManager.recover_interrupted_state()` purges abandoned `staging/` directories and `active_release.json.tmp.*` files automatically on next run.
- **Corrupt `active_release.json`:** `read_active_pointer(strict=True)` fails closed (`OfficialUpdateError`) rather than silently resetting revision checks to `0`. Restore pointer from a preserved immutable `releases/v<ver>_r<rev>/` directory after running `devforge_mcp_admin.py verify-bundle`.
- **Personal PEI recovery:** Restore from the latest SQLite `.backup()` snapshot inside `%USERPROFILE%\.devforge_backups\` and verify `PRAGMA integrity_check == 'ok'`.

## 3. Signing Key Compromise Response
1. Revoke the compromised `key_id` in `01_SOURCE_CODE/pei/official_trust_roots.py` (`status="revoked"`, `revoked_at_utc`, bump `min_safe_monotonic_revision`).
2. Active `OfficialKnowledgeHolder` readers re-check `verify_manifest_signature` on cache hits (`refresh_if_needed()`) and immediately close any store signed by the revoked key.
3. Generate a new Ed25519 signing key in DPAPI vault, create an encrypted recovery backup, pin the new public key, rebuild the Stage 3 Official KB bundle with higher `monotonic_revision`, sign, and publish a PyPI patch release updating the pinned trust roots.

## 4. Optional Remote HTTP Gateway Lifecycle Recovery
When optional `--transport streamable_http` is used, expired idle sessions (`session_ttl_s`, default `900.0s`) are automatically evicted from `session_owners` before capacity checks (`max_active_sessions = 32`); clients receive HTTP `401 session_expired` and safely reconnect with a fresh `initialize` handshake.
