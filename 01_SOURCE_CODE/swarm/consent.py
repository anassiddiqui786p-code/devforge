"""
DEVFORGE DF-SWARM-001 — Stage 7: Explicit Remote Provider Consent & Scoped Data Filter.

Guarantees default-deny remote transmission, revocable provider/model-specific
consent persistence in `swarm_runtime.db`, clear disclosure payloads, SCOPE 0..3
data filtering, and hard exclusion of keys, signing vaults, tokens, and PEI DBs.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


class RemoteConsentError(PermissionError):
    """Raised when remote execution lacks valid consent or attempts forbidden data egress."""


class TransmissionScope(str, Enum):
    SCOPE_0_NONE = "SCOPE_0_NONE"
    SCOPE_1_SUMMARY_ONLY = "SCOPE_1_SUMMARY_ONLY"
    SCOPE_2_SELECTED_SNIPPETS = "SCOPE_2_SELECTED_SNIPPETS"
    SCOPE_3_TASK_ARTIFACTS = "SCOPE_3_TASK_ARTIFACTS"


_SCOPE_ORDER: Dict[TransmissionScope, int] = {
    TransmissionScope.SCOPE_0_NONE: 0,
    TransmissionScope.SCOPE_1_SUMMARY_ONLY: 1,
    TransmissionScope.SCOPE_2_SELECTED_SNIPPETS: 2,
    TransmissionScope.SCOPE_3_TASK_ARTIFACTS: 3,
}

# Hard exclusion patterns enforced across ALL scopes including SCOPE 3
_HARD_EXCLUDED_PATH_RE = re.compile(
    r"(?i)(?:"
    r"signing_key_vault|\.vault_key|kaggle_oauth_vault|provider_credentials_vault|"
    r"ceicle_memory\.db|devforge_usage\.db|curation_staging\.db|swarm_runtime\.db|"
    r"\.env(?:\.|$)|\.pem$|\.key$|\.p12$|\.pfx$|id_rsa|id_ed25519|\.\.[/\\]"
    r")"
)

_SECRET_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bhf_[A-Za-z0-9]{12,}\b"), "[REDACTED_HF_TOKEN]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{12,}\b"), "[REDACTED_GITHUB_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"), "[REDACTED_GITHUB_PAT]"),
    (re.compile(r"\bKGAT_[A-Za-z0-9]{12,}\b"), "[REDACTED_KAGGLE_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{16,}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"(?i)bearer\s+[A-Za-z0-9\._\-]{16,}"), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY_BLOCK]"),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class ConsentRecord:
    consent_id: str
    provider_id: str
    model_id: str
    max_scope: TransmissionScope
    granted: bool
    granted_by: str
    disclosure_summary: str
    granted_at_utc: str
    revoked_at_utc: Optional[str] = None
    expires_at_utc: Optional[str] = None

    def is_active(self, *, requested_scope: TransmissionScope = TransmissionScope.SCOPE_1_SUMMARY_ONLY) -> bool:
        if not self.granted or self.revoked_at_utc:
            return False
        if self.max_scope == TransmissionScope.SCOPE_0_NONE:
            return False
        if _SCOPE_ORDER[requested_scope] > _SCOPE_ORDER[self.max_scope]:
            return False
        if self.expires_at_utc:
            try:
                exp = datetime.fromisoformat(self.expires_at_utc)
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) >= exp:
                    return False
            except Exception:
                return False
        return True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "consent_id": self.consent_id,
            "provider_id": self.provider_id,
            "model_id": self.model_id,
            "max_scope": self.max_scope.value,
            "granted": self.granted,
            "granted_by": self.granted_by,
            "disclosure_summary": self.disclosure_summary,
            "granted_at_utc": self.granted_at_utc,
            "revoked_at_utc": self.revoked_at_utc,
            "expires_at_utc": self.expires_at_utc,
        }


class ScopedDataFilter:
    """Enforces SCOPE 0..3 minimization and hard-excludes secrets and protected assets."""

    MAX_SNIPPET_CHARS = 8000

    @classmethod
    def contains_forbidden_path(cls, path_or_ref: str) -> bool:
        return bool(_HARD_EXCLUDED_PATH_RE.search(str(path_or_ref or "")))

    @classmethod
    def redact_secrets(cls, text: str) -> Tuple[str, int]:
        cleaned = str(text or "")
        redactions = 0
        for pat, repl in _SECRET_PATTERNS:
            cleaned, count = pat.subn(repl, cleaned)
            redactions += count
        return cleaned, redactions

    @classmethod
    def filter_payload(
        cls,
        *,
        scope: TransmissionScope,
        input_payload: Dict[str, Any],
        authorized_files: Optional[Sequence[str]] = None,
    ) -> Tuple[Dict[str, Any], List[str], Dict[str, Any]]:
        if scope == TransmissionScope.SCOPE_0_NONE:
            raise RemoteConsentError("Transmission rejected: SCOPE_0_NONE forbids remote egress.")

        files = [str(f) for f in (authorized_files or [])]
        for f in files:
            if cls.contains_forbidden_path(f):
                raise RemoteConsentError(
                    f"PROTECTED_ASSET_BLOCKED: Refusing remote egress referencing protected path {f!r}."
                )

        # Inspect raw JSON serialization of payload for forbidden path leaks
        raw_serialized = json.dumps(input_payload, ensure_ascii=True, default=str)
        if _HARD_EXCLUDED_PATH_RE.search(raw_serialized):
            raise RemoteConsentError(
                "PROTECTED_ASSET_BLOCKED: Payload references excluded credential, key, or PEI database path."
            )

        redaction_count = 0

        def _sanitize(obj: Any) -> Any:
            nonlocal redaction_count
            if isinstance(obj, str):
                cleaned, cnt = cls.redact_secrets(obj)
                redaction_count += cnt
                return cleaned
            if isinstance(obj, list):
                return [_sanitize(item) for item in obj]
            if isinstance(obj, dict):
                return {str(k): _sanitize(v) for k, v in obj.items()}
            return obj

        sanitized = _sanitize(dict(input_payload))
        if scope == TransmissionScope.SCOPE_1_SUMMARY_ONLY:
            # Strip full code blocks / file blobs / long snippets cleanly
            filtered_payload = {
                "summary_only": True,
                "prompt": str(sanitized.get("prompt") or sanitized.get("summary") or "")[:1200],
                "task_category": sanitized.get("task_category", ""),
                "language": sanitized.get("language", ""),
            }
            return filtered_payload, [], {"redactions": redaction_count, "scope": scope.value}

        if scope == TransmissionScope.SCOPE_2_SELECTED_SNIPPETS:
            filtered_payload = dict(sanitized)
            if isinstance(filtered_payload.get("code"), str):
                filtered_payload["code"] = filtered_payload["code"][: cls.MAX_SNIPPET_CHARS]
            if isinstance(filtered_payload.get("prompt"), str):
                filtered_payload["prompt"] = filtered_payload["prompt"][: cls.MAX_SNIPPET_CHARS]
            return filtered_payload, files[:5], {"redactions": redaction_count, "scope": scope.value}

        # SCOPE_3_TASK_ARTIFACTS
        return sanitized, list(files), {"redactions": redaction_count, "scope": scope.value}


class RemoteConsentManager:
    """Persists provider/model-specific remote execution consent in `swarm_runtime.db`."""

    def __init__(self, connection: sqlite3.Connection, lock: Optional[threading.RLock] = None) -> None:
        self._conn = connection
        self._lock = lock or threading.RLock()
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS swarm_remote_consent (
                    consent_id TEXT PRIMARY KEY,
                    provider_id TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    max_scope TEXT NOT NULL,
                    granted INTEGER NOT NULL DEFAULT 1,
                    granted_by TEXT NOT NULL,
                    disclosure_summary TEXT NOT NULL,
                    granted_at_utc TEXT NOT NULL,
                    revoked_at_utc TEXT,
                    expires_at_utc TEXT,
                    UNIQUE(provider_id, model_id)
                );

                CREATE TABLE IF NOT EXISTS swarm_consent_audit (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider_id TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    details TEXT NOT NULL,
                    timestamp_utc TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def build_disclosure_payload(
        *,
        provider_id: str,
        model_id: str,
        requested_scope: TransmissionScope,
        authorized_files: Optional[Sequence[str]] = None,
        payload_keys: Optional[Sequence[str]] = None,
    ) -> Dict[str, Any]:
        return {
            "provider_id": provider_id,
            "model_id": model_id,
            "requested_scope": requested_scope.value,
            "files_in_scope": [str(f) for f in (authorized_files or []) if not ScopedDataFilter.contains_forbidden_path(f)],
            "payload_fields": sorted(str(k) for k in (payload_keys or [])),
            "hard_exclusions": [
                "signing_key_vault.json",
                "provider_credentials_vault.json",
                "kaggle_oauth_vault",
                "ceicle_memory.db",
                "devforge_usage.db",
                "curation_staging.db",
                "API keys, tokens, .env, .pem/.key",
            ],
            "revocable": True,
        }

    def grant_consent(
        self,
        *,
        provider_id: str,
        model_id: str,
        max_scope: TransmissionScope = TransmissionScope.SCOPE_1_SUMMARY_ONLY,
        granted_by: str = "owner",
        disclosure_acknowledged: bool = True,
        expires_at_utc: Optional[str] = None,
    ) -> ConsentRecord:
        if not disclosure_acknowledged:
            raise RemoteConsentError("Consent requires explicit user disclosure acknowledgment.")
        if max_scope == TransmissionScope.SCOPE_0_NONE:
            raise RemoteConsentError("Cannot grant active consent with SCOPE_0_NONE; call revoke_consent instead.")
        now = _utc_now_iso()
        cid = f"consent_{provider_id}_{model_id}"[:80]
        disclosure = json.dumps(
            self.build_disclosure_payload(provider_id=provider_id, model_id=model_id, requested_scope=max_scope),
            sort_keys=True,
        )
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO swarm_remote_consent (
                    consent_id, provider_id, model_id, max_scope, granted,
                    granted_by, disclosure_summary, granted_at_utc, revoked_at_utc, expires_at_utc
                ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, NULL, ?)
                ON CONFLICT(provider_id, model_id) DO UPDATE SET
                    max_scope = excluded.max_scope,
                    granted = 1,
                    granted_by = excluded.granted_by,
                    disclosure_summary = excluded.disclosure_summary,
                    granted_at_utc = excluded.granted_at_utc,
                    revoked_at_utc = NULL,
                    expires_at_utc = excluded.expires_at_utc
                """,
                (cid, provider_id, model_id, max_scope.value, granted_by, disclosure, now, expires_at_utc),
            )
            self._conn.execute(
                """
                INSERT INTO swarm_consent_audit (provider_id, model_id, action, scope, actor, details, timestamp_utc)
                VALUES (?, ?, 'GRANT', ?, ?, 'Explicit consent granted', ?)
                """,
                (provider_id, model_id, max_scope.value, granted_by, now),
            )
        rec = self.get_consent(provider_id=provider_id, model_id=model_id)
        assert rec is not None
        return rec

    def revoke_consent(self, *, provider_id: str, model_id: Optional[str] = None, actor: str = "owner") -> int:
        now = _utc_now_iso()
        with self._lock, self._conn:
            if model_id:
                cur = self._conn.execute(
                    """
                    UPDATE swarm_remote_consent
                    SET granted = 0, revoked_at_utc = ?
                    WHERE provider_id = ? AND model_id = ?
                    """,
                    (now, provider_id, model_id),
                )
                self._conn.execute(
                    """
                    INSERT INTO swarm_consent_audit (provider_id, model_id, action, scope, actor, details, timestamp_utc)
                    VALUES (?, ?, 'REVOKE', 'SCOPE_0_NONE', ?, 'Consent revoked by owner', ?)
                    """,
                    (provider_id, model_id, actor, now),
                )
            else:
                cur = self._conn.execute(
                    """
                    UPDATE swarm_remote_consent
                    SET granted = 0, revoked_at_utc = ?
                    WHERE provider_id = ?
                    """,
                    (now, provider_id),
                )
                self._conn.execute(
                    """
                    INSERT INTO swarm_consent_audit (provider_id, model_id, action, scope, actor, details, timestamp_utc)
                    VALUES (?, '*', 'REVOKE_ALL', 'SCOPE_0_NONE', ?, 'All model consents revoked for provider', ?)
                    """,
                    (provider_id, actor, now),
                )
            return int(cur.rowcount or 0)

    def get_consent(self, *, provider_id: str, model_id: str) -> Optional[ConsentRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM swarm_remote_consent WHERE provider_id = ? AND model_id = ?",
                (provider_id, model_id),
            ).fetchone()
            if row is None:
                return None
            return ConsentRecord(
                consent_id=row["consent_id"],
                provider_id=row["provider_id"],
                model_id=row["model_id"],
                max_scope=TransmissionScope(row["max_scope"]),
                granted=bool(row["granted"]),
                granted_by=row["granted_by"],
                disclosure_summary=row["disclosure_summary"],
                granted_at_utc=row["granted_at_utc"],
                revoked_at_utc=row["revoked_at_utc"],
                expires_at_utc=row["expires_at_utc"],
            )

    def list_consents(self) -> List[ConsentRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT provider_id, model_id FROM swarm_remote_consent ORDER BY provider_id, model_id"
            ).fetchall()
        out: List[ConsentRecord] = []
        for r in rows:
            rec = self.get_consent(provider_id=r["provider_id"], model_id=r["model_id"])
            if rec is not None:
                out.append(rec)
        return out

    def check_request_consent(
        self,
        *,
        provider_id: str,
        model_id: str,
        requested_scope: TransmissionScope,
        input_payload: Dict[str, Any],
        authorized_files: Optional[Sequence[str]] = None,
    ) -> Tuple[Dict[str, Any], List[str], Dict[str, Any]]:
        rec = self.get_consent(provider_id=provider_id, model_id=model_id)
        if rec is None or not rec.is_active(requested_scope=requested_scope):
            raise RemoteConsentError(
                f"CONSENT_REQUIRED: No active {requested_scope.value} consent for "
                f"provider={provider_id!r}, model={model_id!r}."
            )
        return ScopedDataFilter.filter_payload(
            scope=requested_scope,
            input_payload=input_payload,
            authorized_files=authorized_files,
        )

    def as_gateway_consent_checker(self) -> Callable[[Any], None]:
        """Adapts Stage 7 persisted consent + ScopedDataFilter to SharedInferenceGateway."""

        def _check(req: Any) -> None:
            raw_scope = str(getattr(req, "permission_scope", "") or "")
            if raw_scope in {s.value for s in TransmissionScope}:
                scope = TransmissionScope(raw_scope)
            elif raw_scope in {"workspace_write", "workspace_read_files"}:
                scope = TransmissionScope.SCOPE_3_TASK_ARTIFACTS
            elif raw_scope == "selected_snippets":
                scope = TransmissionScope.SCOPE_2_SELECTED_SNIPPETS
            else:
                scope = TransmissionScope.SCOPE_1_SUMMARY_ONLY

            ctx_ref = getattr(req, "context_reference", {}) or {}
            files = ctx_ref.get("authorized_files", []) if isinstance(ctx_ref, dict) else []
            filtered_payload, _filtered_files, _meta = self.check_request_consent(
                provider_id=req.provider_id,
                model_id=req.model_id,
                requested_scope=scope,
                input_payload=req.input_payload,
                authorized_files=files,
            )
            req.input_payload = filtered_payload

        return _check
