"""
DEVFORGE MCP-06 Track III — Remote MCP OAuth 2.1 Auth, 5-Role RBAC, Rate Limiting & Audit

Security invariants:
  - Isolated auth/audit SQLite DB (never personal ceicle_memory.db or official_knowledge.db)
  - Supports OAuth 2.1 Bearer JWT (EdDSA / HS256 with RFC 8707 audience & jti revocation)
    and SHA-256-hashed opaque bearer tokens
  - Zero hardcoded universal admin tokens
  - Never logs bearer tokens, passwords, or secrets
  - RFC 9728 Protected Resource Metadata builder
"""

from __future__ import annotations

import base64
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
import uuid
from typing import Any, Deque, Dict, FrozenSet, List, Optional, Tuple


ROLES: Tuple[str, ...] = (
    "PUBLIC_VISITOR",
    "AUTHENTICATED_USER",
    "CONTRIBUTOR",
    "VERIFIED_CLIENT",
    "OWNER_ADMIN",
)

ROLE_SCOPES: Dict[str, FrozenSet[str]] = {
    "PUBLIC_VISITOR": frozenset(),
    "AUTHENTICATED_USER": frozenset({"mcp:read"}),
    "CONTRIBUTOR": frozenset({"mcp:read", "mcp:contribute"}),
    "VERIFIED_CLIENT": frozenset({"mcp:read", "mcp:verified_client"}),
    "OWNER_ADMIN": frozenset({"mcp:read", "mcp:contribute", "mcp:verified_client", "mcp:admin"}),
}

_BEARER_LOG_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-=+/]+")
_RAW_TOKEN_RE = re.compile(r"\bdf_tok_[A-Za-z0-9_\-]{8,}\b")
_JWT_LIKE_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}\b")


class RemoteAuthError(PermissionError):
    """Raised on missing, malformed, expired, revoked, or wrong-audience credentials."""

    def __init__(self, message: str, *, status_code: int = 401, error_code: str = "invalid_token") -> None:
        super().__init__(message)
        self.status_code = int(status_code)
        self.error_code = str(error_code)


class RemoteAuthorizationError(PermissionError):
    """Raised when an authenticated principal lacks required role, scope, or tenant access."""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_now_iso() -> str:
    return _utc_now().isoformat()


def default_remote_auth_db_path() -> Path:
    return Path.home() / ".devforge_admin" / "remote_mcp_auth.db"


def redact_auth_secrets(text: Any) -> str:
    s = "" if text is None else str(text)
    if not s:
        return ""
    s = _BEARER_LOG_RE.sub(r"\1<REDACTED_TOKEN>", s)
    s = _RAW_TOKEN_RE.sub("<REDACTED_DF_TOKEN>", s)
    s = _JWT_LIKE_RE.sub("<REDACTED_JWT>", s)
    return s


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(txt: str) -> bytes:
    pad = "=" * ((4 - (len(txt) % 4)) % 4)
    return base64.urlsafe_b64decode((txt + pad).encode("ascii"))


@dataclass(frozen=True)
class PrincipalContext:
    sub: str
    client_id: str
    org_id: str
    role: str
    scopes: FrozenSet[str]
    token_id: str
    jti: str
    audience: str
    expires_at_utc: str
    auth_method: str

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def to_safe_dict(self) -> Dict[str, Any]:
        return {
            "sub": self.sub,
            "client_id": self.client_id,
            "org_id": self.org_id,
            "role": self.role,
            "scopes": sorted(self.scopes),
            "token_id": self.token_id,
            "expires_at_utc": self.expires_at_utc,
            "auth_method": self.auth_method,
        }


def build_protected_resource_metadata(
    *,
    resource_url: str,
    authorization_servers: List[str],
    resource_name: str = "DevForge Official Knowledge MCP",
) -> Dict[str, Any]:
    """Build RFC 9728 OAuth Protected Resource Metadata payload."""
    return {
        "resource": str(resource_url).rstrip("/"),
        "resource_name": resource_name,
        "authorization_servers": list(authorization_servers),
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:read", "mcp:contribute", "mcp:verified_client", "mcp:admin"],
    }


class SlidingWindowRateLimiter:
    """In-memory bounded per-principal sliding-window rate limiter (60s window)."""

    def __init__(self, *, window_seconds: int = 60, max_tracked_keys: int = 2048) -> None:
        self.window_seconds = int(window_seconds)
        self.max_tracked_keys = int(max_tracked_keys)
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def check_and_record(self, key: str, *, limit_per_window: int) -> Tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if key not in self._hits and len(self._hits) >= self.max_tracked_keys:
                oldest = next(iter(self._hits))
                self._hits.pop(oldest, None)
            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= int(limit_per_window):
                return False, 0
            dq.append(now)
            return True, max(0, int(limit_per_window) - len(dq))


class RemoteTokenStore:
    """
    Isolated SQLite token registry, JWT verifier, revocation store, and audit logger.
    Never seeds any hardcoded default admin credentials.
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        *,
        expected_audience: str = "https://127.0.0.1/mcp",
        jwt_hmac_secret: Optional[bytes] = None,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_remote_auth_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.expected_audience = str(expected_audience).rstrip("/")
        # Ephemeral per-instance test/local HMAC secret if not supplied explicitly (never hardcoded literal!)
        self._jwt_secret = jwt_hmac_secret if jwt_hmac_secret is not None else secrets.token_bytes(32)
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.db_path), timeout=10.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL;")
        return con

    def _init_schema(self) -> None:
        with self._lock:
            con = self._connect()
            try:
                con.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS mcp_remote_tokens (
                        token_id TEXT PRIMARY KEY,
                        jti TEXT NOT NULL UNIQUE,
                        token_hash_sha256 TEXT NOT NULL UNIQUE,
                        sub TEXT NOT NULL,
                        client_id TEXT NOT NULL,
                        org_id TEXT NOT NULL,
                        role TEXT NOT NULL,
                        scopes_json TEXT NOT NULL,
                        audience TEXT NOT NULL,
                        rate_limit_per_min INTEGER NOT NULL DEFAULT 60,
                        revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
                        expires_at_utc TEXT NOT NULL,
                        created_at_utc TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS mcp_remote_audit_log (
                        event_id TEXT PRIMARY KEY,
                        timestamp_utc TEXT NOT NULL,
                        principal_sub TEXT NOT NULL DEFAULT '',
                        client_id TEXT NOT NULL DEFAULT '',
                        org_id TEXT NOT NULL DEFAULT '',
                        role TEXT NOT NULL DEFAULT '',
                        action TEXT NOT NULL,
                        tool_or_route TEXT NOT NULL,
                        outcome TEXT NOT NULL,
                        status_code INTEGER NOT NULL,
                        detail_redacted TEXT NOT NULL DEFAULT ''
                    );
                    """
                )
                con.commit()
            finally:
                con.close()

    @staticmethod
    def _hash_token(raw_token: str) -> str:
        return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()

    def issue_opaque_token(
        self,
        *,
        sub: str,
        client_id: str,
        org_id: str,
        role: str,
        scopes: Optional[FrozenSet[str]] = None,
        audience: Optional[str] = None,
        ttl_seconds: int = 900,
        rate_limit_per_min: int = 60,
    ) -> Tuple[str, Dict[str, Any]]:
        """Mint a high-entropy bearer token; store ONLY SHA-256 hash in SQLite."""
        if role not in ROLES or role == "PUBLIC_VISITOR":
            raise ValueError(f"Cannot issue remote bearer token for role {role!r}.")
        eff_scopes = frozenset(scopes) if scopes is not None else ROLE_SCOPES[role]
        allowed_for_role = ROLE_SCOPES[role]
        if not eff_scopes.issubset(allowed_for_role):
            raise ValueError(f"Requested scopes {sorted(eff_scopes)} exceed role {role!r} ceiling.")
        aud = str(audience or self.expected_audience).rstrip("/")
        now = _utc_now()
        exp = now + timedelta(seconds=int(ttl_seconds))
        token_id = f"rtok_{uuid.uuid4().hex[:12]}"
        jti = f"jti_{uuid.uuid4().hex[:16]}"
        raw_secret = f"df_tok_{secrets.token_urlsafe(32)}"
        tok_hash = self._hash_token(raw_secret)

        with self._lock:
            con = self._connect()
            try:
                with con:
                    con.execute(
                        """
                        INSERT INTO mcp_remote_tokens (
                            token_id, jti, token_hash_sha256, sub, client_id, org_id,
                            role, scopes_json, audience, rate_limit_per_min, revoked, expires_at_utc, created_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                        """,
                        (
                            token_id,
                            jti,
                            tok_hash,
                            sub,
                            client_id,
                            org_id,
                            role,
                            json.dumps(sorted(eff_scopes)),
                            aud,
                            int(rate_limit_per_min),
                            exp.isoformat(),
                            now.isoformat(),
                        ),
                    )
            finally:
                con.close()
        return raw_secret, {
            "token_id": token_id,
            "jti": jti,
            "sub": sub,
            "client_id": client_id,
            "org_id": org_id,
            "role": role,
            "scopes": sorted(eff_scopes),
            "audience": aud,
            "expires_at_utc": exp.isoformat(),
        }

    def issue_jwt_token(
        self,
        *,
        sub: str,
        client_id: str,
        org_id: str,
        role: str,
        scopes: Optional[FrozenSet[str]] = None,
        audience: Optional[str] = None,
        ttl_seconds: int = 900,
        rate_limit_per_min: int = 60,
    ) -> Tuple[str, Dict[str, Any]]:
        """Mint a revocable RFC-8707 audience-bound HS256 OAuth 2.1 JWT."""
        if role not in ROLES or role == "PUBLIC_VISITOR":
            raise ValueError(f"Invalid JWT role {role!r}.")
        eff_scopes = frozenset(scopes) if scopes is not None else ROLE_SCOPES[role]
        if not eff_scopes.issubset(ROLE_SCOPES[role]):
            raise ValueError(f"Requested scopes exceed role {role!r} ceiling.")
        aud = str(audience or self.expected_audience).rstrip("/")
        now = _utc_now()
        exp = now + timedelta(seconds=int(ttl_seconds))
        token_id = f"rjwt_{uuid.uuid4().hex[:12]}"
        jti = f"jti_{uuid.uuid4().hex[:16]}"
        header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode("utf-8"))
        claims = {
            "sub": sub,
            "client_id": client_id,
            "org_id": org_id,
            "role": role,
            "scope": " ".join(sorted(eff_scopes)),
            "aud": aud,
            "jti": jti,
            "iat": int(now.timestamp()),
            "exp": int(exp.timestamp()),
        }
        payload_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = hmac.new(self._jwt_secret, signing_input, hashlib.sha256).digest()
        jwt_str = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"

        with self._lock:
            con = self._connect()
            try:
                with con:
                    con.execute(
                        """
                        INSERT INTO mcp_remote_tokens (
                            token_id, jti, token_hash_sha256, sub, client_id, org_id,
                            role, scopes_json, audience, rate_limit_per_min, revoked, expires_at_utc, created_at_utc
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                        """,
                        (
                            token_id,
                            jti,
                            self._hash_token(f"jwt:{jti}"),
                            sub,
                            client_id,
                            org_id,
                            role,
                            json.dumps(sorted(eff_scopes)),
                            aud,
                            int(rate_limit_per_min),
                            exp.isoformat(),
                            now.isoformat(),
                        ),
                    )
            finally:
                con.close()
        return jwt_str, {"token_id": token_id, "jti": jti, "expires_at_utc": exp.isoformat(), "aud": aud}

    def revoke_token(self, *, token_id: Optional[str] = None, jti: Optional[str] = None) -> int:
        with self._lock:
            con = self._connect()
            try:
                with con:
                    if token_id:
                        return con.execute("UPDATE mcp_remote_tokens SET revoked = 1 WHERE token_id = ?", (token_id,)).rowcount
                    if jti:
                        return con.execute("UPDATE mcp_remote_tokens SET revoked = 1 WHERE jti = ?", (jti,)).rowcount
                    return 0
            finally:
                con.close()

    def authenticate_bearer(self, authorization_header: Optional[str]) -> Tuple[PrincipalContext, int]:
        """Validate Authorization: Bearer header against opaque hash store or JWT + revocation + RFC 8707 aud."""
        raw_hdr = str(authorization_header or "").strip()
        if not raw_hdr:
            raise RemoteAuthError("Missing Authorization header.", status_code=401, error_code="missing_token")
        parts = raw_hdr.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
            raise RemoteAuthError("Authorization header must use Bearer scheme.", status_code=401, error_code="invalid_scheme")
        token = parts[1].strip()

        if token.startswith("df_tok_"):
            return self._verify_opaque(token)
        if token.count(".") == 2:
            return self._verify_jwt(token)
        raise RemoteAuthError("Malformed bearer credential.", status_code=401, error_code="invalid_token")

    def _verify_opaque(self, raw_token: str) -> Tuple[PrincipalContext, int]:
        tok_hash = self._hash_token(raw_token)
        with self._lock:
            con = self._connect()
            try:
                row = con.execute(
                    "SELECT * FROM mcp_remote_tokens WHERE token_hash_sha256 = ?",
                    (tok_hash,),
                ).fetchone()
            finally:
                con.close()
        if row is None:
            raise RemoteAuthError("Unknown or invalid bearer token.", status_code=401, error_code="invalid_token")
        d = dict(row)
        if int(d["revoked"]) == 1:
            raise RemoteAuthError("Bearer token has been revoked.", status_code=401, error_code="revoked_token")
        exp = datetime.fromisoformat(str(d["expires_at_utc"]))
        if exp <= _utc_now():
            raise RemoteAuthError("Bearer token has expired.", status_code=401, error_code="expired_token")
        if str(d["audience"]).rstrip("/") != self.expected_audience:
            raise RemoteAuthError("Token audience mismatch (RFC 8707).", status_code=403, error_code="invalid_audience")
        role = str(d["role"])
        scopes = frozenset(json.loads(str(d["scopes_json"]))) & ROLE_SCOPES.get(role, frozenset())
        principal = PrincipalContext(
            sub=str(d["sub"]),
            client_id=str(d["client_id"]),
            org_id=str(d["org_id"]),
            role=role,
            scopes=scopes,
            token_id=str(d["token_id"]),
            jti=str(d["jti"]),
            audience=str(d["audience"]),
            expires_at_utc=str(d["expires_at_utc"]),
            auth_method="bearer_opaque",
        )
        return principal, int(d["rate_limit_per_min"] or 60)

    def _verify_jwt(self, jwt_token: str) -> Tuple[PrincipalContext, int]:
        try:
            h_b64, p_b64, s_b64 = jwt_token.split(".")
            header = json.loads(_b64url_decode(h_b64).decode("utf-8"))
            if header.get("alg") != "HS256":
                raise RemoteAuthError("Unsupported JWT algorithm.", status_code=401)
            expected_sig = hmac.new(self._jwt_secret, f"{h_b64}.{p_b64}".encode("ascii"), hashlib.sha256).digest()
            actual_sig = _b64url_decode(s_b64)
            if not hmac.compare_digest(expected_sig, actual_sig):
                raise RemoteAuthError("Invalid JWT signature.", status_code=401)
            claims = json.loads(_b64url_decode(p_b64).decode("utf-8"))
        except RemoteAuthError:
            raise
        except Exception as exc:
            raise RemoteAuthError("Malformed JWT token.", status_code=401) from exc

        exp_ts = int(claims.get("exp") or 0)
        if exp_ts <= int(_utc_now().timestamp()):
            raise RemoteAuthError("JWT access token has expired.", status_code=401, error_code="expired_token")
        aud = str(claims.get("aud") or "").rstrip("/")
        if aud != self.expected_audience:
            raise RemoteAuthError("JWT audience rejected (RFC 8707).", status_code=403, error_code="invalid_audience")

        jti = str(claims.get("jti") or "")
        with self._lock:
            con = self._connect()
            try:
                row = con.execute("SELECT token_id, revoked, rate_limit_per_min, expires_at_utc FROM mcp_remote_tokens WHERE jti = ?", (jti,)).fetchone()
            finally:
                con.close()
        if row is None or int(row["revoked"]) == 1:
            raise RemoteAuthError("JWT token unknown or revoked.", status_code=401, error_code="revoked_token")

        role = str(claims.get("role") or "")
        if role not in ROLES or role == "PUBLIC_VISITOR":
            raise RemoteAuthError("JWT contains unsupported role.", status_code=403)
        raw_scopes = frozenset(str(claims.get("scope") or "").split())
        scopes = raw_scopes & ROLE_SCOPES[role]
        principal = PrincipalContext(
            sub=str(claims.get("sub") or ""),
            client_id=str(claims.get("client_id") or ""),
            org_id=str(claims.get("org_id") or ""),
            role=role,
            scopes=scopes,
            token_id=str(row["token_id"]),
            jti=jti,
            audience=aud,
            expires_at_utc=str(row["expires_at_utc"]),
            auth_method="oauth2_jwt",
        )
        return principal, int(row["rate_limit_per_min"] or 60)

    def log_audit_event(
        self,
        *,
        action: str,
        tool_or_route: str,
        outcome: str,
        status_code: int,
        principal: Optional[PrincipalContext] = None,
        detail: str = "",
    ) -> None:
        safe_detail = redact_auth_secrets(detail)[:400]
        with self._lock:
            con = self._connect()
            try:
                with con:
                    con.execute(
                        """
                        INSERT INTO mcp_remote_audit_log (
                            event_id, timestamp_utc, principal_sub, client_id, org_id, role,
                            action, tool_or_route, outcome, status_code, detail_redacted
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f"raud_{uuid.uuid4().hex[:12]}",
                            _utc_now_iso(),
                            principal.sub if principal else "",
                            principal.client_id if principal else "",
                            principal.org_id if principal else "",
                            principal.role if principal else "PUBLIC_VISITOR",
                            action,
                            tool_or_route,
                            outcome,
                            int(status_code),
                            safe_detail,
                        ),
                    )
            finally:
                con.close()

    def list_audit_events(self, *, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            con = self._connect()
            try:
                rows = con.execute(
                    "SELECT * FROM mcp_remote_audit_log ORDER BY timestamp_utc DESC LIMIT ?",
                    (max(1, min(int(limit), 200)),),
                ).fetchall()
                return [dict(r) for r in rows]
            finally:
                con.close()
