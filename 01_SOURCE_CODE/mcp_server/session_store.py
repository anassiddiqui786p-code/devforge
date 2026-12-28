"""
DEVFORGE MCP-03 — Persistent Opt-In Engineering Session Capture & Staging Store

Implements strictly opt-in, bounded (`32 KB` payload / `64` queue depth),
idempotent, redacted, sequence-verified engineering session capture inside
`ceicle_memory.db` WAL WITHOUT modifying or polluting existing `experiences`,
`technology_registry`, or `post_project_learning_reports`.

Staging lifecycle:
    CAPTURED -> REDACTED -> VALIDATED -> READY_FOR_REVIEW
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any, Deque, Dict, List, Optional, Tuple
import uuid

from ceicle.experience_memory import ExperienceMemoryStore

from .security import (
    MAX_EVENT_PAYLOAD_BYTES,
    MAX_QUEUE_DEPTH,
    McpInputSecurityError,
    sanitize_filter_token,
    validate_no_path_traversal,
    validate_project_scope,
    validate_and_redact_session_payload,
)


MCP03_MIGRATION_ID = "mcp03_v1_session_capture"
MCP03_MIGRATION_VERSION = 1

SESSION_EVENT_TYPES = (
    "TASK_SUMMARY",
    "REQUIREMENT_SUMMARY",
    "IMPLEMENTATION_PLAN",
    "ARCHITECTURE_DECISION",
    "TECHNOLOGY_SELECTION",
    "FILE_CHANGE_SUMMARY",
    "IMPLEMENTATION_SUMMARY",
    "DEBUGGING_EVENT",
    "REPAIR_SUMMARY",
    "TEST_RESULT",
    "VERIFICATION_EVIDENCE",
    "COMPLETION_SUMMARY",
)

PROVENANCE_SOURCES = (
    "user_statement",
    "client_observation",
    "tool_output",
    "independently_verified",
    "synthetic_eval",
)

SESSION_STATES = ("ACTIVE", "PAUSED", "ENDED", "CANCELLED")
STAGING_STATES = ("CAPTURED", "REDACTED", "VALIDATED", "READY_FOR_REVIEW", "REJECTED")
ISOLATION_POLICIES = ("PROJECT_ISOLATED", "BUSINESS_DOMAIN_ISOLATED", "STANDARD")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_canonical(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class QueuedSessionEvent:
    event_pk: str
    session_id: str
    client_id: str
    event_id: str
    sequence_number: int
    event_type: str
    project_scope: str
    isolation_policy: str
    provenance_source: str
    provenance_details: Dict[str, Any]
    evidence_refs: List[Dict[str, Any]]
    payload: Dict[str, Any]
    payload_sha256: str
    idempotency_key: str
    staging_status: str
    redaction_applied: bool
    validation_passed: bool
    evidence_missing: bool
    event_timestamp_utc: str
    ingested_at_utc: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def apply_mcp03_migration(memory_store: ExperienceMemoryStore) -> Dict[str, Any]:
    """Idempotently apply additive MCP-03 session capture tables without altering prior tables."""
    if getattr(memory_store, "read_only", False):
        raise sqlite3.OperationalError("Cannot apply MCP-03 schema migration on a read-only database.")

    with memory_store.lock, memory_store.connection:
        conn = memory_store.connection
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_schema_migrations (
                migration_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL,
                description TEXT NOT NULL,
                applied_at_utc TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_capture_sessions (
                session_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                project_scope TEXT NOT NULL,
                isolation_policy TEXT NOT NULL DEFAULT 'PROJECT_ISOLATED',
                capture_authorized INTEGER NOT NULL DEFAULT 0,
                authorization_note TEXT NOT NULL DEFAULT '',
                session_status TEXT NOT NULL DEFAULT 'ACTIVE',
                next_sequence_number INTEGER NOT NULL DEFAULT 1,
                event_count INTEGER NOT NULL DEFAULT 0,
                queue_depth INTEGER NOT NULL DEFAULT 0,
                completion_summary TEXT NOT NULL DEFAULT '',
                unresolved_issues_json TEXT NOT NULL DEFAULT '[]',
                retention_days INTEGER NOT NULL DEFAULT 90,
                deleted_flag INTEGER NOT NULL DEFAULT 0,
                idempotency_key TEXT DEFAULT '',
                created_at_utc TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL,
                ended_at_utc TEXT
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mcp_sess_client_proj ON mcp_capture_sessions(client_id, project_scope, session_status)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_session_events (
                event_pk TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES mcp_capture_sessions(session_id) ON DELETE CASCADE,
                client_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                sequence_number INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                project_scope TEXT NOT NULL,
                isolation_policy TEXT NOT NULL DEFAULT 'PROJECT_ISOLATED',
                provenance_source TEXT NOT NULL,
                provenance_details_json TEXT NOT NULL DEFAULT '{}',
                evidence_refs_json TEXT NOT NULL DEFAULT '[]',
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                idempotency_key TEXT UNIQUE NOT NULL,
                staging_status TEXT NOT NULL DEFAULT 'READY_FOR_REVIEW',
                redaction_applied INTEGER NOT NULL DEFAULT 1,
                validation_passed INTEGER NOT NULL DEFAULT 1,
                evidence_missing INTEGER NOT NULL DEFAULT 0,
                event_timestamp_utc TEXT NOT NULL,
                ingested_at_utc TEXT NOT NULL,
                UNIQUE(session_id, sequence_number),
                UNIQUE(session_id, event_id)
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mcp_sev_sess_seq ON mcp_session_events(session_id, sequence_number ASC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mcp_sev_hash ON mcp_session_events(session_id, payload_sha256)"
        )
        # Ensure audit log table also exists if migrating a fresh test DB
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS mcp_audit_log (
                audit_id TEXT PRIMARY KEY,
                server_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                permission_level TEXT NOT NULL,
                allowed INTEGER NOT NULL,
                status TEXT NOT NULL,
                duration_ms REAL NOT NULL DEFAULT 0.0,
                input_summary TEXT NOT NULL DEFAULT '',
                output_summary TEXT NOT NULL DEFAULT '',
                error_message TEXT,
                timestamp_utc TEXT NOT NULL
            )
            """
        )
        existing = conn.execute(
            "SELECT migration_id FROM mcp_schema_migrations WHERE migration_id = ?",
            (MCP03_MIGRATION_ID,),
        ).fetchone()
        if existing is None:
            conn.execute(
                "INSERT INTO mcp_schema_migrations (migration_id, version, description, applied_at_utc) VALUES (?, ?, ?, ?)",
                (
                    MCP03_MIGRATION_ID,
                    MCP03_MIGRATION_VERSION,
                    "Add isolated opt-in MCP-03 capture session & staging event tables",
                    _utc_now_iso(),
                ),
            )
    return {
        "migration_id": MCP03_MIGRATION_ID,
        "version": MCP03_MIGRATION_VERSION,
        "tables": ["mcp_schema_migrations", "mcp_capture_sessions", "mcp_session_events"],
    }


def rollback_mcp03_migration(memory_store: ExperienceMemoryStore) -> Dict[str, Any]:
    """Cleanly roll back ONLY MCP-03 additive tables without touching prior PEI/CEICLE tables."""
    if getattr(memory_store, "read_only", False):
        raise sqlite3.OperationalError("Cannot rollback MCP-03 migration on a read-only database.")
    with memory_store.lock, memory_store.connection:
        conn = memory_store.connection
        conn.execute("DROP TABLE IF EXISTS mcp_session_events")
        conn.execute("DROP TABLE IF EXISTS mcp_capture_sessions")
        if memory_store.has_table("mcp_schema_migrations"):
            conn.execute(
                "DELETE FROM mcp_schema_migrations WHERE migration_id = ?",
                (MCP03_MIGRATION_ID,),
            )
    return {"rolled_back": MCP03_MIGRATION_ID}


class SessionCaptureStore:
    """Thread-safe SQLite WAL + bounded-queue manager for explicit opt-in MCP-03 capture."""

    def __init__(
        self,
        memory_store: ExperienceMemoryStore,
        *,
        staging_dir: Optional[Path] = None,
        max_queue_depth: int = MAX_QUEUE_DEPTH,
        max_payload_bytes: int = MAX_EVENT_PAYLOAD_BYTES,
    ) -> None:
        self.memory = memory_store
        self.max_queue_depth = max(1, int(max_queue_depth))
        self.max_payload_bytes = max(512, int(max_payload_bytes))
        self.staging_dir = (
            Path(staging_dir)
            if staging_dir is not None
            else (self.memory.db_path.parent / "mcp_session_staging")
        )
        self._lock = threading.RLock()
        self._queues: Dict[str, Deque[QueuedSessionEvent]] = {}
        apply_mcp03_migration(self.memory)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self.recovered_on_startup = self.recover_interrupted_sessions()

    def _audit(
        self,
        *,
        client_id: str,
        tool_name: str,
        permission_level: str,
        allowed: bool,
        status: str,
        duration_ms: float = 0.0,
        input_summary: str = "",
        output_summary: str = "",
        error_message: Optional[str] = None,
    ) -> None:
        from redactor import EventRedactor

        red_in, _ = EventRedactor.redact_text(input_summary[:280])
        red_out, _ = EventRedactor.redact_text(output_summary[:280])
        red_err, _ = EventRedactor.redact_text(error_message or "")
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT INTO mcp_audit_log (
                    audit_id, server_id, tool_name, permission_level, allowed,
                    status, duration_ms, input_summary, output_summary, error_message, timestamp_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"maud_{uuid.uuid4().hex[:12]}",
                    f"devforge_mcp:{client_id}",
                    tool_name,
                    permission_level,
                    1 if allowed else 0,
                    status,
                    float(duration_ms),
                    red_in,
                    red_out,
                    red_err or None,
                    _utc_now_iso(),
                ),
            )

    def _journal_path(self, session_id: str) -> Path:
        return self.staging_dir / f"{session_id}.jsonl"

    def _append_journal(self, item: QueuedSessionEvent) -> None:
        jp = self._journal_path(item.session_id)
        jp.parent.mkdir(parents=True, exist_ok=True)
        with open(jp, "a", encoding="utf-8") as f:
            f.write(json.dumps(item.to_dict(), ensure_ascii=False) + "\n")

    def _row_to_session_dict(self, r: sqlite3.Row) -> Dict[str, Any]:
        sid = str(r["session_id"])
        q_depth = len(self._queues.get(sid, ()))
        return {
            "session_id": sid,
            "client_id": r["client_id"],
            "project_scope": r["project_scope"],
            "isolation_policy": r["isolation_policy"],
            "capture_authorized": bool(r["capture_authorized"]),
            "authorization_note": r["authorization_note"],
            "session_status": r["session_status"],
            "next_sequence_number": int(r["next_sequence_number"]),
            "event_count": int(r["event_count"]),
            "queue_depth": q_depth,
            "completion_summary": r["completion_summary"],
            "unresolved_issues": json.loads(r["unresolved_issues_json"] or "[]"),
            "retention_days": int(r["retention_days"]),
            "deleted": bool(r["deleted_flag"]),
            "created_at_utc": r["created_at_utc"],
            "updated_at_utc": r["updated_at_utc"],
            "ended_at_utc": r["ended_at_utc"],
        }

    def _require_owned_session(self, session_id: str, *, client_id: str) -> sqlite3.Row:
        clean_sid = sanitize_filter_token(session_id, field_name="session_id")
        if not clean_sid:
            raise McpInputSecurityError("session_id is required.")
        with self.memory.lock:
            row = self.memory.connection.execute(
                "SELECT * FROM mcp_capture_sessions WHERE session_id = ? AND deleted_flag = 0",
                (clean_sid,),
            ).fetchone()
        if row is None:
            raise McpInputSecurityError(f"Unknown or deleted capture session: {clean_sid!r}")
        if str(row["client_id"]) != str(client_id):
            self._audit(
                client_id=client_id,
                tool_name="session_ownership_check",
                permission_level="SESSION_WRITE",
                allowed=False,
                status="DENIED_CROSS_CLIENT",
                input_summary=f"session_id={clean_sid}",
                error_message=f"Session owned by {row['client_id']!r}, caller={client_id!r}",
            )
            raise PermissionError(
                f"Client {client_id!r} is not authorized to access session {clean_sid!r}."
            )
        return row

    def start_session(
        self,
        *,
        client_id: str,
        project_scope: str,
        capture_authorized: bool,
        task_summary: str = "",
        authorization_note: str = "",
        isolation_policy: str = "PROJECT_ISOLATED",
        retention_days: int = 90,
        idempotency_key: str = "",
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        if capture_authorized is not True:
            self._audit(
                client_id=client_id,
                tool_name="devforge_session_start",
                permission_level="SESSION_WRITE",
                allowed=False,
                status="DENIED_NO_AUTH",
                error_message="capture_authorized must be explicitly true",
            )
            raise PermissionError("Explicit opt-in authorization failed: capture_authorized must be True.")

        clean_proj = validate_project_scope(project_scope)
        pol = isolation_policy if isolation_policy in ISOLATION_POLICIES else "PROJECT_ISOLATED"
        clean_idem = sanitize_filter_token(idempotency_key, field_name="idempotency_key") or ""

        if clean_idem:
            with self.memory.lock:
                prev = self.memory.connection.execute(
                    "SELECT * FROM mcp_capture_sessions WHERE client_id = ? AND idempotency_key = ? AND deleted_flag = 0",
                    (client_id, clean_idem),
                ).fetchone()
                if prev is not None and prev["session_status"] in ("ACTIVE", "PAUSED"):
                    return self._row_to_session_dict(prev)

        sid = f"msess_{uuid.uuid4().hex[:12]}"
        now_iso = _utc_now_iso()
        auth_note = (authorization_note or f"Explicit user opt-in granted for project {clean_proj}")[:240]
        from redactor import EventRedactor
        red_sum, _ = EventRedactor.redact_text((task_summary or "")[:500])

        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT INTO mcp_capture_sessions (
                    session_id, client_id, project_scope, isolation_policy,
                    capture_authorized, authorization_note, session_status,
                    next_sequence_number, event_count, queue_depth,
                    completion_summary, retention_days, idempotency_key,
                    created_at_utc, updated_at_utc
                ) VALUES (?, ?, ?, ?, 1, ?, 'ACTIVE', 1, 0, 0, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    client_id,
                    clean_proj,
                    pol,
                    auth_note,
                    red_sum,
                    max(1, min(365, int(retention_days))),
                    clean_idem,
                    now_iso,
                    now_iso,
                ),
            )
            row = self.memory.connection.execute(
                "SELECT * FROM mcp_capture_sessions WHERE session_id = ?", (sid,)
            ).fetchone()
        self._audit(
            client_id=client_id,
            tool_name="devforge_session_start",
            permission_level="SESSION_WRITE",
            allowed=True,
            status="ACTIVE",
            duration_ms=(time.perf_counter() - t0) * 1000,
            input_summary=f"project_scope={clean_proj}, policy={pol}",
            output_summary=f"session_id={sid}",
        )
        assert row is not None
        res = self._row_to_session_dict(row)
        res["capture_notice"] = (
            "Explicit opt-in session ACTIVE. Events are staged separately for review and are NOT automatically verified."
        )
        return res

    def pause_session(self, *, session_id: str, client_id: str, reason: str = "") -> Dict[str, Any]:
        row = self._require_owned_session(session_id, client_id=client_id)
        if row["session_status"] in ("ENDED", "CANCELLED"):
            raise McpInputSecurityError(f"Cannot pause session in terminal status {row['session_status']!r}.")
        self.flush_queue(session_id=row["session_id"])
        now_iso = _utc_now_iso()
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                "UPDATE mcp_capture_sessions SET session_status = 'PAUSED', updated_at_utc = ? WHERE session_id = ?",
                (now_iso, row["session_id"]),
            )
            updated = self.memory.connection.execute(
                "SELECT * FROM mcp_capture_sessions WHERE session_id = ?", (row["session_id"],)
            ).fetchone()
        self._audit(
            client_id=client_id,
            tool_name="devforge_session_pause",
            permission_level="SESSION_WRITE",
            allowed=True,
            status="PAUSED",
            input_summary=f"session_id={row['session_id']} reason={reason[:80]}",
        )
        assert updated is not None
        return self._row_to_session_dict(updated)

    def resume_session(
        self,
        *,
        session_id: str,
        client_id: str,
        capture_authorized: bool = False,
    ) -> Dict[str, Any]:
        if capture_authorized is not True:
            raise PermissionError("Explicit authorization (capture_authorized=True) is required to resume session.")
        row = self._require_owned_session(session_id, client_id=client_id)
        if row["session_status"] in ("ENDED", "CANCELLED"):
            raise McpInputSecurityError(
                f"Cannot resume closed/cancelled session {row['session_id']!r}; start a freshly authorized session instead."
            )
        now_iso = _utc_now_iso()
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                "UPDATE mcp_capture_sessions SET session_status = 'ACTIVE', capture_authorized = 1, updated_at_utc = ? WHERE session_id = ?",
                (now_iso, row["session_id"]),
            )
            updated = self.memory.connection.execute(
                "SELECT * FROM mcp_capture_sessions WHERE session_id = ?", (row["session_id"],)
            ).fetchone()
        self._audit(
            client_id=client_id,
            tool_name="devforge_session_resume",
            permission_level="SESSION_WRITE",
            allowed=True,
            status="ACTIVE",
            input_summary=f"session_id={row['session_id']}",
        )
        assert updated is not None
        return self._row_to_session_dict(updated)

    def end_session(
        self,
        *,
        session_id: str,
        client_id: str,
        completion_summary: str = "",
        unresolved_issues: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        row = self._require_owned_session(session_id, client_id=client_id)
        if row["session_status"] == "CANCELLED":
            raise McpInputSecurityError("Session is CANCELLED and cannot be ended.")
        self.flush_queue(session_id=row["session_id"])
        from redactor import EventRedactor

        red_sum, _ = EventRedactor.redact_text((completion_summary or "")[:2000])
        red_issues, _ = EventRedactor.redact_payload(list(unresolved_issues or []))
        now_iso = _utc_now_iso()
        with self.memory.lock, self.memory.connection:
            if row["session_status"] != "ENDED":
                self.memory.connection.execute(
                    """
                    UPDATE mcp_capture_sessions
                    SET session_status = 'ENDED',
                        capture_authorized = 0,
                        completion_summary = CASE WHEN ? != '' THEN ? ELSE completion_summary END,
                        unresolved_issues_json = ?,
                        ended_at_utc = ?,
                        updated_at_utc = ?
                    WHERE session_id = ?
                    """,
                    (
                        red_sum,
                        red_sum,
                        json.dumps(red_issues),
                        now_iso,
                        now_iso,
                        row["session_id"],
                    ),
                )
            updated = self.memory.connection.execute(
                "SELECT * FROM mcp_capture_sessions WHERE session_id = ?", (row["session_id"],)
            ).fetchone()
        self._audit(
            client_id=client_id,
            tool_name="devforge_session_end",
            permission_level="SESSION_WRITE",
            allowed=True,
            status="ENDED",
            input_summary=f"session_id={row['session_id']}",
        )
        assert updated is not None
        return self._row_to_session_dict(updated)

    def cancel_session(
        self,
        *,
        session_id: str,
        client_id: str,
        reason: str = "",
        purge_events: bool = False,
    ) -> Dict[str, Any]:
        row = self._require_owned_session(session_id, client_id=client_id)
        sid = str(row["session_id"])
        with self._lock:
            self._queues.pop(sid, None)
        now_iso = _utc_now_iso()
        deleted_events = 0
        with self.memory.lock, self.memory.connection:
            if purge_events:
                cur = self.memory.connection.execute(
                    "DELETE FROM mcp_session_events WHERE session_id = ?",
                    (sid,),
                )
                deleted_events = int(cur.rowcount or 0)
                self.memory.connection.execute(
                    """
                    UPDATE mcp_capture_sessions
                    SET session_status = 'CANCELLED', capture_authorized = 0,
                        event_count = 0, deleted_flag = 1, ended_at_utc = ?, updated_at_utc = ?
                    WHERE session_id = ?
                    """,
                    (now_iso, now_iso, sid),
                )
            else:
                self.memory.connection.execute(
                    """
                    UPDATE mcp_capture_sessions
                    SET session_status = 'CANCELLED', capture_authorized = 0,
                        ended_at_utc = ?, updated_at_utc = ?
                    WHERE session_id = ?
                    """,
                    (now_iso, now_iso, sid),
                )
        if purge_events and self._journal_path(sid).exists():
            try:
                self._journal_path(sid).unlink()
            except Exception:
                pass
        self._audit(
            client_id=client_id,
            tool_name="devforge_session_cancel",
            permission_level="SESSION_WRITE",
            allowed=True,
            status="CANCELLED",
            input_summary=f"session_id={sid} purge={purge_events} reason={reason[:80]}",
            output_summary=f"deleted_events={deleted_events}",
        )
        return {
            "session_id": sid,
            "session_status": "CANCELLED",
            "purged": bool(purge_events),
            "deleted_events": deleted_events,
        }

    def get_session_status(self, *, session_id: str, client_id: str) -> Dict[str, Any]:
        row = self._require_owned_session(session_id, client_id=client_id)
        return self._row_to_session_dict(row)

    def ingest_event(
        self,
        *,
        client_id: str,
        session_id: str,
        event_id: str,
        sequence_number: int,
        event_type: str,
        timestamp: str,
        project_scope: str,
        payload: Dict[str, Any],
        provenance: Dict[str, Any],
        defer_flush: bool = False,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        row = self._require_owned_session(session_id, client_id=client_id)
        sid = str(row["session_id"])

        # Strict opt-in capture authorization check
        if str(row["session_status"]) != "ACTIVE" or not bool(row["capture_authorized"]):
            self._audit(
                client_id=client_id,
                tool_name="devforge_session_event_ingest",
                permission_level="SESSION_WRITE",
                allowed=False,
                status=f"REJECTED_STATE_{row['session_status']}",
                input_summary=f"session_id={sid} seq={sequence_number}",
                error_message="Session is not ACTIVE/authorized",
            )
            raise PermissionError(
                f"Capture rejected: session {sid!r} status is {row['session_status']!r} (authorized={bool(row['capture_authorized'])})."
            )

        clean_proj = validate_project_scope(project_scope)
        if clean_proj != str(row["project_scope"]):
            raise PermissionError(
                f"Project scope mismatch: event scope {clean_proj!r} does not match session scope {row['project_scope']!r}."
            )

        clean_type = str(event_type or "").strip().upper()
        if clean_type not in SESSION_EVENT_TYPES:
            raise McpInputSecurityError(
                f"Unknown event_type {event_type!r}. Allowed: {SESSION_EVENT_TYPES}"
            )

        clean_eid = sanitize_filter_token(event_id, field_name="event_id")
        if not clean_eid:
            raise McpInputSecurityError("event_id is required.")

        # Validate provenance carefully without ever manufacturing or over-trusting evidence
        if not isinstance(provenance, dict):
            raise McpInputSecurityError("provenance must be a JSON object.")
        prov_src = str(provenance.get("source_type") or "").strip().lower()
        if prov_src not in PROVENANCE_SOURCES:
            raise McpInputSecurityError(
                f"Invalid provenance.source_type {prov_src!r}. Allowed: {PROVENANCE_SOURCES}"
            )
        evidence_refs_raw = provenance.get("evidence_refs") or []
        if not isinstance(evidence_refs_raw, list):
            raise McpInputSecurityError("provenance.evidence_refs must be a list.")
        # Validate any artifact reference strings against traversal / vault paths
        for ref in evidence_refs_raw:
            validate_no_path_traversal(json.dumps(ref, default=str), field_name="provenance.evidence_refs")

        # Stage 1 -> CAPTURED -> REDACTED & VALIDATED (32 KB payload check, hidden reasoning block, redaction)
        scrubbed_payload, red_applied = validate_and_redact_session_payload(
            payload, max_bytes=self.max_payload_bytes
        )
        scrubbed_prov_details, _ = validate_and_redact_session_payload(
            {k: v for k, v in provenance.items() if k != "evidence_refs"},
            max_bytes=8192,
        )
        from redactor import EventRedactor
        red_refs, _ = EventRedactor.redact_payload(evidence_refs_raw)
        payload_hash = _sha256_canonical({"event_type": clean_type, "payload": scrubbed_payload})
        idem_key = f"{sid}:{clean_eid}:{int(sequence_number)}"

        with self._lock:
            q = self._queues.setdefault(sid, deque())
            pending_seqs = [item.sequence_number for item in q]
            pending_eids = {item.event_id for item in q}
            pending_hashes = {item.payload_sha256 for item in q}
            pending_idems = {item.idempotency_key for item in q}

            # Replay / duplicate check across queued + persisted records
            with self.memory.lock:
                dup_row = self.memory.connection.execute(
                    """
                    SELECT event_pk, event_id, sequence_number, idempotency_key
                    FROM mcp_session_events
                    WHERE idempotency_key = ? OR (session_id = ? AND event_id = ?) OR (session_id = ? AND payload_sha256 = ?)
                    LIMIT 1
                    """,
                    (idem_key, sid, clean_eid, sid, payload_hash),
                ).fetchone()
                db_expected_seq = int(
                    self.memory.connection.execute(
                        "SELECT next_sequence_number FROM mcp_capture_sessions WHERE session_id = ?",
                        (sid,),
                    ).fetchone()["next_sequence_number"]
                )

            if dup_row is not None or idem_key in pending_idems or clean_eid in pending_eids or payload_hash in pending_hashes:
                self._audit(
                    client_id=client_id,
                    tool_name="devforge_session_event_ingest",
                    permission_level="SESSION_WRITE",
                    allowed=False,
                    status="REJECTED_DUPLICATE_REPLAY",
                    input_summary=f"session_id={sid} event_id={clean_eid} seq={sequence_number}",
                    error_message="Duplicate event_id, idempotency_key, or identical payload replay",
                )
                raise McpInputSecurityError(
                    f"Duplicate or replayed event rejected for session {sid!r} (event_id={clean_eid!r}, seq={sequence_number})."
                )

            # Sequence validation (strictly monotonic 1..N)
            expected_seq = (max(pending_seqs) + 1) if pending_seqs else db_expected_seq
            if int(sequence_number) != expected_seq:
                self._audit(
                    client_id=client_id,
                    tool_name="devforge_session_event_ingest",
                    permission_level="SESSION_WRITE",
                    allowed=False,
                    status="REJECTED_SEQUENCE_ORDER",
                    input_summary=f"session_id={sid} seq={sequence_number} expected={expected_seq}",
                    error_message=f"Expected sequence_number={expected_seq}, got {sequence_number}",
                )
                raise McpInputSecurityError(
                    f"Out-of-order sequence_number={sequence_number}; expected {expected_seq}."
                )

            # Bounded queue depth guard (max 64)
            if len(q) >= self.max_queue_depth:
                self._audit(
                    client_id=client_id,
                    tool_name="devforge_session_event_ingest",
                    permission_level="SESSION_WRITE",
                    allowed=False,
                    status="REJECTED_QUEUE_FULL",
                    input_summary=f"session_id={sid} queue_depth={len(q)}",
                    error_message=f"Ingestion queue depth cap ({self.max_queue_depth}) reached",
                )
                raise McpInputSecurityError(
                    f"Bounded ingestion queue limit reached ({self.max_queue_depth} events) for session {sid!r}."
                )

            ev_missing = bool(
                clean_type in ("TEST_RESULT", "VERIFICATION_EVIDENCE", "REPAIR_SUMMARY")
                and len(red_refs) == 0
            )
            now_iso = _utc_now_iso()
            item = QueuedSessionEvent(
                event_pk=f"mevt_{uuid.uuid4().hex[:12]}",
                session_id=sid,
                client_id=client_id,
                event_id=clean_eid,
                sequence_number=int(sequence_number),
                event_type=clean_type,
                project_scope=clean_proj,
                isolation_policy=str(row["isolation_policy"]),
                provenance_source=prov_src,
                provenance_details=scrubbed_prov_details,
                evidence_refs=list(red_refs),
                payload=scrubbed_payload,
                payload_sha256=payload_hash,
                idempotency_key=idem_key,
                staging_status="READY_FOR_REVIEW",
                redaction_applied=red_applied,
                validation_passed=True,
                evidence_missing=ev_missing,
                event_timestamp_utc=str(timestamp or now_iso),
                ingested_at_utc=now_iso,
            )

            # Write-ahead redacted JSONL stage before DB flush for interrupted recovery
            self._append_journal(item)
            q.append(item)

        flush_res = {"flushed": 0, "queued_remaining": len(self._queues.get(sid, ()))}
        if not defer_flush:
            flush_res = self.flush_queue(session_id=sid)

        self._audit(
            client_id=client_id,
            tool_name="devforge_session_event_ingest",
            permission_level="SESSION_WRITE",
            allowed=True,
            status="STAGED_READY_FOR_REVIEW",
            duration_ms=(time.perf_counter() - t0) * 1000,
            input_summary=f"session_id={sid} type={clean_type} seq={sequence_number}",
            output_summary=f"event_pk={item.event_pk} flushed={flush_res['flushed']}",
        )
        return {
            "accepted": True,
            "event_pk": item.event_pk,
            "event_id": item.event_id,
            "session_id": sid,
            "sequence_number": item.sequence_number,
            "event_type": item.event_type,
            "staging_lifecycle_trace": ["CAPTURED", "REDACTED", "VALIDATED", "READY_FOR_REVIEW"],
            "staging_status": item.staging_status,
            "provenance_source": item.provenance_source,
            "claim_trust_note": (
                "Staged observation awaiting MCP-04 independent review; not automatically converted into VERIFIED knowledge or TechnologyRegistry promotion."
            ),
            "redaction_applied": item.redaction_applied,
            "validation_passed": item.validation_passed,
            "evidence_missing": item.evidence_missing,
            "payload_sha256": item.payload_sha256,
            "queued_remaining": flush_res["queued_remaining"],
        }

    def flush_queue(self, *, session_id: str) -> Dict[str, Any]:
        """Atomically persist queued staged events into SQLite WAL."""
        with self._lock:
            q = self._queues.get(session_id)
            if not q:
                return {"flushed": 0, "queued_remaining": 0}
            flushed = 0
            with self.memory.lock, self.memory.connection:
                conn = self.memory.connection
                while q:
                    item = q[0]
                    exists = conn.execute(
                        "SELECT event_pk FROM mcp_session_events WHERE idempotency_key = ?",
                        (item.idempotency_key,),
                    ).fetchone()
                    if exists is None:
                        conn.execute(
                            """
                            INSERT INTO mcp_session_events (
                                event_pk, session_id, client_id, event_id, sequence_number,
                                event_type, project_scope, isolation_policy, provenance_source,
                                provenance_details_json, evidence_refs_json, payload_json,
                                payload_sha256, idempotency_key, staging_status,
                                redaction_applied, validation_passed, evidence_missing,
                                event_timestamp_utc, ingested_at_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                item.event_pk,
                                item.session_id,
                                item.client_id,
                                item.event_id,
                                item.sequence_number,
                                item.event_type,
                                item.project_scope,
                                item.isolation_policy,
                                item.provenance_source,
                                json.dumps(item.provenance_details, ensure_ascii=False),
                                json.dumps(item.evidence_refs, ensure_ascii=False),
                                json.dumps(item.payload, ensure_ascii=False),
                                item.payload_sha256,
                                item.idempotency_key,
                                item.staging_status,
                                1 if item.redaction_applied else 0,
                                1 if item.validation_passed else 0,
                                1 if item.evidence_missing else 0,
                                item.event_timestamp_utc,
                                item.ingested_at_utc,
                            ),
                        )
                        conn.execute(
                            """
                            UPDATE mcp_capture_sessions
                            SET next_sequence_number = MAX(next_sequence_number, ? + 1),
                                event_count = (SELECT COUNT(*) FROM mcp_session_events WHERE session_id = ?),
                                queue_depth = 0,
                                updated_at_utc = ?
                            WHERE session_id = ?
                            """,
                            (item.sequence_number, item.session_id, _utc_now_iso(), item.session_id),
                        )
                        flushed += 1
                    q.popleft()
            return {"flushed": flushed, "queued_remaining": len(q)}

    def flush_all(self) -> int:
        """Flush all pending in-memory session queues cleanly on graceful shutdown."""
        total = 0
        with self._lock:
            sids = list(self._queues.keys())
        for sid in sids:
            total += int(self.flush_queue(session_id=sid).get("flushed", 0))
        return total

    def recover_interrupted_sessions(self) -> int:
        """Idempotently replay unpersisted staging JSONL events after an unexpected restart."""
        if not self.staging_dir.exists():
            return 0
        recovered = 0
        for jp in sorted(self.staging_dir.glob("msess_*.jsonl")):
            try:
                lines = jp.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            for line in lines:
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                    sid = str(obj["session_id"])
                    idem = str(obj["idempotency_key"])
                except Exception:
                    continue
                with self.memory.lock:
                    sess = self.memory.connection.execute(
                        "SELECT session_id, deleted_flag FROM mcp_capture_sessions WHERE session_id = ?",
                        (sid,),
                    ).fetchone()
                    if sess is None or bool(sess["deleted_flag"]):
                        continue
                    exists = self.memory.connection.execute(
                        "SELECT event_pk FROM mcp_session_events WHERE idempotency_key = ?",
                        (idem,),
                    ).fetchone()
                    if exists is not None:
                        continue
                    with self.memory.connection:
                        self.memory.connection.execute(
                            """
                            INSERT INTO mcp_session_events (
                                event_pk, session_id, client_id, event_id, sequence_number,
                                event_type, project_scope, isolation_policy, provenance_source,
                                provenance_details_json, evidence_refs_json, payload_json,
                                payload_sha256, idempotency_key, staging_status,
                                redaction_applied, validation_passed, evidence_missing,
                                event_timestamp_utc, ingested_at_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                obj["event_pk"],
                                sid,
                                obj["client_id"],
                                obj["event_id"],
                                int(obj["sequence_number"]),
                                obj["event_type"],
                                obj["project_scope"],
                                obj.get("isolation_policy", "PROJECT_ISOLATED"),
                                obj["provenance_source"],
                                json.dumps(obj.get("provenance_details") or {}, ensure_ascii=False),
                                json.dumps(obj.get("evidence_refs") or [], ensure_ascii=False),
                                json.dumps(obj.get("payload") or {}, ensure_ascii=False),
                                obj["payload_sha256"],
                                idem,
                                obj.get("staging_status", "READY_FOR_REVIEW"),
                                1 if obj.get("redaction_applied", True) else 0,
                                1 if obj.get("validation_passed", True) else 0,
                                1 if obj.get("evidence_missing", False) else 0,
                                obj["event_timestamp_utc"],
                                obj["ingested_at_utc"],
                            ),
                        )
                        self.memory.connection.execute(
                            """
                            UPDATE mcp_capture_sessions
                            SET next_sequence_number = MAX(next_sequence_number, ? + 1),
                                event_count = (SELECT COUNT(*) FROM mcp_session_events WHERE session_id = ?),
                                updated_at_utc = ?
                            WHERE session_id = ?
                            """,
                            (int(obj["sequence_number"]), sid, _utc_now_iso(), sid),
                        )
                        recovered += 1
        return recovered

    def list_sessions(
        self,
        *,
        client_id: str,
        project_scope: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 20,
    ) -> List[Dict[str, Any]]:
        clauses = ["client_id = ?", "deleted_flag = 0"]
        params: List[Any] = [client_id]
        if project_scope:
            clean_p = validate_project_scope(project_scope)
            clauses.append("project_scope = ?")
            params.append(clean_p)
        if status:
            st = str(status).strip().upper()
            if st not in SESSION_STATES:
                raise McpInputSecurityError(f"Invalid session status filter: {status!r}")
            clauses.append("session_status = ?")
            params.append(st)
        sql = (
            f"SELECT * FROM mcp_capture_sessions WHERE {' AND '.join(clauses)} "
            "ORDER BY created_at_utc DESC LIMIT ?"
        )
        params.append(max(1, min(50, int(limit))))
        with self.memory.lock:
            rows = self.memory.connection.execute(sql, tuple(params)).fetchall()
        return [self._row_to_session_dict(r) for r in rows]

    def get_session_events(
        self,
        *,
        session_id: str,
        client_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> List[Dict[str, Any]]:
        row = self._require_owned_session(session_id, client_id=client_id)
        sid = str(row["session_id"])
        with self.memory.lock:
            rows = self.memory.connection.execute(
                """
                SELECT * FROM mcp_session_events
                WHERE session_id = ?
                ORDER BY sequence_number ASC
                LIMIT ? OFFSET ?
                """,
                (sid, max(1, min(100, int(limit))), max(0, int(offset))),
            ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            out.append(
                {
                    "event_pk": r["event_pk"],
                    "session_id": r["session_id"],
                    "client_id": r["client_id"],
                    "event_id": r["event_id"],
                    "sequence_number": int(r["sequence_number"]),
                    "event_type": r["event_type"],
                    "project_scope": r["project_scope"],
                    "isolation_policy": r["isolation_policy"],
                    "provenance_source": r["provenance_source"],
                    "provenance_details": json.loads(r["provenance_details_json"] or "{}"),
                    "evidence_refs": json.loads(r["evidence_refs_json"] or "[]"),
                    "payload": json.loads(r["payload_json"] or "{}"),
                    "payload_sha256": r["payload_sha256"],
                    "staging_status": r["staging_status"],
                    "redaction_applied": bool(r["redaction_applied"]),
                    "validation_passed": bool(r["validation_passed"]),
                    "evidence_missing": bool(r["evidence_missing"]),
                    "event_timestamp_utc": r["event_timestamp_utc"],
                    "ingested_at_utc": r["ingested_at_utc"],
                }
            )
        return out

    def get_session_summary(self, *, session_id: str, client_id: str) -> Dict[str, Any]:
        sess = self.get_session_status(session_id=session_id, client_id=client_id)
        events = self.get_session_events(session_id=session_id, client_id=client_id, limit=100, offset=0)
        by_type: Dict[str, int] = {}
        by_prov: Dict[str, int] = {}
        by_staging: Dict[str, int] = {}
        ev_missing_cnt = 0
        red_cnt = 0
        for e in events:
            by_type[e["event_type"]] = by_type.get(e["event_type"], 0) + 1
            by_prov[e["provenance_source"]] = by_prov.get(e["provenance_source"], 0) + 1
            by_staging[e["staging_status"]] = by_staging.get(e["staging_status"], 0) + 1
            if e["evidence_missing"]:
                ev_missing_cnt += 1
            if e["redaction_applied"]:
                red_cnt += 1
        return {
            "session": sess,
            "total_persisted_events": len(events),
            "events_by_type": by_type,
            "events_by_provenance": by_prov,
            "events_by_staging_status": by_staging,
            "redacted_event_count": red_cnt,
            "events_missing_evidence": ev_missing_cnt,
            "learning_review_state": "AWAITING_MCP04_REVIEW",
            "note": "MCP-03 stages observable events only; knowledge extraction and capability promotion require MCP-04.",
        }

    def purge_retention(self, *, client_id: str, older_than_days: int = 90) -> Dict[str, Any]:
        """Delete closed/cancelled session records older than retention window for this client."""
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, int(older_than_days)))).isoformat()
        with self.memory.lock, self.memory.connection:
            old_rows = self.memory.connection.execute(
                """
                SELECT session_id FROM mcp_capture_sessions
                WHERE client_id = ? AND session_status IN ('ENDED', 'CANCELLED') AND updated_at_utc < ?
                """,
                (client_id, cutoff),
            ).fetchall()
            sids = [str(r["session_id"]) for r in old_rows]
            for sid in sids:
                self.memory.connection.execute("DELETE FROM mcp_session_events WHERE session_id = ?", (sid,))
                self.memory.connection.execute(
                    "UPDATE mcp_capture_sessions SET deleted_flag = 1, event_count = 0 WHERE session_id = ?",
                    (sid,),
                )
        for sid in sids:
            jp = self._journal_path(sid)
            if jp.exists():
                try:
                    jp.unlink()
                except Exception:
                    pass
        return {"purged_sessions": len(sids), "session_ids": sids}
