"""
DEVFORGE DF-SWARM-001 Stage 2 — Structured Append-Only Agent Communication Board.

Follows DevForge's zero-trust MCP-03 / EventRedactor controls:
  - Strict task isolation and correlation/parent IDs
  - Blocks hidden chain-of-thought (`chain_of_thought`, `thinking_tokens`, etc.)
  - Redacts accidental bearer tokens/passwords/home paths before persistence
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import sqlite3
import threading
from typing import Any, Dict, FrozenSet, List, Optional
import uuid

from redactor import EventRedactor

from .consent import ScopedDataFilter
from .models import SwarmValidationError, utc_now_iso


VALID_MESSAGE_TYPES: FrozenSet[str] = frozenset(
    {
        "TASK_ASSIGNED",
        "TASK_ACCEPTED",
        "TASK_STARTED",
        "PROGRESS_UPDATE",
        "EVIDENCE_SUBMITTED",
        "QUESTION",
        "BLOCKED",
        "RESULT_READY",
        "VERIFICATION_REQUESTED",
        "VERIFICATION_RESULT",
        "TASK_FAILED",
        "TASK_CANCELLED",
    }
)

_FORBIDDEN_PAYLOAD_KEYS: FrozenSet[str] = frozenset(
    {
        "chain_of_thought",
        "thinking_tokens",
        "hidden_reasoning",
        "internal_monologue",
        "raw_conversation_dump",
        "ambient_transcript",
    }
)


@dataclass(frozen=True)
class SwarmMessage:
    message_id: str
    task_id: str
    source_agent_id: str
    target_agent_id: str
    message_type: str
    payload: Dict[str, Any]
    correlation_id: str
    parent_message_id: Optional[str] = None
    status: str = "DELIVERED"
    timestamp: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _sanitize_payload(payload: Any) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise SwarmValidationError("Swarm message payload must be a JSON object dictionary.")
    for k in payload:
        if str(k).strip().lower() in _FORBIDDEN_PAYLOAD_KEYS:
            raise SwarmValidationError(f"Prohibited chain-of-thought payload key rejected: {k!r}")
    raw = json.dumps(payload)
    if len(raw.encode("utf-8")) > 32768:
        raise SwarmValidationError("Swarm message payload exceeds 32 KB bound.")
    scrubbed, _ = EventRedactor.redact_text(raw)
    scrubbed, _ = ScopedDataFilter.redact_secrets(scrubbed)
    clean_obj = json.loads(scrubbed)
    for k, v in list(clean_obj.items()):
        if isinstance(v, dict):
            clean_obj[k] = _sanitize_payload(v)
    return clean_obj


class SwarmCommunicationBoard:
    """Append-only SQLite-backed task-isolated message board."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        lock: threading.RLock,
        valid_agent_checker: Any,
        valid_task_checker: Any,
    ) -> None:
        self._conn = connection
        self._lock = lock
        self._is_valid_agent = valid_agent_checker
        self._is_valid_task = valid_task_checker

    def post(
        self,
        *,
        task_id: str,
        source_agent_id: str,
        target_agent_id: str,
        message_type: str,
        payload: Dict[str, Any],
        correlation_id: Optional[str] = None,
        parent_message_id: Optional[str] = None,
        status: str = "DELIVERED",
    ) -> SwarmMessage:
        if not self._is_valid_task(task_id):
            raise SwarmValidationError(f"Cannot post message to unknown task_id {task_id!r}.")
        for aid_role, aid in (("source_agent_id", source_agent_id), ("target_agent_id", target_agent_id)):
            if aid not in ("system", "user") and not self._is_valid_agent(aid):
                raise SwarmValidationError(f"Invalid registered {aid_role}: {aid!r}")
        if message_type not in VALID_MESSAGE_TYPES:
            raise SwarmValidationError(f"Unsupported Swarm message_type: {message_type!r}")
        clean_payload = _sanitize_payload(payload)
        msg = SwarmMessage(
            message_id=f"smsg_{uuid.uuid4().hex[:12]}",
            task_id=task_id,
            source_agent_id=source_agent_id,
            target_agent_id=target_agent_id,
            message_type=message_type,
            payload=clean_payload,
            correlation_id=correlation_id or f"corr_{task_id}",
            parent_message_id=parent_message_id,
            status=status,
            timestamp=utc_now_iso(),
        )
        with self._lock, self._conn:
            if parent_message_id is not None:
                p_row = self._conn.execute(
                    "SELECT task_id FROM swarm_messages WHERE message_id = ?",
                    (parent_message_id,),
                ).fetchone()
                if p_row is None or p_row["task_id"] != task_id:
                    raise SwarmValidationError(
                        f"Cross-task or invalid parent_message_id {parent_message_id!r} for task {task_id!r}."
                    )
            self._conn.execute(
                """
                INSERT INTO swarm_messages (
                    message_id, task_id, source_agent_id, target_agent_id,
                    message_type, payload_json, correlation_id, parent_message_id, status, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    msg.message_id,
                    msg.task_id,
                    msg.source_agent_id,
                    msg.target_agent_id,
                    msg.message_type,
                    json.dumps(msg.payload),
                    msg.correlation_id,
                    msg.parent_message_id,
                    msg.status,
                    msg.timestamp,
                ),
            )
        return msg

    def list_messages(self, task_id: str, *, after_seq: int = 0) -> List[SwarmMessage]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT rowid, * FROM swarm_messages
                WHERE task_id = ? AND rowid > ?
                ORDER BY rowid ASC
                """,
                (task_id, int(after_seq)),
            ).fetchall()
            return [
                SwarmMessage(
                    message_id=r["message_id"],
                    task_id=r["task_id"],
                    source_agent_id=r["source_agent_id"],
                    target_agent_id=r["target_agent_id"],
                    message_type=r["message_type"],
                    payload=json.loads(r["payload_json"]),
                    correlation_id=r["correlation_id"],
                    parent_message_id=r["parent_message_id"],
                    status=r["status"],
                    timestamp=r["timestamp"],
                )
                for r in rows
            ]
