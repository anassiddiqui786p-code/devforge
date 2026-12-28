"""
DEVFORGE MCP-05 Part 2 (Phase 2B) — Transactional Revision Coherency

Provides a single authoritative SQLite WAL revision watermark (`pei_knowledge_revisions`)
shared across DevForge Desktop, PEI modules, and the MCP Server without separate databases
or server restarts.

Every relevant mutation increments its scope revision atomically inside the SAME SQLite
transaction via BOTH native AFTER INSERT/UPDATE/DELETE triggers (guaranteeing legacy write
paths never miss a bump) and explicit provenance recording where callers supply context.
Failed or rolled-back transactions leave revisions untouched.
"""

from __future__ import annotations

from datetime import datetime, timezone
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Tuple


MCP05P2_2B_MIGRATION_ID = "mcp05p2_v1_revisions"

REVISION_SCOPES: Tuple[str, ...] = (
    "knowledge",
    "technology_registry",
    "competence",
    "dataset_curation",
    "reports",
    "external_discoveries",
)

# Maps monitored SQLite tables -> revision scope
_TABLE_SCOPE_MAP: Dict[str, str] = {
    "experiences": "knowledge",
    "architecture_decision_records": "knowledge",
    "debugging_sessions": "knowledge",
    "pei_unified_knowledge_model": "knowledge",
    "pei_cross_project_patterns": "knowledge",
    "pei_knowledge_relationships": "knowledge",
    "technology_registry": "technology_registry",
    "tech_version_competence": "competence",
    "mcp_practical_evaluations": "competence",
    "pei_language_candidates": "dataset_curation",
    "post_project_learning_reports": "reports",
    "mcp_external_discoveries": "external_discoveries",
    "mcp_acquisition_runs": "external_discoveries",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _existing_tables(conn: sqlite3.Connection) -> set[str]:
    return {
        str(r[0])
        for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }


def ensure_revision_schema_and_triggers(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Create `pei_knowledge_revisions`, seed scopes, and attach atomic triggers to all present monitored tables."""
    now_iso = _utc_now_iso()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS pei_knowledge_revisions (
            scope TEXT PRIMARY KEY,
            revision INTEGER NOT NULL DEFAULT 1,
            last_mutated_at_utc TEXT NOT NULL,
            mutation_provenance TEXT NOT NULL DEFAULT 'initial_seed'
        )
        """
    )
    for scope in REVISION_SCOPES:
        conn.execute(
            """
            INSERT OR IGNORE INTO pei_knowledge_revisions (scope, revision, last_mutated_at_utc, mutation_provenance)
            VALUES (?, 1, ?, 'initial_seed')
            """,
            (scope, now_iso),
        )

    tables = _existing_tables(conn)
    triggers_attached = 0
    for tbl, scope in _TABLE_SCOPE_MAP.items():
        if tbl not in tables:
            continue
        for op in ("INSERT", "UPDATE", "DELETE"):
            trig_name = f"trg_rev_{tbl}_{op.lower()}"
            conn.execute(
                f"""
                CREATE TRIGGER IF NOT EXISTS {trig_name}
                AFTER {op} ON {tbl}
                BEGIN
                    UPDATE pei_knowledge_revisions
                    SET revision = revision + 1,
                        last_mutated_at_utc = strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
                        mutation_provenance = '{tbl}.{op.lower()}'
                    WHERE scope = '{scope}';
                END;
                """
            )
            triggers_attached += 1

    return {
        "scopes": list(REVISION_SCOPES),
        "triggers_attached": triggers_attached,
    }


def sync_revision_triggers_if_active(conn: sqlite3.Connection) -> Dict[str, Any]:
    """
    Re-attach any missing revision triggers for newly created monitored tables
    whenever `pei_knowledge_revisions` is already active on the database.
    Safe and idempotent; never forces `pei_knowledge_revisions` creation onto
    databases where MCP-05P2 revisions were rolled back or never enabled.
    """
    if "pei_knowledge_revisions" not in _existing_tables(conn):
        return {"synced": False, "triggers_attached": 0}
    res = ensure_revision_schema_and_triggers(conn)
    return {"synced": True, **res}


def apply_mcp05p2_revisions_migration(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Idempotent additive migration registering `mcp05p2_v1_revisions`."""
    res = ensure_revision_schema_and_triggers(conn)
    tables = _existing_tables(conn)
    if "mcp_schema_migrations" in tables:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(mcp_schema_migrations)").fetchall()}
        if {"migration_id", "version", "description", "applied_at_utc"}.issubset(cols):
            conn.execute(
                """
                INSERT OR IGNORE INTO mcp_schema_migrations (migration_id, version, description, applied_at_utc)
                VALUES (?, ?, ?, ?)
                """,
                (
                    MCP05P2_2B_MIGRATION_ID,
                    1,
                    "Phase 2B shared transactional revision coherency watermark and atomic triggers",
                    _utc_now_iso(),
                ),
            )
    return {"migration_id": MCP05P2_2B_MIGRATION_ID, "applied": True, **res}


def rollback_mcp05p2_revisions_migration(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Reversible rollback dropping revision triggers & `pei_knowledge_revisions` without touching data tables."""
    for tbl in _TABLE_SCOPE_MAP:
        for op in ("insert", "update", "delete"):
            conn.execute(f"DROP TRIGGER IF EXISTS trg_rev_{tbl}_{op}")
    conn.execute("DROP TABLE IF EXISTS pei_knowledge_revisions")
    if "mcp_schema_migrations" in _existing_tables(conn):
        conn.execute(
            "DELETE FROM mcp_schema_migrations WHERE migration_id = ?",
            (MCP05P2_2B_MIGRATION_ID,),
        )
    return {"migration_id": MCP05P2_2B_MIGRATION_ID, "rolled_back": True}


def record_revision_provenance_in_tx(
    conn: sqlite3.Connection,
    *,
    scope: str,
    provenance: str,
) -> None:
    """
    Update `mutation_provenance` inside the caller's already-open transaction
    (safe when triggers already incremented `revision`). Never opens a separate autocommit.
    """
    if scope not in REVISION_SCOPES:
        return
    if "pei_knowledge_revisions" not in _existing_tables(conn):
        return
    conn.execute(
        """
        UPDATE pei_knowledge_revisions
        SET last_mutated_at_utc = ?, mutation_provenance = ?
        WHERE scope = ?
        """,
        (_utc_now_iso(), str(provenance or "transaction")[:180], scope),
    )


def read_revisions(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Read current revision snapshot safely (works in ?mode=ro read-only WAL connections)."""
    if "pei_knowledge_revisions" not in _existing_tables(conn):
        return {
            "available": False,
            "revisions": {s: 0 for s in REVISION_SCOPES},
            "details": {},
        }
    rows = conn.execute(
        "SELECT scope, revision, last_mutated_at_utc, mutation_provenance FROM pei_knowledge_revisions ORDER BY scope ASC"
    ).fetchall()
    rev_map: Dict[str, int] = {}
    details: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        sc = str(r["scope"])
        rev_map[sc] = int(r["revision"])
        details[sc] = {
            "revision": int(r["revision"]),
            "last_mutated_at_utc": str(r["last_mutated_at_utc"]),
            "mutation_provenance": str(r["mutation_provenance"]),
        }
    return {
        "available": True,
        "revisions": rev_map,
        "details": details,
        "shared_db_mode": "sqlite_wal",
    }
