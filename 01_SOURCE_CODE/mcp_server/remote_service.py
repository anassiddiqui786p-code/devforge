"""
DEVFORGE MCP-06 Track III — Official-Only Remote MCP Service Adapter

Security boundaries:
  - NEVER reads or mounts local personal PEI (`ceicle_memory.db`), signing vault, or user workspaces
  - Serves approved Layer-A official knowledge strictly via OfficialKnowledgeHolder (`?mode=ro`)
  - Optional tenant-scoped contributor submissions isolated by `(org_id, sub)` in separate remote DB
  - Strict separation from local administrative tools (`learning_curate`, export, key vault)
  - Scope & role enforcement per tool and resource
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
import uuid
from typing import Any, Dict, List, Optional, Tuple

from pei.official_knowledge_store import OfficialKnowledgeStore
from pei.official_trust_roots import TrustRootRing
from pei.official_update_manager import OfficialKnowledgeHolder
from pei.technology_registry import TechnologyRegistry
from pydantic import BaseModel, Field

from .auth import PrincipalContext, RemoteAuthorizationError, RemoteTokenStore, redact_auth_secrets
from .security import (
    MAX_EVENT_PAYLOAD_BYTES,
    McpInputSecurityError,
    sanitize_filter_token,
    sanitize_output_payload,
    sanitize_query_text,
    validate_and_redact_session_payload,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_remote_tenant_db_path() -> Path:
    return Path.home() / ".devforge_admin" / "remote_tenant_state.db"


class RemoteSearchInput(BaseModel):
    query: str = Field(..., min_length=2, max_length=1000)
    language: Optional[str] = None
    framework: Optional[str] = None
    include_cautions: bool = True
    max_items: int = Field(default=5, ge=1, le=15)


class RemoteGetRecordInput(BaseModel):
    record_id: str = Field(..., min_length=2, max_length=128)


class RemoteTechnologiesInput(BaseModel):
    tech_name_or_id: Optional[str] = None
    category: Optional[str] = None


class RemoteSubmitCandidateInput(BaseModel):
    org_id: Optional[str] = None
    title: str = Field(..., min_length=3, max_length=200)
    language: str = Field(default="", max_length=64)
    framework: str = Field(default="", max_length=120)
    payload: Dict[str, Any]


class RemoteListOrgSubmissionsInput(BaseModel):
    org_id: Optional[str] = None
    limit: int = Field(default=20, ge=1, le=50)


@dataclass(frozen=True)
class RemoteToolSpec:
    name: str
    description: str
    required_scope: str
    model_cls: type[BaseModel] | None

    def input_schema(self) -> Dict[str, Any]:
        if self.model_cls is None:
            return {"type": "object", "properties": {}, "additionalProperties": False}
        return self.model_cls.model_json_schema()


REMOTE_TOOL_SPECS: Tuple[RemoteToolSpec, ...] = (
    RemoteToolSpec(
        name="devforge_remote_status",
        description="Inspect installed Official DevForge KB release version, trust state, and authenticated caller summary.",
        required_scope="mcp:read",
        model_cls=None,
    ),
    RemoteToolSpec(
        name="devforge_remote_search_official",
        description="Search sanitized Official DevForge Knowledge & technical cautions (never accesses personal PEI).",
        required_scope="mcp:read",
        model_cls=RemoteSearchInput,
    ),
    RemoteToolSpec(
        name="devforge_remote_get_official_record",
        description="Retrieve a single approved Official DevForge record and its compatibility limitations.",
        required_scope="mcp:read",
        model_cls=RemoteGetRecordInput,
    ),
    RemoteToolSpec(
        name="devforge_remote_get_technologies",
        description="Inspect Official DevForge Technology Registry capabilities and runtime-verification scope.",
        required_scope="mcp:read",
        model_cls=RemoteTechnologiesInput,
    ),
    RemoteToolSpec(
        name="devforge_remote_list_releases",
        description="Retrieve Official KB release metadata and compatibility policy.",
        required_scope="mcp:read",
        model_cls=None,
    ),
    RemoteToolSpec(
        name="devforge_remote_submit_candidate",
        description="Submit a redacted DISCOVERED candidate scoped strictly to the caller's organization (no self-approval).",
        required_scope="mcp:contribute",
        model_cls=RemoteSubmitCandidateInput,
    ),
    RemoteToolSpec(
        name="devforge_remote_list_org_submissions",
        description="List staged submissions scoped strictly to the caller's organization tenant.",
        required_scope="mcp:read",
        model_cls=RemoteListOrgSubmissionsInput,
    ),
    RemoteToolSpec(
        name="devforge_remote_admin_audit_summary",
        description="Inspect redacted remote gateway security audit events (OWNER_ADMIN only).",
        required_scope="mcp:admin",
        model_cls=None,
    ),
)

REMOTE_RESOURCES: Tuple[Dict[str, str], ...] = (
    {
        "uri": "devforge://official/release",
        "name": "Official Knowledge Release Metadata",
        "description": "Active Official DevForge KB release version, revision, key_id, and compatibility status.",
        "mime_type": "application/json",
    },
    {
        "uri": "devforge://official/catalog/technologies",
        "name": "Official Technology Capabilities",
        "description": "Verified & evaluated technology capability matrix from Layer A.",
        "mime_type": "application/json",
    },
    {
        "uri": "devforge://official/catalog/patterns",
        "name": "Official Cross-Project Patterns",
        "description": "Sanitized official cross-project engineering patterns from Layer A.",
        "mime_type": "application/json",
    },
    {
        "uri": "devforge://official/policy",
        "name": "Remote MCP Privacy & Isolation Policy",
        "description": "Remote service official-only boundary & zero-personal-PEI policy.",
        "mime_type": "text/markdown",
    },
)

_ISOLATED_POLICIES = frozenset({"PROJECT_ISOLATED", "GOVERNANCE_ISOLATED", "BUSINESS_DOMAIN_ISOLATED", "PRIVATE_OWNER"})


class RemoteOfficialMcpService:
    """
    Remote MCP service strictly scoped to Layer-A Official Knowledge + tenant-isolated staging.
    Has ZERO handle to personal `ceicle_memory.db` and exposes ZERO local admin tools.
    """

    def __init__(
        self,
        *,
        official_root: Optional[Path] = None,
        trust_ring: Optional[TrustRootRing] = None,
        token_store: RemoteTokenStore,
        tenant_db_path: Optional[Path] = None,
        busy_timeout_ms: int = 10000,
    ) -> None:
        self.official_holder = OfficialKnowledgeHolder(
            official_root=official_root,
            trust_ring=trust_ring,
            busy_timeout_ms=busy_timeout_ms,
        )
        self.token_store = token_store
        self.tenant_db_path = Path(tenant_db_path) if tenant_db_path is not None else default_remote_tenant_db_path()
        self.tenant_db_path.parent.mkdir(parents=True, exist_ok=True)
        self._tenant_lock = threading.RLock()
        self._tool_map = {t.name: t for t in REMOTE_TOOL_SPECS}
        self._resource_uris = {r["uri"] for r in REMOTE_RESOURCES}
        self._init_tenant_db()

    def _connect_tenant(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.tenant_db_path), timeout=10.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA journal_mode=WAL;")
        return con

    def _init_tenant_db(self) -> None:
        with self._tenant_lock:
            con = self._connect_tenant()
            try:
                con.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS remote_tenant_submissions (
                        submission_id TEXT PRIMARY KEY,
                        org_id TEXT NOT NULL,
                        submitted_by_sub TEXT NOT NULL,
                        client_id TEXT NOT NULL,
                        title TEXT NOT NULL,
                        language TEXT NOT NULL DEFAULT '',
                        framework TEXT NOT NULL DEFAULT '',
                        payload_redacted_json TEXT NOT NULL,
                        lifecycle_state TEXT NOT NULL DEFAULT 'DISCOVERED' CHECK (lifecycle_state = 'DISCOVERED'),
                        created_at_utc TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_rts_org ON remote_tenant_submissions(org_id, created_at_utc);
                    """
                )
                con.commit()
            finally:
                con.close()

    def close(self) -> None:
        self.official_holder.close()

    def list_tools_for_principal(self, principal: PrincipalContext) -> List[RemoteToolSpec]:
        return [t for t in REMOTE_TOOL_SPECS if principal.has_scope(t.required_scope)]

    def invoke_tool(
        self,
        principal: PrincipalContext,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if principal.role == "PUBLIC_VISITOR":
            raise RemoteAuthorizationError("Authenticated principal required.")
        spec = self._tool_map.get(name)
        if spec is None:
            self.token_store.log_audit_event(
                action="tool_call", tool_or_route=name, outcome="UNKNOWN_OR_LOCAL_TOOL_DENIED",
                status_code=403, principal=principal, detail="Tool unavailable on remote MCP surface",
            )
            raise McpInputSecurityError(f"Unknown or unpermitted remote MCP tool: {name!r}")
        if not principal.has_scope(spec.required_scope):
            self.token_store.log_audit_event(
                action="tool_call", tool_or_route=name, outcome="INSUFFICIENT_SCOPE",
                status_code=403, principal=principal, detail=f"Requires {spec.required_scope}",
            )
            raise RemoteAuthorizationError(f"Missing required scope {spec.required_scope!r} for {name!r}.")

        raw_args = arguments if arguments is not None else {}
        if not isinstance(raw_args, dict):
            raise McpInputSecurityError("Tool arguments must be a JSON object.")

        self.official_holder.refresh_if_needed()

        if name == "devforge_remote_status":
            off = self.official_holder.get_status_snapshot()
            payload = {
                "service": "devforge-remote-official-mcp",
                "remote_personal_pei_access": False,
                "official_knowledge": off,
                "principal": principal.to_safe_dict(),
            }
            self.token_store.log_audit_event(action="tool_call", tool_or_route=name, outcome="OK", status_code=200, principal=principal)
            return sanitize_output_payload(payload, include_untrusted_notice=False)

        if name == "devforge_remote_search_official":
            inp = RemoteSearchInput.model_validate(raw_args)
            res = self._search_official(inp)
            self.token_store.log_audit_event(action="tool_call", tool_or_route=name, outcome="OK", status_code=200, principal=principal)
            return sanitize_output_payload(res, include_untrusted_notice=True)

        if name == "devforge_remote_get_official_record":
            inp_r = RemoteGetRecordInput.model_validate(raw_args)
            res = self._get_official_record(inp_r.record_id)
            self.token_store.log_audit_event(action="tool_call", tool_or_route=name, outcome="OK", status_code=200, principal=principal)
            return sanitize_output_payload(res, include_untrusted_notice=True)

        if name == "devforge_remote_get_technologies":
            inp_t = RemoteTechnologiesInput.model_validate(raw_args)
            res = self._get_official_technologies(inp_t)
            self.token_store.log_audit_event(action="tool_call", tool_or_route=name, outcome="OK", status_code=200, principal=principal)
            return sanitize_output_payload(res, include_untrusted_notice=False)

        if name == "devforge_remote_list_releases":
            off = self.official_holder.get_status_snapshot()
            store = self.official_holder.get_store()
            meta = dict(store.metadata) if store is not None else {}
            payload = {"status": off, "bundle_metadata": meta}
            self.token_store.log_audit_event(action="tool_call", tool_or_route=name, outcome="OK", status_code=200, principal=principal)
            return sanitize_output_payload(payload, include_untrusted_notice=False)

        if name == "devforge_remote_submit_candidate":
            inp_s = RemoteSubmitCandidateInput.model_validate(raw_args)
            if inp_s.org_id and inp_s.org_id != principal.org_id:
                self.token_store.log_audit_event(
                    action="tool_call", tool_or_route=name, outcome="TENANT_MISMATCH_DENIED",
                    status_code=403, principal=principal, detail="Cross-tenant submission rejected",
                )
                raise RemoteAuthorizationError("Cross-tenant submission rejected: org_id does not match principal.")
            clean_title = sanitize_query_text(inp_s.title, max_len=200)
            lang = sanitize_filter_token(inp_s.language, field_name="language") or ""
            fw = sanitize_filter_token(inp_s.framework, field_name="framework") or ""
            clean_payload, _ = validate_and_redact_session_payload(inp_s.payload, max_bytes=MAX_EVENT_PAYLOAD_BYTES)
            sub_id = f"sub_{uuid.uuid4().hex[:12]}"
            now_ts = _utc_now_iso()
            with self._tenant_lock:
                con = self._connect_tenant()
                try:
                    with con:
                        con.execute(
                            """
                            INSERT INTO remote_tenant_submissions (
                                submission_id, org_id, submitted_by_sub, client_id, title,
                                language, framework, payload_redacted_json, lifecycle_state, created_at_utc
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'DISCOVERED', ?)
                            """,
                            (
                                sub_id,
                                principal.org_id,
                                principal.sub,
                                principal.client_id,
                                clean_title,
                                lang,
                                fw,
                                json.dumps(clean_payload, ensure_ascii=False),
                                now_ts,
                            ),
                        )
                finally:
                    con.close()
            self.token_store.log_audit_event(action="tool_call", tool_or_route=name, outcome="SUBMITTED_DISCOVERED", status_code=200, principal=principal)
            return sanitize_output_payload(
                {
                    "submission_id": sub_id,
                    "org_id": principal.org_id,
                    "lifecycle_state": "DISCOVERED",
                    "auto_promoted_to_official": False,
                },
                include_untrusted_notice=False,
            )

        if name == "devforge_remote_list_org_submissions":
            inp_l = RemoteListOrgSubmissionsInput.model_validate(raw_args)
            if inp_l.org_id and inp_l.org_id != principal.org_id and principal.role != "OWNER_ADMIN":
                self.token_store.log_audit_event(
                    action="tool_call", tool_or_route=name, outcome="TENANT_BOUNDARY_DENIED",
                    status_code=403, principal=principal, detail="Cross-tenant read denied",
                )
                raise RemoteAuthorizationError("Cross-tenant isolation: cannot read submissions from another organization.")
            target_org = inp_l.org_id or principal.org_id
            with self._tenant_lock:
                con = self._connect_tenant()
                try:
                    rows = con.execute(
                        """
                        SELECT submission_id, org_id, submitted_by_sub, title, language, framework,
                               payload_redacted_json, lifecycle_state, created_at_utc
                        FROM remote_tenant_submissions
                        WHERE org_id = ?
                        ORDER BY created_at_utc DESC LIMIT ?
                        """,
                        (target_org, inp_l.limit),
                    ).fetchall()
                finally:
                    con.close()
            items = [dict(r) for r in rows]
            self.token_store.log_audit_event(action="tool_call", tool_or_route=name, outcome="OK", status_code=200, principal=principal)
            return sanitize_output_payload({"org_id": target_org, "submissions": items}, include_untrusted_notice=True)

        if name == "devforge_remote_admin_audit_summary":
            if principal.role != "OWNER_ADMIN":
                raise RemoteAuthorizationError("OWNER_ADMIN role required.")
            events = self.token_store.list_audit_events(limit=50)
            self.token_store.log_audit_event(action="tool_call", tool_or_route=name, outcome="OK", status_code=200, principal=principal)
            return sanitize_output_payload({"audit_events": events, "count": len(events)}, include_untrusted_notice=False)

        raise McpInputSecurityError(f"Unhandled remote tool: {name!r}")

    def read_resource(self, principal: PrincipalContext, uri: str) -> Tuple[str, str]:
        if principal.role == "PUBLIC_VISITOR" or not principal.has_scope("mcp:read"):
            raise RemoteAuthorizationError("Missing mcp:read permission for remote resources.")
        clean_uri = str(uri or "").strip()
        if clean_uri not in self._resource_uris:
            self.token_store.log_audit_event(
                action="resource_read", tool_or_route=clean_uri, outcome="UNAUTHORIZED_RESOURCE",
                status_code=403, principal=principal,
            )
            raise McpInputSecurityError(f"Resource not exposed by remote official MCP service: {clean_uri!r}")

        self.official_holder.refresh_if_needed()
        store = self.official_holder.get_store()

        if clean_uri == "devforge://official/release":
            data = {
                "status": self.official_holder.get_status_snapshot(),
                "metadata": dict(store.metadata) if store is not None else {},
                "remote_personal_pei_access": False,
            }
            return json.dumps(sanitize_output_payload(data, include_untrusted_notice=False), indent=2), "application/json"

        if clean_uri == "devforge://official/catalog/technologies":
            data = self._get_official_technologies(RemoteTechnologiesInput())
            return json.dumps(sanitize_output_payload(data, include_untrusted_notice=False), indent=2), "application/json"

        if clean_uri == "devforge://official/catalog/patterns":
            pats: List[Dict[str, Any]] = []
            if store is not None and store.memory.has_table("pei_cross_project_patterns"):
                with store.memory.lock:
                    rows = store.memory.connection.execute(
                        "SELECT pattern_id, title, domain_area, common_principle, applicability_conditions, verification_status FROM pei_cross_project_patterns LIMIT 25"
                    ).fetchall()
                    pats = [dict(r) for r in rows]
            return json.dumps(sanitize_output_payload({"patterns": pats}, include_untrusted_notice=True), indent=2), "application/json"

        policy = "\n".join(
            [
                "# DevForge Remote Official MCP Security Policy",
                "- Remote access serves ONLY verified, signed Layer-A Official Knowledge.",
                "- Personal user PEI databases (`ceicle_memory.db`), signing vaults, and local workspaces are strictly inaccessible remotely.",
                "- Cross-tenant contributor submissions are isolated per `org_id` and remain `DISCOVERED` until Owner approval.",
            ]
        )
        return policy, "text/markdown"

    def _search_official(self, inp: RemoteSearchInput) -> Dict[str, Any]:
        store = self.official_holder.get_store()
        if store is None:
            return {"installed": False, "items": [], "cautions": [], "note": "No active Official KB installed on remote host."}
        query = sanitize_query_text(inp.query)
        lang = (sanitize_filter_token(inp.language, field_name="language") or "").lower()
        fw = (sanitize_filter_token(inp.framework, field_name="framework") or "").lower()

        # Tokenize safely for LIKE/FTS matching over Official Layer A DB (?mode=ro)
        tokens = [t.lower() for t in query.split() if len(t) >= 2][:6]
        with store.memory.lock:
            rows = store.memory.connection.execute(
                """
                SELECT e.*, u.isolation_policy, u.applicable_scope, u.evidence_status,
                       u.verification_scope, u.known_limitations_json, u.is_caution
                FROM experiences e
                LEFT JOIN pei_unified_knowledge_model u ON u.knowledge_id = e.experience_id
                ORDER BY e.experience_id
                """
            ).fetchall()

        matched: List[Tuple[int, Dict[str, Any]]] = []
        cautions: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            pol = str(d.get("isolation_policy") or "STANDARD").upper()
            if pol in _ISOLATED_POLICIES:
                continue
            if lang and d.get("language", "").lower() != lang:
                continue
            if fw and d.get("framework", "").lower() != fw:
                continue
            blob = " ".join(
                str(d.get(k) or "").lower()
                for k in ("title", "problem_description", "solution_summary", "knowledge_content", "language", "framework")
            )
            hits = sum(1 for tok in tokens if tok in blob)
            if hits == 0 and tokens:
                continue
            item = {
                "experience_id": d["experience_id"],
                "title": d["title"],
                "language": d["language"],
                "framework": d["framework"],
                "verification_status": d["verification_status"],
                "evidence_status": d.get("evidence_status") or "",
                "verification_scope": d.get("verification_scope") or "",
                "known_limitations": json.loads(d.get("known_limitations_json") or "[]"),
                "problem_description": d["problem_description"],
                "solution_summary": d["solution_summary"],
                "knowledge_content": d["knowledge_content"],
                "knowledge_layer": "OFFICIAL",
                "official_release_version": store.metadata.get("kb_release_version", ""),
            }
            if int(d.get("is_caution") or d.get("is_failed_approach") or 0) == 1:
                if inp.include_cautions:
                    cautions.append(item)
            else:
                matched.append((hits, item))

        matched.sort(key=lambda x: (-x[0], x[1]["experience_id"]))
        return {
            "installed": True,
            "official_release_version": store.metadata.get("kb_release_version", ""),
            "items": [m[1] for m in matched[: inp.max_items]],
            "cautions": cautions[: inp.max_items],
        }

    def _get_official_record(self, record_id: str) -> Dict[str, Any]:
        clean_id = sanitize_filter_token(record_id, field_name="record_id", max_len=128)
        if not clean_id:
            raise McpInputSecurityError("record_id is required.")
        store = self.official_holder.get_store()
        if store is None:
            return {"found": False, "reason": "No active Official KB installed."}
        with store.memory.lock:
            row = store.memory.connection.execute(
                """
                SELECT e.*, u.isolation_policy, u.applicable_scope, u.evidence_status,
                       u.verification_scope, u.known_limitations_json
                FROM experiences e
                LEFT JOIN pei_unified_knowledge_model u ON u.knowledge_id = e.experience_id
                WHERE e.experience_id = ?
                """,
                (clean_id,),
            ).fetchone()
        if row is None:
            return {"found": False, "record_id": clean_id}
        d = dict(row)
        if str(d.get("isolation_policy") or "").upper() in _ISOLATED_POLICIES:
            raise RemoteAuthorizationError("Record blocked by isolation policy.")
        return {
            "found": True,
            "record_id": clean_id,
            "title": d["title"],
            "language": d["language"],
            "framework": d["framework"],
            "verification_status": d["verification_status"],
            "evidence_status": d.get("evidence_status") or "",
            "verification_scope": d.get("verification_scope") or "",
            "known_limitations": json.loads(d.get("known_limitations_json") or "[]"),
            "knowledge_content": d["knowledge_content"],
            "knowledge_layer": "OFFICIAL",
        }

    def _get_official_technologies(self, inp: RemoteTechnologiesInput) -> Dict[str, Any]:
        store = self.official_holder.get_store()
        if store is None or not store.memory.has_table("technology_registry"):
            return {"installed": store is not None, "technologies": []}
        reg = TechnologyRegistry(store.memory)
        profiles = reg.get_all_capability_profiles(category=inp.category)
        if inp.tech_name_or_id:
            q = (sanitize_filter_token(inp.tech_name_or_id, field_name="tech_name_or_id") or "").lower()
            profiles = [p for p in profiles if q in str(p.get("tech_id", "")).lower() or q in str(p.get("name", "")).lower()]
        for p in profiles:
            p["knowledge_layer"] = "OFFICIAL"
        return {"installed": True, "technologies": profiles}
