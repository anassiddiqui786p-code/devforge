"""
DEVFORGE DF-SWARM-001 Stage 1 — Persistent Agent & Capability Registry

Stores logical agent definitions, evidence-gated capability transitions, and
audit history in an isolated SQLite WAL database (`~/.devforge/swarm_runtime.db`)
while integrating read-only with `TechnologyRegistry`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional

from inference.config_schema import DEFAULT_BASE_MODEL_ID, STAGE14B5_MODEL_KEY

from .models import (
    ALLOWED_CAPABILITY_TRANSITIONS,
    CapabilityLifecycleState,
    CapabilityRecord,
    LogicalAgentDefinition,
    PermissionProfile,
    ProviderCompatibilityMeta,
    ResourceClassification,
    SwarmRegistryError,
    SwarmValidationError,
    utc_now_iso,
    validate_identifier,
)
from .tech_bridge import TechnologyRegistryBridge


def default_swarm_db_path() -> Path:
    env_path = str(os.environ.get("DEVFORGE_SWARM_DB") or "").strip()
    if env_path:
        return Path(env_path)
    return Path.home() / ".devforge" / "swarm_runtime.db"


class AgentCapabilityRegistry:
    """Authoritative SQLite WAL registry for Stage 1 Swarm logical agents & capabilities."""

    def __init__(
        self,
        db_path: Optional[Path] = None,
        *,
        tech_bridge: Optional[TechnologyRegistryBridge] = None,
        seed_defaults: bool = True,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else default_swarm_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.tech_bridge = tech_bridge or TechnologyRegistryBridge()
        self._lock = threading.RLock()
        self.connection = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA journal_mode=WAL;")
        self.connection.execute("PRAGMA foreign_keys=ON;")
        self.connection.execute("PRAGMA busy_timeout=5000;")
        self._init_schema()
        if seed_defaults:
            self.seed_default_logical_agents()

    def close(self) -> None:
        with self._lock:
            try:
                self.connection.close()
            except Exception:
                pass

    def _init_schema(self) -> None:
        with self._lock, self.connection:
            self.connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS swarm_agents (
                    agent_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    description TEXT NOT NULL,
                    capabilities_json TEXT NOT NULL,
                    supported_task_types_json TEXT NOT NULL,
                    supported_technologies_json TEXT NOT NULL,
                    required_tools_json TEXT NOT NULL,
                    model_requirement TEXT NOT NULL,
                    provider_compatibility_json TEXT NOT NULL,
                    minimum_resource_profile TEXT NOT NULL,
                    permission_profile_json TEXT NOT NULL,
                    max_concurrency INTEGER NOT NULL,
                    verification_policy TEXT NOT NULL,
                    capability_status TEXT NOT NULL,
                    evidence_references_json TEXT NOT NULL,
                    version TEXT NOT NULL,
                    enabled INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_swarm_agents_role_status
                    ON swarm_agents(role, capability_status, enabled);

                CREATE TABLE IF NOT EXISTS swarm_capability_audit_log (
                    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    capability_id TEXT NOT NULL,
                    from_status TEXT NOT NULL,
                    to_status TEXT NOT NULL,
                    evidence_references_json TEXT NOT NULL,
                    notes TEXT NOT NULL DEFAULT '',
                    changed_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _row_to_agent(row: sqlite3.Row) -> LogicalAgentDefinition:
        return LogicalAgentDefinition(
            agent_id=row["agent_id"],
            display_name=row["display_name"],
            role=row["role"],
            description=row["description"],
            capabilities=[CapabilityRecord.from_dict(c) for c in json.loads(row["capabilities_json"])],
            supported_task_types=json.loads(row["supported_task_types_json"]),
            supported_technologies=json.loads(row["supported_technologies_json"]),
            required_tools=json.loads(row["required_tools_json"]),
            model_requirement=row["model_requirement"],
            provider_compatibility=ProviderCompatibilityMeta.from_dict(json.loads(row["provider_compatibility_json"])),
            minimum_resource_profile=ResourceClassification(row["minimum_resource_profile"]),
            permission_profile=PermissionProfile.from_dict(json.loads(row["permission_profile_json"])),
            max_concurrency=int(row["max_concurrency"]),
            verification_policy=row["verification_policy"],
            capability_status=CapabilityLifecycleState(row["capability_status"]),
            evidence_references=json.loads(row["evidence_references_json"]),
            version=row["version"],
            enabled=bool(row["enabled"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def register_agent(self, agent: LogicalAgentDefinition, *, strict_tech: bool = False) -> LogicalAgentDefinition:
        if not isinstance(agent, LogicalAgentDefinition):
            raise SwarmValidationError("Expected LogicalAgentDefinition instance.")
        if strict_tech and agent.supported_technologies:
            self.tech_bridge.validate_technology_ids(agent.supported_technologies, strict=True)
        with self._lock, self.connection:
            exists = self.connection.execute(
                "SELECT 1 FROM swarm_agents WHERE agent_id = ?", (agent.agent_id,)
            ).fetchone()
            if exists:
                raise SwarmRegistryError(f"Duplicate agent_id rejected: {agent.agent_id!r}")
            self._insert_or_replace_locked(agent)
            self.connection.execute(
                """
                INSERT INTO swarm_capability_audit_log (
                    agent_id, capability_id, from_status, to_status, evidence_references_json, notes, changed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    agent.agent_id,
                    "__agent__",
                    "NEW",
                    agent.capability_status.value,
                    json.dumps(agent.evidence_references),
                    f"Registered logical role {agent.role!r} v{agent.version}",
                    utc_now_iso(),
                ),
            )
        return self.get_agent(agent.agent_id)  # type: ignore[return-value]

    def _insert_or_replace_locked(self, agent: LogicalAgentDefinition) -> None:
        self.connection.execute(
            """
            INSERT OR REPLACE INTO swarm_agents (
                agent_id, display_name, role, description, capabilities_json,
                supported_task_types_json, supported_technologies_json, required_tools_json,
                model_requirement, provider_compatibility_json, minimum_resource_profile,
                permission_profile_json, max_concurrency, verification_policy,
                capability_status, evidence_references_json, version, enabled, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                agent.agent_id,
                agent.display_name,
                agent.role,
                agent.description,
                json.dumps([c.to_dict() for c in agent.capabilities]),
                json.dumps(list(agent.supported_task_types)),
                json.dumps(list(agent.supported_technologies)),
                json.dumps(list(agent.required_tools)),
                agent.model_requirement,
                json.dumps(agent.provider_compatibility.to_dict()),
                agent.minimum_resource_profile.value,
                json.dumps(agent.permission_profile.to_dict()),
                int(agent.max_concurrency),
                agent.verification_policy,
                agent.capability_status.value,
                json.dumps(list(agent.evidence_references)),
                agent.version,
                1 if agent.enabled else 0,
                agent.created_at,
                agent.updated_at,
            ),
        )

    def get_agent(self, agent_id: str) -> Optional[LogicalAgentDefinition]:
        with self._lock:
            row = self.connection.execute(
                "SELECT * FROM swarm_agents WHERE agent_id = ?", (agent_id,)
            ).fetchone()
            return self._row_to_agent(row) if row else None

    def list_agents(self, *, enabled_only: bool = False, role: Optional[str] = None) -> List[LogicalAgentDefinition]:
        clauses: List[str] = []
        params: List[Any] = []
        if enabled_only:
            clauses.append("enabled = 1 AND capability_status != ?")
            params.append(CapabilityLifecycleState.DISABLED.value)
        if role:
            clauses.append("LOWER(role) = LOWER(?)")
            params.append(role)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self._lock:
            rows = self.connection.execute(
                f"SELECT * FROM swarm_agents {where_sql} ORDER BY agent_id ASC", tuple(params)
            ).fetchall()
            return [self._row_to_agent(r) for r in rows]

    def update_agent_metadata(
        self,
        agent_id: str,
        *,
        display_name: Optional[str] = None,
        description: Optional[str] = None,
        supported_technologies: Optional[List[str]] = None,
        enabled: Optional[bool] = None,
        max_concurrency: Optional[int] = None,
        strict_tech: bool = False,
    ) -> LogicalAgentDefinition:
        with self._lock, self.connection:
            existing = self.get_agent(agent_id)
            if existing is None:
                raise SwarmRegistryError(f"Unknown agent_id: {agent_id!r}")
            new_techs = list(supported_technologies) if supported_technologies is not None else existing.supported_technologies
            if strict_tech and new_techs:
                self.tech_bridge.validate_technology_ids(new_techs, strict=True)
            updated = LogicalAgentDefinition(
                agent_id=existing.agent_id,
                display_name=display_name if display_name is not None else existing.display_name,
                role=existing.role,
                description=description if description is not None else existing.description,
                capabilities=existing.capabilities,
                supported_task_types=existing.supported_task_types,
                supported_technologies=new_techs,
                required_tools=existing.required_tools,
                model_requirement=existing.model_requirement,
                provider_compatibility=existing.provider_compatibility,
                minimum_resource_profile=existing.minimum_resource_profile,
                permission_profile=existing.permission_profile,
                max_concurrency=max_concurrency if max_concurrency is not None else existing.max_concurrency,
                verification_policy=existing.verification_policy,
                capability_status=existing.capability_status,
                evidence_references=existing.evidence_references,
                version=existing.version,
                enabled=enabled if enabled is not None else existing.enabled,
                created_at=existing.created_at,
                updated_at=utc_now_iso(),
            )
            self._insert_or_replace_locked(updated)
            return updated

    @staticmethod
    def validate_lifecycle_transition(
        current: CapabilityLifecycleState,
        target: CapabilityLifecycleState,
        *,
        evidence_references: Optional[List[str]] = None,
    ) -> None:
        if current == target:
            raise SwarmValidationError(f"Lifecycle state is already {current.value}.")
        allowed = ALLOWED_CAPABILITY_TRANSITIONS.get(current, frozenset())
        if target not in allowed:
            raise SwarmValidationError(
                f"Illegal capability lifecycle transition: {current.value} -> {target.value} (allowed: {sorted(s.value for s in allowed)})."
            )
        if target == CapabilityLifecycleState.VERIFIED and not [
            e for e in (evidence_references or []) if str(e).strip()
        ]:
            raise SwarmValidationError(
                "Transitioning to VERIFIED requires non-empty traceable evidence_references."
            )

    def transition_capability_status(
        self,
        agent_id: str,
        target_status: CapabilityLifecycleState,
        *,
        capability_id: Optional[str] = None,
        evidence_references: Optional[List[str]] = None,
        notes: str = "",
    ) -> LogicalAgentDefinition:
        """Evidence-gated auditable lifecycle transition preserving historical evidence references."""
        with self._lock, self.connection:
            existing = self.get_agent(agent_id)
            if existing is None:
                raise SwarmRegistryError(f"Unknown agent_id: {agent_id!r}")
            new_ev = list(dict.fromkeys([*existing.evidence_references, *(evidence_references or [])]))

            if capability_id is None:
                self.validate_lifecycle_transition(
                    existing.capability_status,
                    target_status,
                    evidence_references=new_ev,
                )
                prev_state = existing.capability_status
                updated = LogicalAgentDefinition(
                    **{
                        **existing.to_dict(),
                        "capabilities": existing.capabilities,
                        "provider_compatibility": existing.provider_compatibility,
                        "minimum_resource_profile": existing.minimum_resource_profile,
                        "permission_profile": existing.permission_profile,
                        "capability_status": target_status,
                        "evidence_references": new_ev,
                        "updated_at": utc_now_iso(),
                    }
                )
            else:
                validate_identifier(capability_id, field_name="capability_id")
                found = False
                new_caps: List[CapabilityRecord] = []
                prev_state = CapabilityLifecycleState.DISCOVERED
                for cap in existing.capabilities:
                    if cap.capability_id == capability_id:
                        found = True
                        prev_state = cap.status
                        merged_cap_ev = list(dict.fromkeys([*cap.evidence_references, *(evidence_references or [])]))
                        self.validate_lifecycle_transition(
                            cap.status,
                            target_status,
                            evidence_references=merged_cap_ev,
                        )
                        new_caps.append(
                            CapabilityRecord(
                                capability_id=cap.capability_id,
                                description=cap.description,
                                status=target_status,
                                evidence_references=merged_cap_ev,
                                supported_technologies=cap.supported_technologies,
                                updated_at=utc_now_iso(),
                            )
                        )
                    else:
                        new_caps.append(cap)
                if not found:
                    raise SwarmRegistryError(f"Capability {capability_id!r} not found on agent {agent_id!r}.")
                updated = LogicalAgentDefinition(
                    **{
                        **existing.to_dict(),
                        "capabilities": new_caps,
                        "provider_compatibility": existing.provider_compatibility,
                        "minimum_resource_profile": existing.minimum_resource_profile,
                        "permission_profile": existing.permission_profile,
                        "capability_status": existing.capability_status,
                        "evidence_references": new_ev,
                        "updated_at": utc_now_iso(),
                    }
                )

            self._insert_or_replace_locked(updated)
            self.connection.execute(
                """
                INSERT INTO swarm_capability_audit_log (
                    agent_id, capability_id, from_status, to_status, evidence_references_json, notes, changed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    agent_id,
                    capability_id or "__agent__",
                    prev_state.value,
                    target_status.value,
                    json.dumps(new_ev),
                    notes,
                    utc_now_iso(),
                ),
            )
            return updated

    def get_capabilities_by_agent(self, agent_id: str) -> List[CapabilityRecord]:
        ag = self.get_agent(agent_id)
        return list(ag.capabilities) if ag else []

    def get_capabilities_by_technology(
        self,
        tech_id: str,
        *,
        verified_only: bool = False,
    ) -> List[Dict[str, Any]]:
        matches: List[Dict[str, Any]] = []
        for ag in self.list_agents(enabled_only=verified_only):
            if ag.capability_status == CapabilityLifecycleState.DISABLED:
                continue
            for cap in ag.capabilities:
                if cap.status == CapabilityLifecycleState.DISABLED:
                    continue
                if tech_id in cap.supported_technologies or tech_id in ag.supported_technologies:
                    if verified_only and (
                        cap.status != CapabilityLifecycleState.VERIFIED
                        or ag.capability_status != CapabilityLifecycleState.VERIFIED
                    ):
                        continue
                    matches.append({
                        "agent_id": ag.agent_id,
                        "role": ag.role,
                        "capability": cap.to_dict(),
                        "agent_status": ag.capability_status.value,
                    })
        return matches

    def get_capabilities_by_task_type(
        self,
        task_type: str,
        *,
        verified_only: bool = False,
    ) -> List[LogicalAgentDefinition]:
        target = str(task_type or "").strip().lower()
        out: List[LogicalAgentDefinition] = []
        for ag in self.list_agents(enabled_only=verified_only):
            if ag.capability_status == CapabilityLifecycleState.DISABLED:
                continue
            if verified_only and ag.capability_status != CapabilityLifecycleState.VERIFIED:
                continue
            if target in [t.lower() for t in ag.supported_task_types]:
                out.append(ag)
        return out

    def is_capability_verified(self, agent_id: str, capability_id: Optional[str] = None) -> bool:
        ag = self.get_agent(agent_id)
        if ag is None or not ag.enabled or ag.capability_status != CapabilityLifecycleState.VERIFIED:
            return False
        if not ag.evidence_references:
            return False
        if capability_id is None:
            return True
        for cap in ag.capabilities:
            if cap.capability_id == capability_id:
                return cap.status == CapabilityLifecycleState.VERIFIED and bool(cap.evidence_references)
        return False

    def is_agent_enabled(self, agent_id: str) -> bool:
        ag = self.get_agent(agent_id)
        return bool(ag and ag.enabled and ag.capability_status != CapabilityLifecycleState.DISABLED)

    def get_capability_evidence_references(self, agent_id: str, capability_id: Optional[str] = None) -> List[str]:
        ag = self.get_agent(agent_id)
        if ag is None:
            return []
        refs = list(ag.evidence_references)
        for cap in ag.capabilities:
            if capability_id is None or cap.capability_id == capability_id:
                refs.extend(cap.evidence_references)
        return list(dict.fromkeys(refs))

    def get_audit_history(self, agent_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            if agent_id:
                rows = self.connection.execute(
                    "SELECT * FROM swarm_capability_audit_log WHERE agent_id = ? ORDER BY audit_id ASC",
                    (agent_id,),
                ).fetchall()
            else:
                rows = self.connection.execute(
                    "SELECT * FROM swarm_capability_audit_log ORDER BY audit_id ASC"
                ).fetchall()
            return [dict(r) for r in rows]

    def seed_default_logical_agents(self) -> None:
        """Seed the 8 Stage 1 logical roles with strictly honest conservative status & permissions."""
        shared_provider_14b5 = ProviderCompatibilityMeta(
            requires_llm=True,
            supported_provider_categories=["local", "consented_remote", "compatible_self_hosted"],
            compatible_model_keys=[STAGE14B5_MODEL_KEY, "qwen25_coder_1_5b_base"],
            requires_adapter_key=STAGE14B5_MODEL_KEY,
            expected_base_model=DEFAULT_BASE_MODEL_ID,
            compatible_remote_providers=["devforge_coder_remote_kaggle"],
            adapter_compatibility_verified=True,
        )
        shared_provider_llm = ProviderCompatibilityMeta(
            requires_llm=True,
            supported_provider_categories=["local", "consented_remote", "compatible_self_hosted"],
            compatible_model_keys=[STAGE14B5_MODEL_KEY, "qwen25_coder_1_5b_base"],
            compatible_remote_providers=["devforge_coder_remote_kaggle", "gemini", "openai", "claude", "deepseek", "ollama"],
            adapter_compatibility_verified=False,
        )
        deterministic_provider = ProviderCompatibilityMeta(
            requires_llm=False,
            supported_provider_categories=["local"],
            compatible_model_keys=[],
            compatible_remote_providers=[],
            adapter_compatibility_verified=False,
        )

        seeds = [
            LogicalAgentDefinition(
                agent_id="agent_coordinator",
                display_name="Swarm Coordinator",
                role="coordinator",
                description="Coordinates engineering workflows, assigns roles, tracks state without unconstrained writes.",
                capabilities=[
                    CapabilityRecord(
                        capability_id="task_coordination",
                        description="Coordinate multi-step engineering workflows via append-only message board",
                        status=CapabilityLifecycleState.PRACTISED,
                        evidence_references=["Stage0:ProjectOrchestrator:verified_in_stage16c"],
                    ),
                ],
                supported_task_types=["coordination", "multi_step", "planning"],
                supported_technologies=["lang_python"],
                required_tools=["board_post", "board_read"],
                model_requirement="none_or_shared_gateway",
                provider_compatibility=shared_provider_llm,
                minimum_resource_profile=ResourceClassification.LIGHTWEIGHT,
                permission_profile=PermissionProfile(
                    profile_name="coordinator_restricted",
                    filesystem_scope="workspace_read",
                    network_scope="local_ipc",
                    allowed_tools=["board_post", "board_read", "workspace_inspect"],
                    read_only=True,
                ),
                max_concurrency=1,
                verification_policy="independent_verifier_signoff_required",
                capability_status=CapabilityLifecycleState.PRACTISED,
                evidence_references=["Stage0:ProjectOrchestrator"],
            ),
            LogicalAgentDefinition(
                agent_id="agent_planner",
                display_name="Engineering Planner",
                role="planner",
                description="Analyses requirements, identifies dependencies, and proposes bounded execution sequences.",
                capabilities=[
                    CapabilityRecord(
                        capability_id="engineering_planning",
                        description="Decompose tasks into dependency-checked atomic steps",
                        status=CapabilityLifecycleState.PRACTISED,
                        evidence_references=["01_SOURCE_CODE/pei/planner.py"],
                        supported_technologies=["lang_python", "fw_fastapi", "db_sqlite"],
                    ),
                ],
                supported_task_types=["planning", "architecture", "multi_step"],
                supported_technologies=["lang_python", "fw_fastapi", "db_sqlite"],
                required_tools=["workspace_inspect", "pei_retrieve"],
                model_requirement="shared_gateway_optional",
                provider_compatibility=shared_provider_llm,
                minimum_resource_profile=ResourceClassification.LIGHTWEIGHT,
                permission_profile=PermissionProfile(
                    profile_name="planner_readonly",
                    filesystem_scope="workspace_read",
                    network_scope="none",
                    allowed_tools=["workspace_inspect", "pei_retrieve"],
                    read_only=True,
                ),
                max_concurrency=1,
                verification_policy="plan_validation_dag_acyclic",
                capability_status=CapabilityLifecycleState.PRACTISED,
                evidence_references=["01_SOURCE_CODE/pei/planner.py"],
            ),
            LogicalAgentDefinition(
                agent_id="agent_researcher",
                display_name="Knowledge & Research Specialist",
                role="researcher",
                description="Retrieves PEI, Official Knowledge, and documentation safely within consent rules.",
                capabilities=[
                    CapabilityRecord(
                        capability_id="pei_knowledge_retrieval",
                        description="Dual-layer FTS5 knowledge retrieval across Official KB and Personal PEI",
                        status=CapabilityLifecycleState.VERIFIED,
                        evidence_references=["tests/test_mcp_06_t1_5_dual_layer_integration.py"],
                        supported_technologies=["lang_python", "lang_php", "fw_fastapi", "db_sqlite"],
                    ),
                ],
                supported_task_types=["research", "documentation", "architecture"],
                supported_technologies=["lang_python", "lang_php", "fw_fastapi", "db_sqlite"],
                required_tools=["pei_retrieve", "official_kb_search"],
                model_requirement="none_or_shared_gateway",
                provider_compatibility=shared_provider_llm,
                minimum_resource_profile=ResourceClassification.LIGHTWEIGHT,
                permission_profile=PermissionProfile(
                    profile_name="researcher_scoped",
                    filesystem_scope="workspace_read",
                    network_scope="consented_remote",
                    allowed_tools=["pei_retrieve", "official_kb_search", "workspace_inspect"],
                    read_only=True,
                ),
                max_concurrency=2,
                verification_policy="evidence_citation_required",
                capability_status=CapabilityLifecycleState.VERIFIED,
                evidence_references=["tests/test_mcp_06_t1_5_dual_layer_integration.py"],
            ),
            LogicalAgentDefinition(
                agent_id="agent_coder",
                display_name="DevForge Code Specialist (14B.5)",
                role="coder",
                description="Implements authorized tasks using Stage 14B.5 coding intelligence and verified capabilities.",
                capabilities=[
                    CapabilityRecord(
                        capability_id="code_generation_and_edit",
                        description="Generate and apply code edits under workspace boundaries",
                        status=CapabilityLifecycleState.PRACTISED,
                        evidence_references=["tests/test_stage165b_kaggle_remote_coder.py"],
                        supported_technologies=["lang_python", "fw_fastapi", "db_sqlite"],
                    ),
                ],
                supported_task_types=["code_generation", "code_modification", "multi_step"],
                supported_technologies=["lang_python", "fw_fastapi", "db_sqlite"],
                required_tools=["workspace_read", "workspace_write"],
                model_requirement="devforge_14b5_shared_runtime",
                provider_compatibility=shared_provider_14b5,
                minimum_resource_profile=ResourceClassification.HEAVY,
                permission_profile=PermissionProfile(
                    profile_name="coder_workspace_scoped",
                    filesystem_scope="workspace_write",
                    network_scope="none",
                    allowed_tools=["workspace_read", "workspace_write"],
                    read_only=False,
                    can_modify_files=True,
                ),
                max_concurrency=1,
                verification_policy="syntax_security_and_independent_verifier",
                capability_status=CapabilityLifecycleState.PRACTISED,
                evidence_references=["tests/test_stage165b_kaggle_remote_coder.py"],
            ),
            LogicalAgentDefinition(
                agent_id="agent_debugger",
                display_name="Root-Cause Debugger",
                role="debugger",
                description="Analyses failure logs, test errors, and proposes/applies root-cause fixes.",
                capabilities=[
                    CapabilityRecord(
                        capability_id="root_cause_debugging",
                        description="Analyse errors and separate confirmed root causes from hypotheses",
                        status=CapabilityLifecycleState.PRACTISED,
                        evidence_references=["01_SOURCE_CODE/pei/debugging_intelligence.py"],
                        supported_technologies=["lang_python", "db_sqlite"],
                    ),
                ],
                supported_task_types=["debugging", "code_modification"],
                supported_technologies=["lang_python", "db_sqlite"],
                required_tools=["workspace_read", "workspace_write", "log_inspect"],
                model_requirement="devforge_14b5_shared_runtime",
                provider_compatibility=shared_provider_14b5,
                minimum_resource_profile=ResourceClassification.HEAVY,
                permission_profile=PermissionProfile(
                    profile_name="debugger_workspace_scoped",
                    filesystem_scope="workspace_write",
                    network_scope="none",
                    allowed_tools=["workspace_read", "workspace_write", "log_inspect"],
                    read_only=False,
                    can_modify_files=True,
                ),
                max_concurrency=1,
                verification_policy="regression_test_required",
                capability_status=CapabilityLifecycleState.PRACTISED,
                evidence_references=["01_SOURCE_CODE/pei/debugging_intelligence.py"],
            ),
            LogicalAgentDefinition(
                agent_id="agent_tester",
                display_name="Isolated Test Specialist",
                role="tester",
                description="Generates and executes isolated pytest/syntax checks without modifying protected data.",
                capabilities=[
                    CapabilityRecord(
                        capability_id="isolated_test_execution",
                        description="Run allowlisted non-shell isolated tests via ExecutionCenter",
                        status=CapabilityLifecycleState.VERIFIED,
                        evidence_references=["tests/test_stage16c_workflow_execution_debug.py"],
                        supported_technologies=["lang_python", "fw_fastapi", "db_sqlite"],
                    ),
                ],
                supported_task_types=["test_generation", "test_execution"],
                supported_technologies=["lang_python", "fw_fastapi", "db_sqlite"],
                required_tools=["execution_center_run", "workspace_write"],
                model_requirement="shared_gateway_optional",
                provider_compatibility=shared_provider_llm,
                minimum_resource_profile=ResourceClassification.MODERATE,
                permission_profile=PermissionProfile(
                    profile_name="tester_isolated_exec",
                    filesystem_scope="workspace_write",
                    network_scope="none",
                    allowed_tools=["workspace_read", "workspace_write", "execution_center_run"],
                    read_only=False,
                    can_execute_shell=True,
                    can_modify_files=True,
                ),
                max_concurrency=1,
                verification_policy="exit_code_zero_and_assertions_recorded",
                capability_status=CapabilityLifecycleState.VERIFIED,
                evidence_references=["tests/test_stage16c_workflow_execution_debug.py"],
            ),
            LogicalAgentDefinition(
                agent_id="agent_verifier",
                display_name="Independent Read-Only Verifier",
                role="verifier",
                description="Independently audits evidence, acceptance criteria, and test outcomes strictly read-only.",
                capabilities=[
                    CapabilityRecord(
                        capability_id="independent_verification",
                        description="Evaluate Generated..Accepted evidence strictly read-only",
                        status=CapabilityLifecycleState.VERIFIED,
                        evidence_references=["01_SOURCE_CODE/pei/verification_evaluator.py"],
                        supported_technologies=["lang_python", "lang_php", "fw_fastapi", "db_sqlite"],
                    ),
                ],
                supported_task_types=["security_review", "verification", "test_execution"],
                supported_technologies=["lang_python", "lang_php", "fw_fastapi", "db_sqlite"],
                required_tools=["workspace_read", "verification_evaluator"],
                model_requirement="none_or_shared_gateway",
                provider_compatibility=shared_provider_llm,
                minimum_resource_profile=ResourceClassification.LIGHTWEIGHT,
                permission_profile=PermissionProfile(
                    profile_name="verifier_strict_readonly",
                    filesystem_scope="workspace_read",
                    network_scope="none",
                    allowed_tools=["workspace_read", "verification_evaluator"],
                    read_only=True,
                ),
                max_concurrency=1,
                verification_policy="cannot_approve_self_authored_changes",
                capability_status=CapabilityLifecycleState.VERIFIED,
                evidence_references=["01_SOURCE_CODE/pei/verification_evaluator.py"],
            ),
            LogicalAgentDefinition(
                agent_id="agent_monitor",
                display_name="Deterministic Watchdog Monitor",
                role="monitor",
                description="Deterministic rule monitor for stalls, repeated failures, timeouts, and resource pressure.",
                capabilities=[
                    CapabilityRecord(
                        capability_id="deterministic_stall_monitoring",
                        description="Evaluate workflow liveness and repeated failures with zero LLM calls",
                        status=CapabilityLifecycleState.VERIFIED,
                        evidence_references=["Stage1:deterministic_monitor_spec"],
                        supported_technologies=["lang_python"],
                    ),
                ],
                supported_task_types=["monitoring", "health_check"],
                supported_technologies=["lang_python"],
                required_tools=["board_read", "telemetry_read"],
                model_requirement="none",
                provider_compatibility=deterministic_provider,
                minimum_resource_profile=ResourceClassification.LIGHTWEIGHT,
                permission_profile=PermissionProfile(
                    profile_name="monitor_deterministic_readonly",
                    filesystem_scope="none",
                    network_scope="none",
                    allowed_tools=["board_read", "telemetry_read"],
                    read_only=True,
                ),
                max_concurrency=1,
                verification_policy="deterministic_rules_only",
                capability_status=CapabilityLifecycleState.VERIFIED,
                evidence_references=["Stage1:deterministic_monitor_spec"],
            ),
        ]

        with self._lock, self.connection:
            for ag in seeds:
                exists = self.connection.execute(
                    "SELECT 1 FROM swarm_agents WHERE agent_id = ?", (ag.agent_id,)
                ).fetchone()
                if not exists:
                    self._insert_or_replace_locked(ag)
