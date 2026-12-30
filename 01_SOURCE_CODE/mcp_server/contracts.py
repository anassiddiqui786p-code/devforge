"""
DEVFORGE MCP-01 / MCP-03 — Strict Pydantic Tool, Resource & Prompt Contracts

All schemas disallow unknown fields (`extra="forbid"`) and expose flat JSON
Schema objects compatible with standard MCP clients.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .security import (
    MAX_FILTER_CHARS,
    MAX_ITEMS_LIMIT,
    MAX_QUERY_CHARS,
    MAX_REPORTS_LIMIT,
    sanitize_filter_token,
    sanitize_query_text,
    validate_project_scope,
)


class _StrictBase(BaseModel):
    model_config = ConfigDict(extra="forbid")


class StatusInput(_StrictBase):
    include_counts: bool = Field(default=True, description="Include aggregate read-only row counts from ceicle_memory.db.")


class SearchKnowledgeInput(_StrictBase):
    query: str = Field(
        ...,
        min_length=2,
        max_length=MAX_QUERY_CHARS,
        description="Engineering question, symptom, stack topic, or task keywords.",
    )
    language: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS, description="Optional target language filter.")
    framework: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS, description="Optional target framework filter.")
    database: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS, description="Optional target database filter.")
    development_stage: str = Field(
        default="implementation",
        max_length=MAX_FILTER_CHARS,
        description="Stage such as requirement_analysis, technology_selection, architecture_design, implementation, debugging_and_repair, testing, security_review, verification.",
    )
    category: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS, description="Optional knowledge category filter.")
    universal_only: bool = Field(default=False, description="When true, return only verified cross-project universal engineering records.")
    exclude_incomplete_evidence: bool = Field(default=False, description="Exclude records whose evidence status is INCOMPLETE_UNRESOLVED.")
    require_verified_evidence: bool = Field(default=False, description="Require VERIFIED or AUDITED status only.")
    include_cautions: bool = Field(default=True, description="Include separated failure cautions (`caution_warnings`).")
    max_items: int = Field(default=5, ge=1, le=MAX_ITEMS_LIMIT, description="Maximum recommended items to return (1-15).")

    @field_validator("query")
    @classmethod
    def _v_query(cls, v: str) -> str:
        return sanitize_query_text(v)

    @field_validator("language", "framework", "database", "development_stage", "category")
    @classmethod
    def _v_filters(cls, v: Optional[str], info: Any) -> Optional[str]:
        cleaned = sanitize_filter_token(v, field_name=str(info.field_name))
        if info.field_name == "development_stage" and cleaned is None:
            return "implementation"
        return cleaned


class StackValidationInput(_StrictBase):
    language: str = Field(default="Auto", max_length=MAX_FILTER_CHARS)
    framework: str = Field(default="Auto", max_length=MAX_FILTER_CHARS)
    database: str = Field(default="Auto", max_length=MAX_FILTER_CHARS)
    tool: str = Field(default="Auto", max_length=MAX_FILTER_CHARS)
    allow_constrained_advisory: bool = Field(default=False)

    @field_validator("language", "framework", "database", "tool")
    @classmethod
    def _v_stack(cls, v: str, info: Any) -> str:
        cleaned = sanitize_filter_token(v, field_name=str(info.field_name))
        return cleaned or "Auto"


class TechnologyCapabilitiesInput(_StrictBase):
    category: Optional[Literal["language", "framework", "database", "tool"]] = Field(
        default=None, description="Optional Technology Registry category filter."
    )
    parent_language: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS)
    tech_name_or_id: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS)
    validate_stack: Optional[StackValidationInput] = Field(
        default=None, description="Optional stack compatibility & gating check."
    )

    @field_validator("parent_language", "tech_name_or_id")
    @classmethod
    def _v_tech_filters(cls, v: Optional[str], info: Any) -> Optional[str]:
        return sanitize_filter_token(v, field_name=str(info.field_name))


class EngineeringPatternsInput(_StrictBase):
    pattern_kind: Optional[
        Literal[
            "invariant",
            "conditional_alternative",
            "repeated_failure_caution",
            "framework_pattern",
            "database_pattern",
            "security_threat_pattern",
        ]
    ] = Field(default=None, description="Optional pattern kind filter.")
    category: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS)
    include_cautions: bool = Field(default=True, description="Include separated `caution_patterns` array.")
    domain_filter: Optional[str] = Field(default=None, max_length=100)

    @field_validator("category", "domain_filter")
    @classmethod
    def _v_pat_filters(cls, v: Optional[str], info: Any) -> Optional[str]:
        cap = 100 if info.field_name == "domain_filter" else MAX_FILTER_CHARS
        return sanitize_filter_token(v, field_name=str(info.field_name), max_len=cap)


class LearningReportInput(_StrictBase):
    report_id: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS)
    project_id: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS)
    limit: int = Field(default=5, ge=1, le=MAX_REPORTS_LIMIT)

    @field_validator("report_id", "project_id")
    @classmethod
    def _v_rep_filters(cls, v: Optional[str], info: Any) -> Optional[str]:
        return sanitize_filter_token(v, field_name=str(info.field_name))


# --- MCP-03 Session Capture Contracts (Opt-In Mode Only) ---


class SessionStartInput(_StrictBase):
    project_scope: str = Field(..., min_length=1, max_length=MAX_FILTER_CHARS, description="Explicit project identifier scope.")
    capture_authorized: bool = Field(..., description="Must be explicitly true (user-authorized opt-in capture).")
    client_id: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS, description="Optional client identity check (must match server client_id if given).")
    task_summary: str = Field(default="", max_length=500, description="Brief observable summary of the task starting.")
    authorization_note: str = Field(default="", max_length=240, description="Human authorization context note.")
    isolation_policy: Literal["PROJECT_ISOLATED", "BUSINESS_DOMAIN_ISOLATED", "STANDARD"] = Field(
        default="PROJECT_ISOLATED", description="Strict isolation scope preventing cross-project leakage."
    )
    retention_days: int = Field(default=90, ge=1, le=365)
    idempotency_key: str = Field(default="", max_length=MAX_FILTER_CHARS)

    @field_validator("project_scope")
    @classmethod
    def _v_proj(cls, v: str) -> str:
        return validate_project_scope(v)

    @field_validator("client_id", "idempotency_key")
    @classmethod
    def _v_id(cls, v: Optional[str], info: Any) -> Optional[str]:
        return sanitize_filter_token(v, field_name=str(info.field_name))


class SessionPauseInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)
    reason: str = Field(default="", max_length=240)

    @field_validator("session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="session_id")
        assert cleaned
        return cleaned


class SessionResumeInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)
    capture_authorized: bool = Field(..., description="Must be explicitly true to resume capture.")

    @field_validator("session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="session_id")
        assert cleaned
        return cleaned


class SessionEndInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)
    completion_summary: str = Field(default="", max_length=2000)
    unresolved_issues: List[str] = Field(default_factory=list, max_length=25)

    @field_validator("session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="session_id")
        assert cleaned
        return cleaned


class SessionCancelInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)
    reason: str = Field(default="", max_length=240)
    purge_events: bool = Field(default=False, description="When true, delete staged events and journal for this session.")

    @field_validator("session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="session_id")
        assert cleaned
        return cleaned


class SessionStatusInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)

    @field_validator("session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="session_id")
        assert cleaned
        return cleaned


class EventProvenanceInput(_StrictBase):
    source_type: Literal[
        "user_statement",
        "client_observation",
        "tool_output",
        "independently_verified",
        "synthetic_eval",
    ] = Field(..., description="Origin class of the event payload.")
    reporter: str = Field(default="", max_length=100)
    evidence_refs: List[Dict[str, Any]] = Field(default_factory=list, max_length=15)
    notes: str = Field(default="", max_length=400)


class SessionEventIngestInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)
    event_id: str = Field(..., min_length=3, max_length=MAX_FILTER_CHARS)
    sequence_number: int = Field(..., ge=1, description="Strictly monotonic 1-based sequence number.")
    event_type: Literal[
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
    ]
    timestamp: str = Field(..., min_length=8, max_length=64)
    project_scope: str = Field(..., min_length=1, max_length=MAX_FILTER_CHARS)
    payload: Dict[str, Any] = Field(..., description="Structured observable event payload (max 32 KB; secrets scrubbed).")
    provenance: EventProvenanceInput

    @field_validator("session_id", "event_id")
    @classmethod
    def _v_ids(cls, v: str, info: Any) -> str:
        cleaned = sanitize_filter_token(v, field_name=str(info.field_name))
        assert cleaned
        return cleaned

    @field_validator("project_scope")
    @classmethod
    def _v_proj(cls, v: str) -> str:
        return validate_project_scope(v)


class ListSessionsInput(_StrictBase):
    project_scope: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS)
    status: Optional[Literal["ACTIVE", "PAUSED", "ENDED", "CANCELLED"]] = None
    limit: int = Field(default=20, ge=1, le=50)

    @field_validator("project_scope")
    @classmethod
    def _v_proj(cls, v: Optional[str]) -> Optional[str]:
        return validate_project_scope(v) if v else None


class GetSessionEventsInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)
    limit: int = Field(default=25, ge=1, le=100)
    offset: int = Field(default=0, ge=0)

    @field_validator("session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="session_id")
        assert cleaned
        return cleaned


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    input_model: type[_StrictBase]

    def input_schema(self) -> Dict[str, Any]:
        return self.input_model.model_json_schema()


TOOL_DEFINITIONS: List[ToolDefinition] = [
    ToolDefinition(
        name="devforge_status",
        description="Read-only DevForge system readiness, shared ceicle_memory.db health, verified capability tier counts, and unverified runtime boundaries.",
        input_model=StatusInput,
    ),
    ToolDefinition(
        name="devforge_search_knowledge",
        description="Search persistent DevForge engineering knowledge with context scoping, evidence/lifecycle metadata, caution separation, and cross-project isolation.",
        input_model=SearchKnowledgeInput,
    ),
    ToolDefinition(
        name="devforge_get_technology_capabilities",
        description="Query the Technology Registry (DISCOVERED, ANALYSED, KNOWLEDGE_AVAILABLE, PRACTICED, EVALUATED, VERIFIED) and optional stack gate validation without inflation.",
        input_model=TechnologyCapabilitiesInput,
    ),
    ToolDefinition(
        name="devforge_get_engineering_patterns",
        description="Retrieve cross-project engineering patterns with applicability conditions, counterexamples, and separated caution patterns.",
        input_model=EngineeringPatternsInput,
    ),
    ToolDefinition(
        name="devforge_get_learning_report",
        description="Retrieve persisted post-project engineering learning reports (read-only; never creates or modifies reports).",
        input_model=LearningReportInput,
    ),
]


SESSION_TOOL_DEFINITIONS: List[ToolDefinition] = [
    ToolDefinition(
        name="devforge_session_start",
        description="Start an explicit opt-in engineering capture session scoped to one project (requires capture_authorized=true; disabled by default).",
        input_model=SessionStartInput,
    ),
    ToolDefinition(
        name="devforge_session_pause",
        description="Pause an active capture session so subsequent event ingestion is immediately rejected until resumed.",
        input_model=SessionPauseInput,
    ),
    ToolDefinition(
        name="devforge_session_resume",
        description="Resume a paused capture session with fresh explicit capture_authorized=true permission.",
        input_model=SessionResumeInput,
    ),
    ToolDefinition(
        name="devforge_session_end",
        description="Close a capture session cleanly with completion summary/unresolved issues; prevents all subsequent event ingestion.",
        input_model=SessionEndInput,
    ),
    ToolDefinition(
        name="devforge_session_cancel",
        description="Cancel a capture session and optionally purge all staged events/journals for privacy/retention control.",
        input_model=SessionCancelInput,
    ),
    ToolDefinition(
        name="devforge_session_status",
        description="Check ownership-scoped capture session status, sequence cursor, and staged event count.",
        input_model=SessionStatusInput,
    ),
    ToolDefinition(
        name="devforge_session_event_ingest",
        description="Ingest a single bounded (<=32 KB), sequence-ordered observable engineering event into the active opt-in staging table.",
        input_model=SessionEventIngestInput,
    ),
    ToolDefinition(
        name="devforge_list_sessions",
        description="List capture sessions owned by the caller client, optionally filtered by project_scope or status.",
        input_model=ListSessionsInput,
    ),
    ToolDefinition(
        name="devforge_get_session_events",
        description="Read redacted staged events for an owned session including provenance, redaction flags, and missing-evidence indicators.",
        input_model=GetSessionEventsInput,
    ),
    ToolDefinition(
        name="devforge_get_session_summary",
        description="Get read-only counts by event type, provenance, staging state, and unresolved evidence gaps for an owned session.",
        input_model=SessionStatusInput,
    ),
]


# --- MCP-04 Controlled Learning & Curation Contracts (learning_curate Mode Only) ---


class LearningExtractSessionInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)
    incremental: bool = Field(default=True, description="Only extract events after checkpoint sequence.")

    @field_validator("session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="session_id")
        assert cleaned
        return cleaned


class LearningCurateSessionInput(_StrictBase):
    session_id: str = Field(..., min_length=4, max_length=MAX_FILTER_CHARS)
    run_practical_eval: bool = Field(default=False, description="Run linked practical evaluations if supplied.")
    promote_technologies: bool = Field(default=False, description="Allow evidence-gated technology promotions only.")
    curate_dataset_candidates: bool = Field(default=False, description="Submit clean curated candidates strictly as PENDING_REVIEW/QUARANTINED.")
    generate_report: bool = Field(default=True, description="Persist Post-Project Learning Report summary.")

    @field_validator("session_id")
    @classmethod
    def _v_sid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="session_id")
        assert cleaned
        return cleaned


class LearningListExtractionsInput(_StrictBase):
    session_id: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS)
    verification_status: Optional[str] = Field(default=None, max_length=MAX_FILTER_CHARS)
    limit: int = Field(default=20, ge=1, le=50)

    @field_validator("session_id", "verification_status")
    @classmethod
    def _v_filters(cls, v: Optional[str], info: Any) -> Optional[str]:
        return sanitize_filter_token(v, field_name=str(info.field_name))


class LearningRunPracticalEvalInput(_StrictBase):
    task_id: str = Field(..., min_length=2, max_length=MAX_FILTER_CHARS)
    title: str = Field(..., min_length=3, max_length=180)
    technology: str = Field(..., min_length=1, max_length=MAX_FILTER_CHARS)
    language: str = Field(default="Python", max_length=MAX_FILTER_CHARS)
    level: int = Field(default=4, ge=1, le=6)
    knowledge_id: str = Field(default="", max_length=MAX_FILTER_CHARS)
    session_id: str = Field(default="", max_length=MAX_FILTER_CHARS)
    target_version: str = Field(default="", max_length=32)
    candidate_files: Dict[str, str] = Field(..., min_length=1)
    verification_tests: Dict[str, str] = Field(default_factory=dict)
    expected_concepts: List[str] = Field(default_factory=list, max_length=12)
    pitfall_checks: List[str] = Field(default_factory=list, max_length=12)
    requires_runtime: bool = Field(default=True)
    trusted_fixture: bool = Field(default=False, description="Only explicitly trusted fixtures may execute runtime checks (NOT_SANDBOXED).")
    oracle_id: str = Field(default="", max_length=MAX_FILTER_CHARS)
    oracle_source: str = Field(default="independent_curator", max_length=MAX_FILTER_CHARS)
    candidate_source: str = Field(default="candidate_generator", max_length=MAX_FILTER_CHARS)
    acceptance_criteria: List[str] = Field(default_factory=list, max_length=12)
    expected_oracle_sha256: str = Field(default="", max_length=128)

    @field_validator("task_id", "technology", "language")
    @classmethod
    def _v_tokens(cls, v: str, info: Any) -> str:
        cleaned = sanitize_filter_token(v, field_name=str(info.field_name))
        assert cleaned
        return cleaned


LEARNING_TOOL_DEFINITIONS: List[ToolDefinition] = [
    ToolDefinition(
        name="devforge_learning_extract_session",
        description="Extract structured 21-field engineering knowledge units incrementally from an eligible MCP-03 capture session without inventing missing evidence.",
        input_model=LearningExtractSessionInput,
    ),
    ToolDefinition(
        name="devforge_learning_curate_session",
        description="Run controlled MCP-04 curation (dedup, conflict checks, isolation, report generation, optional PENDING_REVIEW candidate separation) on an eligible session.",
        input_model=LearningCurateSessionInput,
    ),
    ToolDefinition(
        name="devforge_learning_list_extractions",
        description="Inspect persisted MCP-04 learning extractions and practical evaluation states without elevating unverified records.",
        input_model=LearningListExtractionsInput,
    ),
    ToolDefinition(
        name="devforge_learning_run_practical_eval",
        description="Execute an isolated Levels 1-6 synthetic practical evaluation check in a temporary sandbox and persist verified/failed artifacts.",
        input_model=LearningRunPracticalEvalInput,
    ),
]


class SwarmCreateTaskInput(_StrictBase):
    objective: str = Field(..., min_length=3, max_length=MAX_QUERY_CHARS, description="Primary software engineering objective for the Swarm.")
    description: str = Field(default="", max_length=MAX_QUERY_CHARS, description="Optional extended task context.")
    priority: Literal["P0_CRITICAL", "P1_HIGH", "P2_NORMAL", "P3_BACKGROUND"] = Field(default="P2_NORMAL")
    execution_mode: Literal["ADAPTIVE", "SEQUENTIAL", "BOUNDED_PARALLEL"] = Field(default="ADAPTIVE")
    technology_ids: Optional[List[str]] = Field(default=None, max_length=12)
    auto_plan: bool = Field(default=True, description="Automatically generate DAG execution plan upon creation.")
    require_verified_capabilities: bool = Field(default=True, description="Enforce VERIFIED agent capabilities during planning.")

    @field_validator("objective", "description")
    @classmethod
    def _v_swarm_text(cls, v: str, info: Any) -> str:
        if info.field_name == "description" and not v.strip():
            return ""
        return sanitize_query_text(v)


class SwarmGetTaskInput(_StrictBase):
    task_id: str = Field(..., min_length=3, max_length=96)

    @field_validator("task_id")
    @classmethod
    def _v_tid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="task_id")
        if not cleaned:
            raise ValueError("task_id must not be empty.")
        return cleaned


class SwarmGetAgentStatusInput(_StrictBase):
    agent_id: Optional[str] = Field(default=None, max_length=96)

    @field_validator("agent_id")
    @classmethod
    def _v_aid(cls, v: Optional[str]) -> Optional[str]:
        return sanitize_filter_token(v, field_name="agent_id")


class SwarmCancelTaskInput(_StrictBase):
    task_id: str = Field(..., min_length=3, max_length=96)
    reason: str = Field(default="Cancelled via MCP caller.", min_length=2, max_length=240)

    @field_validator("task_id")
    @classmethod
    def _v_ctid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="task_id")
        if not cleaned:
            raise ValueError("task_id must not be empty.")
        return cleaned


class SwarmGetExecutionPlanInput(_StrictBase):
    task_id: str = Field(..., min_length=3, max_length=96)

    @field_validator("task_id")
    @classmethod
    def _v_ptid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="task_id")
        if not cleaned:
            raise ValueError("task_id must not be empty.")
        return cleaned


class SwarmGetVerificationReportInput(_StrictBase):
    task_id: str = Field(..., min_length=3, max_length=96)

    @field_validator("task_id")
    @classmethod
    def _v_vtid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="task_id")
        if not cleaned:
            raise ValueError("task_id must not be empty.")
        return cleaned


class SwarmExecuteTaskInput(_StrictBase):
    task_id: str = Field(..., min_length=3, max_length=96)
    user_approved_execution: bool = Field(default=False, description="Must be explicitly True to authorize execution.")

    @field_validator("task_id")
    @classmethod
    def _v_etid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="task_id")
        if not cleaned:
            raise ValueError("task_id must not be empty.")
        return cleaned


class SwarmResumeTaskInput(_StrictBase):
    task_id: str = Field(..., min_length=3, max_length=96)
    user_approved_execution: bool = Field(default=False, description="Must be explicitly True to authorize resuming execution.")

    @field_validator("task_id")
    @classmethod
    def _v_rtid(cls, v: str) -> str:
        cleaned = sanitize_filter_token(v, field_name="task_id")
        if not cleaned:
            raise ValueError("task_id must not be empty.")
        return cleaned


SWARM_TOOL_DEFINITIONS: List[ToolDefinition] = [
    ToolDefinition(
        name="swarm_create_task",
        description="Create and optionally plan a DevForge Hybrid Swarm task lazily without eager local model initialization.",
        input_model=SwarmCreateTaskInput,
    ),
    ToolDefinition(
        name="swarm_get_task",
        description="Inspect current lifecycle status and metadata of a Swarm task.",
        input_model=SwarmGetTaskInput,
    ),
    ToolDefinition(
        name="swarm_get_agent_status",
        description="Inspect Swarm registered agent roles, lazy component states, and ResourceGovernor headroom.",
        input_model=SwarmGetAgentStatusInput,
    ),
    ToolDefinition(
        name="swarm_cancel_task",
        description="Cancel a queued or running Swarm task safely.",
        input_model=SwarmCancelTaskInput,
    ),
    ToolDefinition(
        name="swarm_get_execution_plan",
        description="Inspect the DAG execution plan, step dependencies, and assigned Swarm agent roles for a task.",
        input_model=SwarmGetExecutionPlanInput,
    ),
    ToolDefinition(
        name="swarm_get_verification_report",
        description="Retrieve the evidence-backed VerificationReport for a Swarm task.",
        input_model=SwarmGetVerificationReportInput,
    ),
    ToolDefinition(
        name="swarm_execute_task",
        description="Execute a planned Swarm task via SharedInferenceGateway under explicit user execution approval.",
        input_model=SwarmExecuteTaskInput,
    ),
    ToolDefinition(
        name="swarm_resume_task",
        description="Resume an interrupted or partially completed Swarm task from persisted SQLite step checkpoints.",
        input_model=SwarmResumeTaskInput,
    ),
]


@dataclass(frozen=True)
class ResourceDefinition:
    uri: str
    name: str
    description: str
    mime_type: str


RESOURCE_DEFINITIONS: List[ResourceDefinition] = [
    ResourceDefinition(
        uri="devforge://status",
        name="DevForge System Status",
        description="Read-only snapshot of server mode, shared database health, and capability tier summary.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://catalog/knowledge",
        name="Engineering Knowledge Catalogue",
        description="Cross-project unified engineering knowledge catalogue with project/governance/business-domain records isolated.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://catalog/technologies",
        name="Technology Capability Catalogue",
        description="Honest Technology Registry capability profiles, supported versions, and verification limitations.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://catalog/patterns",
        name="Engineering Pattern Catalogue",
        description="Cross-project patterns cleanly separated into positive patterns and failure cautions.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://catalog/learning-reports",
        name="Post-Project Learning Reports Catalogue",
        description="Redacted read-only index of persisted post-project engineering learning reports.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://policy/verification",
        name="DevForge Verification & Honesty Policy",
        description="Evidence lifecycle, technology tier gating, and isolation rules.",
        mime_type="text/markdown",
    ),
    ResourceDefinition(
        uri="devforge://catalog/revisions",
        name="Shared Knowledge Revision Catalog",
        description="Transactional revision watermarks across knowledge, registry, competence, dataset curation, reports, and external discoveries.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://catalog/guidance/debugging",
        name="Debugging Guidance & Failure Cautions",
        description="Verified debugging lessons and documented failed approaches with provenance and version context.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://catalog/guidance/architecture",
        name="Architecture Guidance & Patterns",
        description="Verified architectural decisions, cross-project patterns, and tradeoffs.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://catalog/provenance",
        name="Knowledge & Evaluation Provenance Catalog",
        description="Evidence provenance traceability summary separating verified items from agent claims and unverified items.",
        mime_type="application/json",
    ),
    ResourceDefinition(
        uri="devforge://catalog/acquisition-reports",
        name="External Acquisition Reports Catalog",
        description="Audit index of scheduled and conversation-triggered external knowledge acquisition runs.",
        mime_type="application/json",
    ),
]


@dataclass(frozen=True)
class PromptArgumentDef:
    name: str
    description: str
    required: bool = False


@dataclass(frozen=True)
class PromptDefinition:
    name: str
    description: str
    arguments: List[PromptArgumentDef]


PROMPT_DEFINITIONS: List[PromptDefinition] = [
    PromptDefinition(
        name="analyze_engineering_task",
        description="Evidence-based engineering planning workflow grounded in DevForge knowledge and verification status.",
        arguments=[
            PromptArgumentDef("task_description", "Software engineering objective to plan.", required=True),
            PromptArgumentDef("language", "Optional primary language.", required=False),
            PromptArgumentDef("framework", "Optional framework.", required=False),
            PromptArgumentDef("database", "Optional database engine.", required=False),
        ],
    ),
    PromptDefinition(
        name="select_verified_technology",
        description="Select a technology stack strictly using verified Technology Registry tiers and explicit host limitations.",
        arguments=[
            PromptArgumentDef("goal", "Target workload or product type.", required=True),
            PromptArgumentDef("constraints", "Optional runtime or environment constraints.", required=False),
        ],
    ),
    PromptDefinition(
        name="diagnose_error_with_evidence",
        description="Debug an error by checking historical failure cautions and debugging lessons before proposing fixes.",
        arguments=[
            PromptArgumentDef("error_message", "Observed error symptom or trace summary.", required=True),
            PromptArgumentDef("language", "Primary programming language.", required=True),
            PromptArgumentDef("framework", "Optional framework.", required=False),
        ],
    ),
    PromptDefinition(
        name="prepare_learning_review",
        description="Prepare an evidence-grounded engineering implementation or learning review without inflating unverified capabilities.",
        arguments=[
            PromptArgumentDef("project_id", "Target project identifier.", required=True),
            PromptArgumentDef("completion_status", "Current completion state (e.g., COMPLETED, INCOMPLETE, FAILED).", required=False),
        ],
    ),
]
