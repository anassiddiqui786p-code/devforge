"""
DEVFORGE DF-SWARM-001 Stage 1 — Typed Models, Permission Profiles, Resource & Capability Lifecycles.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
import re
from typing import Any, Dict, FrozenSet, List, Optional, Tuple


class SwarmRegistryError(RuntimeError):
    """Base error for Swarm registry operations."""


class SwarmValidationError(SwarmRegistryError, ValueError):
    """Raised on invalid agent, capability, permission, or transition metadata."""


class CapabilityLifecycleState(str, Enum):
    DISCOVERED = "DISCOVERED"
    ANALYSED = "ANALYSED"
    PRACTISED = "PRACTISED"
    VERIFIED = "VERIFIED"
    DISABLED = "DISABLED"


class ResourceClassification(str, Enum):
    LIGHTWEIGHT = "LIGHTWEIGHT"
    MODERATE = "MODERATE"
    HEAVY = "HEAVY"
    REMOTE = "REMOTE"


ALLOWED_CAPABILITY_TRANSITIONS: Dict[CapabilityLifecycleState, FrozenSet[CapabilityLifecycleState]] = {
    CapabilityLifecycleState.DISCOVERED: frozenset({
        CapabilityLifecycleState.ANALYSED,
        CapabilityLifecycleState.DISABLED,
    }),
    CapabilityLifecycleState.ANALYSED: frozenset({
        CapabilityLifecycleState.PRACTISED,
        CapabilityLifecycleState.VERIFIED,
        CapabilityLifecycleState.DISABLED,
    }),
    CapabilityLifecycleState.PRACTISED: frozenset({
        CapabilityLifecycleState.VERIFIED,
        CapabilityLifecycleState.ANALYSED,
        CapabilityLifecycleState.DISABLED,
    }),
    CapabilityLifecycleState.VERIFIED: frozenset({
        CapabilityLifecycleState.PRACTISED,
        CapabilityLifecycleState.DISABLED,
    }),
    CapabilityLifecycleState.DISABLED: frozenset({
        CapabilityLifecycleState.DISCOVERED,
        CapabilityLifecycleState.ANALYSED,
    }),
}

CORE_EIGHT_ROLES: Tuple[str, ...] = (
    "coordinator",
    "planner",
    "researcher",
    "coder",
    "debugger",
    "tester",
    "verifier",
    "monitor",
)

# Superset supporting Stage 13 extended logical decomposition seamlessly
CORE_THIRTEEN_STAGE_ROLES: Tuple[str, ...] = CORE_EIGHT_ROLES + (
    "task_allocator",
    "architect",
    "code_reviewer",
)

_SAFE_ID_RE = re.compile(r"^[a-z][a-z0-9_.\-]{1,63}$")
_VALID_FS_SCOPES = frozenset({"none", "workspace_read", "workspace_write", "scratch_only"})
_VALID_NET_SCOPES = frozenset({"none", "local_ipc", "consented_remote"})
_VALID_PROVIDER_CATEGORIES = frozenset({"local", "consented_remote", "compatible_self_hosted"})


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_identifier(val: str, *, field_name: str = "id") -> str:
    cleaned = str(val or "").strip()
    if not _SAFE_ID_RE.match(cleaned):
        raise SwarmValidationError(
            f"Invalid {field_name} {val!r}: must match ^[a-z][a-z0-9_.\\-]{{1,63}}$."
        )
    return cleaned


@dataclass(frozen=True)
class PermissionProfile:
    """Least-privilege agent security envelope aligned with DevForge boundaries."""

    profile_name: str
    filesystem_scope: str = "workspace_read"
    network_scope: str = "none"
    allowed_tools: List[str] = field(default_factory=list)
    read_only: bool = True
    can_execute_shell: bool = False
    can_modify_files: bool = False
    can_access_protected_assets: bool = False
    can_publish_or_commit: bool = False
    can_escalate_permissions: bool = False

    def __post_init__(self) -> None:
        if not str(self.profile_name or "").strip():
            raise SwarmValidationError("PermissionProfile.profile_name must be non-empty.")
        if self.filesystem_scope not in _VALID_FS_SCOPES:
            raise SwarmValidationError(f"Unsupported filesystem_scope: {self.filesystem_scope!r}")
        if self.network_scope not in _VALID_NET_SCOPES:
            raise SwarmValidationError(f"Unsupported network_scope: {self.network_scope!r}")
        if self.read_only and (self.can_modify_files or self.filesystem_scope == "workspace_write"):
            raise SwarmValidationError("Read-only permission profile cannot permit file writes.")
        if self.can_access_protected_assets:
            raise SwarmValidationError("Agents are strictly forbidden from accessing protected assets.")
        if self.can_publish_or_commit:
            raise SwarmValidationError("Agents cannot autonomously commit, push, or publish.")
        if self.can_escalate_permissions:
            raise SwarmValidationError("Agents cannot hold permission-escalation rights.")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PermissionProfile":
        if not isinstance(data, dict):
            raise SwarmValidationError("permission_profile must be a dictionary.")
        return cls(**data)


@dataclass(frozen=True)
class ProviderCompatibilityMeta:
    """Describes verified compatible model/adapter/provider metadata without invoking routing."""

    requires_llm: bool = True
    supported_provider_categories: List[str] = field(default_factory=lambda: ["local", "consented_remote"])
    compatible_model_keys: List[str] = field(default_factory=list)
    requires_adapter_key: Optional[str] = None
    expected_base_model: Optional[str] = None
    compatible_remote_providers: List[str] = field(default_factory=list)
    adapter_compatibility_verified: bool = False

    def __post_init__(self) -> None:
        for cat in self.supported_provider_categories:
            if cat not in _VALID_PROVIDER_CATEGORIES:
                raise SwarmValidationError(
                    f"Unsupported provider category {cat!r}; expected {sorted(_VALID_PROVIDER_CATEGORIES)}."
                )
        # Generic remote APIs must never be flagged adapter-compatible without verified support
        if self.adapter_compatibility_verified and self.requires_adapter_key:
            for prov in self.compatible_remote_providers:
                if prov not in ("devforge_coder_remote_kaggle", "compatible_self_hosted"):
                    raise SwarmValidationError(
                        f"Unverified generic remote provider {prov!r} cannot be marked adapter-compatible "
                        f"with {self.requires_adapter_key!r}."
                    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProviderCompatibilityMeta":
        if not isinstance(data, dict):
            raise SwarmValidationError("provider_compatibility must be a dictionary.")
        return cls(**data)


@dataclass(frozen=True)
class CapabilityRecord:
    """Auditable capability state entry bound to evidence."""

    capability_id: str
    description: str
    status: CapabilityLifecycleState = CapabilityLifecycleState.DISCOVERED
    evidence_references: List[str] = field(default_factory=list)
    supported_technologies: List[str] = field(default_factory=list)
    updated_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        validate_identifier(self.capability_id, field_name="capability_id")
        if self.status == CapabilityLifecycleState.VERIFIED and not [e for e in self.evidence_references if str(e).strip()]:
            raise SwarmValidationError(
                f"Capability {self.capability_id!r} cannot be VERIFIED without traceable evidence_references."
            )

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CapabilityRecord":
        if not isinstance(data, dict):
            raise SwarmValidationError("capability entry must be a dictionary.")
        return cls(
            capability_id=str(data["capability_id"]),
            description=str(data.get("description") or ""),
            status=CapabilityLifecycleState(str(data.get("status") or CapabilityLifecycleState.DISCOVERED.value)),
            evidence_references=list(data.get("evidence_references") or []),
            supported_technologies=list(data.get("supported_technologies") or []),
            updated_at=str(data.get("updated_at") or utc_now_iso()),
        )


@dataclass(frozen=True)
class LogicalAgentDefinition:
    """Complete Stage 1 logical role specification (19 required schema fields)."""

    agent_id: str
    display_name: str
    role: str
    description: str
    capabilities: List[CapabilityRecord]
    supported_task_types: List[str]
    supported_technologies: List[str]
    required_tools: List[str]
    model_requirement: str
    provider_compatibility: ProviderCompatibilityMeta
    minimum_resource_profile: ResourceClassification
    permission_profile: PermissionProfile
    max_concurrency: int
    verification_policy: str
    capability_status: CapabilityLifecycleState
    evidence_references: List[str]
    version: str = "1.0.0"
    enabled: bool = True
    created_at: str = field(default_factory=utc_now_iso)
    updated_at: str = field(default_factory=utc_now_iso)

    def __post_init__(self) -> None:
        validate_identifier(self.agent_id, field_name="agent_id")
        if not str(self.display_name or "").strip():
            raise SwarmValidationError("display_name must be non-empty.")
        role_norm = str(self.role or "").strip().lower()
        if not _SAFE_ID_RE.match(role_norm):
            raise SwarmValidationError(f"Invalid role identifier: {self.role!r}")
        if self.max_concurrency < 1:
            raise SwarmValidationError("max_concurrency must be >= 1.")
        if not isinstance(self.minimum_resource_profile, ResourceClassification):
            raise SwarmValidationError(f"Invalid minimum_resource_profile: {self.minimum_resource_profile!r}")
        if not isinstance(self.capability_status, CapabilityLifecycleState):
            raise SwarmValidationError(f"Invalid capability_status: {self.capability_status!r}")
        if self.capability_status == CapabilityLifecycleState.VERIFIED and not [
            e for e in self.evidence_references if str(e).strip()
        ]:
            raise SwarmValidationError(
                f"Agent {self.agent_id!r} cannot hold VERIFIED capability_status without evidence_references."
            )
        if role_norm == "verifier" and not self.permission_profile.read_only:
            raise SwarmValidationError("Verifier logical role must maintain a read-only PermissionProfile.")
        if role_norm == "monitor" and self.provider_compatibility.requires_llm:
            raise SwarmValidationError("Monitor logical role must remain deterministic without requiring an LLM.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "display_name": self.display_name,
            "role": self.role,
            "description": self.description,
            "capabilities": [c.to_dict() for c in self.capabilities],
            "supported_task_types": list(self.supported_task_types),
            "supported_technologies": list(self.supported_technologies),
            "required_tools": list(self.required_tools),
            "model_requirement": self.model_requirement,
            "provider_compatibility": self.provider_compatibility.to_dict(),
            "minimum_resource_profile": self.minimum_resource_profile.value,
            "permission_profile": self.permission_profile.to_dict(),
            "max_concurrency": self.max_concurrency,
            "verification_policy": self.verification_policy,
            "capability_status": self.capability_status.value,
            "evidence_references": list(self.evidence_references),
            "version": self.version,
            "enabled": self.enabled,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "LogicalAgentDefinition":
        return cls(
            agent_id=str(data["agent_id"]),
            display_name=str(data["display_name"]),
            role=str(data["role"]),
            description=str(data.get("description") or ""),
            capabilities=[CapabilityRecord.from_dict(c) for c in (data.get("capabilities") or [])],
            supported_task_types=list(data.get("supported_task_types") or []),
            supported_technologies=list(data.get("supported_technologies") or []),
            required_tools=list(data.get("required_tools") or []),
            model_requirement=str(data.get("model_requirement") or "none"),
            provider_compatibility=ProviderCompatibilityMeta.from_dict(data.get("provider_compatibility") or {}),
            minimum_resource_profile=ResourceClassification(str(data["minimum_resource_profile"])),
            permission_profile=PermissionProfile.from_dict(data["permission_profile"]),
            max_concurrency=int(data.get("max_concurrency") or 1),
            verification_policy=str(data.get("verification_policy") or "independent_evidence_required"),
            capability_status=CapabilityLifecycleState(str(data["capability_status"])),
            evidence_references=list(data.get("evidence_references") or []),
            version=str(data.get("version") or "1.0.0"),
            enabled=bool(data.get("enabled", True)),
            created_at=str(data.get("created_at") or utc_now_iso()),
            updated_at=str(data.get("updated_at") or utc_now_iso()),
        )
