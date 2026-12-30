"""
DEVFORGE DF-SWARM-001 — Hybrid Engineering Swarm Package (Stages 1–14)

Built strictly on top of existing DevForge infrastructure without duplicating
inference engines, registries, PEI storage, or MCP transports.
"""

from .board import SwarmCommunicationBoard
from .consent import RemoteConsentError, RemoteConsentManager, ScopedDataFilter, TransmissionScope
from .inference_gateway import (
    AgentContextIsolator,
    InferenceGatewayError,
    InferenceGatewayRequest,
    ProviderDescriptor,
    RuntimeSessionRecord,
    SessionLifecycleState,
    SharedInferenceAgentExecutor,
    SharedInferenceGateway,
    SharedModelSessionManager,
)
from .lifecycle import (
    ComponentDescriptor,
    ComponentState,
    DependencyCatalogue,
    LazyComponentLoader,
    ManagedWorkerSupervisor,
    StartupTelemetry,
    SwarmLifecycleError,
)
from .mcp_dispatch import SwarmMcpDispatcher
from .models import (
    ALLOWED_CAPABILITY_TRANSITIONS,
    CORE_EIGHT_ROLES,
    CORE_THIRTEEN_STAGE_ROLES,
    CapabilityLifecycleState,
    CapabilityRecord,
    LogicalAgentDefinition,
    PermissionProfile,
    ProviderCompatibilityMeta,
    ResourceClassification,
    SwarmRegistryError,
    SwarmValidationError,
)
from .monitor import DeterministicSwarmMonitor
from .orchestrator import (
    AgentExecutionAdapter,
    ExecutionPlan,
    ExecutionStep,
    ExecutionStrategy,
    SwarmOrchestrator,
    SwarmTask,
    TaskLifecycleState,
    TaskPriority,
)
from .pei_bridge import SwarmLearningCandidate, SwarmPeiBridge
from .registry import AgentCapabilityRegistry, default_swarm_db_path
from .resource_governor import (
    AdmissionDecision,
    AdmissionDecisionType,
    PressureLevel,
    PriorityBand,
    ResourceGovernor,
    ResourceProfile,
)
from .smolswarm_acquisition import (
    SmolSwarmAcquisitionError,
    SmolSwarmAcquisitionManager,
    SmolSwarmSpec,
    default_smolswarm_dir,
)
from .smolswarm_adapter import (
    DualBackendCoordinator,
    SmolSwarmBackendAdapter,
    SmolSwarmSamplingConfig,
    parse_qwen3_tool_calls,
)
from .smolswarm_orchestration import (
    STAGE13_NINE_ROLE_ORDER,
    HybridOrchestrationPipeline,
    HybridSwarmAgentExecutor,
    seed_stage13_specialized_roles,
)
from .tech_bridge import TechnologyRegistryBridge

__all__ = [
    "ALLOWED_CAPABILITY_TRANSITIONS",
    "AdmissionDecision",
    "AdmissionDecisionType",
    "AgentCapabilityRegistry",
    "AgentContextIsolator",
    "AgentExecutionAdapter",
    "CORE_EIGHT_ROLES",
    "CORE_THIRTEEN_STAGE_ROLES",
    "CapabilityLifecycleState",
    "CapabilityRecord",
    "ComponentDescriptor",
    "ComponentState",
    "DependencyCatalogue",
    "DeterministicSwarmMonitor",
    "DualBackendCoordinator",
    "ExecutionPlan",
    "ExecutionStep",
    "ExecutionStrategy",
    "HybridOrchestrationPipeline",
    "HybridSwarmAgentExecutor",
    "InferenceGatewayError",
    "InferenceGatewayRequest",
    "LazyComponentLoader",
    "LogicalAgentDefinition",
    "ManagedWorkerSupervisor",
    "PermissionProfile",
    "PressureLevel",
    "PriorityBand",
    "ProviderCompatibilityMeta",
    "ProviderDescriptor",
    "RemoteConsentError",
    "RemoteConsentManager",
    "ResourceClassification",
    "ResourceGovernor",
    "ResourceProfile",
    "RuntimeSessionRecord",
    "STAGE13_NINE_ROLE_ORDER",
    "ScopedDataFilter",
    "SessionLifecycleState",
    "SharedInferenceAgentExecutor",
    "SharedInferenceGateway",
    "SharedModelSessionManager",
    "SmolSwarmAcquisitionError",
    "SmolSwarmAcquisitionManager",
    "SmolSwarmBackendAdapter",
    "SmolSwarmSamplingConfig",
    "SmolSwarmSpec",
    "StartupTelemetry",
    "SwarmCommunicationBoard",
    "SwarmLearningCandidate",
    "SwarmLifecycleError",
    "SwarmMcpDispatcher",
    "SwarmOrchestrator",
    "SwarmPeiBridge",
    "SwarmRegistryError",
    "SwarmTask",
    "SwarmValidationError",
    "TaskLifecycleState",
    "TaskPriority",
    "TechnologyRegistryBridge",
    "TransmissionScope",
    "default_smolswarm_dir",
    "default_swarm_db_path",
    "parse_qwen3_tool_calls",
    "seed_stage13_specialized_roles",
]
