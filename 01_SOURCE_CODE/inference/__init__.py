"""
DEVFORGE V2 — Stage 15 Modular Inference Architecture Package
"""

from .config_schema import (
    BASE_MODEL_KEY,
    DEFAULT_BASE_MODEL_ID,
    HardwareMemoryProfile,
    InferenceArchitectureConfig,
    ModelRole,
    ModelSpec,
    QuantizationMode,
    STAGE14B5_EXPECTED_SHA256,
    STAGE14B5_MODEL_KEY,
    STAGE14B_EXPECTED_SHA256,
    STAGE14B_MODEL_KEY,
    VerificationStatus,
    build_default_model_specs,
)
from .generation_config import GenerationConfig, GenerationConfigManager
from .prompt_manager import (
    DEVFORGE_SYSTEM_PROMPT,
    EXPECTED_EOS_TOKEN,
    EXPECTED_PAD_TOKEN,
    FormattedPrompt,
    PromptTemplateManager,
    TokenizerValidationResult,
)
from .adapter_manager import AdapterCompatibilityError, AdapterManager, AdapterValidationResult
from .fallback_controller import FallbackController, FallbackEvent
from .hydra_gateway import HydraModelGateway
from .inference_engine import CloudInferenceHandler, InferenceEngine, InferenceResult, StreamChunk
from .inference_telemetry import InferenceTelemetry, InferenceTelemetryRecord
from .model_loader import LoadedModelBundle, MemoryLimitError, ModelLoadError, ModelLoader
from .model_registry import (
    ModelIntegrityError,
    ModelIntegrityReport,
    ModelNotFoundError,
    ModelRegistry,
    ModelRegistryError,
    compute_sha256,
)
from .model_unloader import ModelUnloader, UnloadResult
from .resource_monitor import LoadFeasibilityReport, ResourceMonitor, ResourceSnapshot

__all__ = [
    "AdapterCompatibilityError",
    "AdapterManager",
    "AdapterValidationResult",
    "BASE_MODEL_KEY",
    "CloudInferenceHandler",
    "FallbackController",
    "FallbackEvent",
    "HydraModelGateway",
    "InferenceEngine",
    "InferenceResult",
    "InferenceTelemetry",
    "InferenceTelemetryRecord",
    "LoadedModelBundle",
    "MemoryLimitError",
    "ModelIntegrityError",
    "ModelIntegrityReport",
    "ModelLoadError",
    "ModelLoader",
    "ModelNotFoundError",
    "ModelRegistry",
    "ModelRegistryError",
    "ModelUnloader",
    "UnloadResult",
    "compute_sha256",
    "DEFAULT_BASE_MODEL_ID",
    "DEVFORGE_SYSTEM_PROMPT",
    "EXPECTED_EOS_TOKEN",
    "EXPECTED_PAD_TOKEN",
    "FormattedPrompt",
    "GenerationConfig",
    "GenerationConfigManager",
    "HardwareMemoryProfile",
    "InferenceArchitectureConfig",
    "LoadFeasibilityReport",
    "ModelRole",
    "ModelSpec",
    "PromptTemplateManager",
    "QuantizationMode",
    "ResourceMonitor",
    "ResourceSnapshot",
    "STAGE14B5_EXPECTED_SHA256",
    "STAGE14B5_MODEL_KEY",
    "STAGE14B_EXPECTED_SHA256",
    "STAGE14B_MODEL_KEY",
    "StreamChunk",
    "TokenizerValidationResult",
    "VerificationStatus",
    "build_default_model_specs",
]
