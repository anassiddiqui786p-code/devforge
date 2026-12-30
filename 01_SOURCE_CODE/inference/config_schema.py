"""
DEVFORGE V2 — Stage 15 Inference Architecture Configuration Schemas

Defines UI-independent configuration models, profile definitions, model identifiers,
and path resolution rules for modular local/cloud inference.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


class HardwareMemoryProfile(str, Enum):
    """Supported host memory tier profiles."""
    STRICT_4GB = "4gb_strict"
    BALANCED_8GB = "8gb_balanced"
    EXPANDED_16GB = "16gb_expanded"


class ModelRole(str, Enum):
    """Logical role of a registered model or adapter."""
    EXPERIMENTAL_DEFAULT = "experimental_default"
    COMPARISON = "comparison"
    FALLBACK_BASE = "fallback_base"
    CLOUD_AUTHORIZED = "cloud_authorized"


class VerificationStatus(str, Enum):
    """CEICLE-compatible verification lifecycle status."""
    UNVERIFIED = "UNVERIFIED"
    VERIFIED_PASS = "VERIFIED_PASS"
    VERIFIED_FAIL = "VERIFIED_FAIL"
    EXECUTION_ERROR = "EXECUTION_ERROR"


class QuantizationMode(str, Enum):
    """Precision / quantization loading modes."""
    AUTO = "auto"
    FP32 = "float32"
    FP16 = "float16"
    BF16 = "bfloat16"
    NF4_4BIT = "nf4_4bit"
    INT8 = "int8"


# Exact verified Stage 14B.5 / Stage 14B / Base configuration defaults
DEFAULT_BASE_MODEL_ID = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
STAGE14B5_MODEL_KEY = "stage14b5_qlora"
STAGE14B_MODEL_KEY = "stage14_qlora"
BASE_MODEL_KEY = "qwen25_coder_1_5b_base"

STAGE14B5_EXPECTED_SHA256 = "9848ea0f6548ac57562e771a85f2b2dac28205d4d30ea192c08ebe37317a4b3e"
STAGE14B_EXPECTED_SHA256 = "cd05e1efac2e9199217207060d3f6f7632e663727b1e951f6a863d0294a787dc"


@dataclass(frozen=True)
class ModelSpec:
    """Declarative specification for a base model, LoRA adapter, or cloud endpoint."""
    model_key: str
    display_name: str
    base_model_name_or_path: str
    role: ModelRole
    is_adapter: bool = False
    adapter_path: Optional[str] = None
    fallback_adapter_paths: List[str] = field(default_factory=list)
    expected_weights_sha256: Optional[str] = None
    weights_filename: str = "adapter_model.safetensors"
    requires_checksum_verification: bool = True
    is_cloud: bool = False
    cloud_endpoint: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def resolve_adapter_dir(self, workspace_root: Optional[Path] = None) -> Optional[Path]:
        """Resolve adapter directory from primary or configured fallback paths."""
        if not self.is_adapter:
            return None
        root = workspace_root or Path.cwd()
        candidates: List[str] = []
        if self.adapter_path:
            candidates.append(self.adapter_path)
        candidates.extend(self.fallback_adapter_paths)

        for raw in candidates:
            p = Path(raw)
            resolved = p if p.is_absolute() else (root / p)
            if resolved.exists():
                return resolved

        if self.adapter_path:
            p = Path(self.adapter_path)
            return p if p.is_absolute() else (root / p)
        return None


@dataclass
class InferenceArchitectureConfig:
    """Top-level runtime configuration for Stage 15 HYDRA / Inference Gateway."""
    workspace_root: Path = field(default_factory=lambda: Path(__file__).resolve().parents[2])
    default_model_key: str = STAGE14B5_MODEL_KEY
    fallback_model_key: str = BASE_MODEL_KEY
    allow_cloud_fallback: bool = False
    cloud_fallback_model_key: Optional[str] = None
    enforce_memory_limits: bool = True
    memory_profile_override: Optional[HardwareMemoryProfile] = None
    quantization_mode: QuantizationMode = QuantizationMode.AUTO
    lazy_load: bool = True
    auto_unload_on_switch: bool = True
    telemetry_log_path: Optional[Path] = None
    config_file_path: Optional[Path] = None
    custom_models: Dict[str, ModelSpec] = field(default_factory=lambda: build_default_model_specs())

    def __post_init__(self) -> None:
        self.workspace_root = Path(self.workspace_root).resolve()
        if self.telemetry_log_path is None:
            self.telemetry_log_path = (
                self.workspace_root / "07_LOGS" / "inference" / "stage15_inference_telemetry.jsonl"
            )
        else:
            self.telemetry_log_path = Path(self.telemetry_log_path)

    @classmethod
    def from_file_and_env(
        cls,
        config_path: Optional[Path] = None,
        workspace_root: Optional[Path] = None,
    ) -> "InferenceArchitectureConfig":
        """
        Load configuration from an optional JSON config file and environment variables
        without hardcoding paths.
        Env vars supported:
          - DEVFORGE_DEFAULT_MODEL
          - DEVFORGE_STAGE14B5_ADAPTER_PATH
          - DEVFORGE_STAGE14B_ADAPTER_PATH
          - DEVFORGE_BASE_MODEL_PATH
          - DEVFORGE_MEMORY_PROFILE
          - DEVFORGE_ALLOW_CLOUD_FALLBACK
          - DEVFORGE_TELEMETRY_LOG
        """
        root = Path(workspace_root).resolve() if workspace_root else Path(__file__).resolve().parents[2]
        raw_cfg: Dict[str, Any] = {}

        if config_path is not None and Path(config_path).exists():
            with open(config_path, "r", encoding="utf-8") as f:
                raw_cfg = json.load(f)

        default_model = os.environ.get(
            "DEVFORGE_DEFAULT_MODEL",
            raw_cfg.get("default_model_key", STAGE14B5_MODEL_KEY),
        )
        fallback_model = raw_cfg.get("fallback_model_key", BASE_MODEL_KEY)
        base_model_path = os.environ.get(
            "DEVFORGE_BASE_MODEL_PATH",
            raw_cfg.get("base_model_name_or_path", DEFAULT_BASE_MODEL_ID),
        )
        stage14b5_path = os.environ.get(
            "DEVFORGE_STAGE14B5_ADAPTER_PATH",
            raw_cfg.get("stage14b5_adapter_path", "05_MODELS/stage14b5_qlora_adapter"),
        )
        stage14b_path = os.environ.get(
            "DEVFORGE_STAGE14B_ADAPTER_PATH",
            raw_cfg.get("stage14b_adapter_path", "05_MODELS/stage14_qlora_adapter"),
        )

        profile_raw = os.environ.get("DEVFORGE_MEMORY_PROFILE", raw_cfg.get("memory_profile"))
        profile_override = HardwareMemoryProfile(profile_raw) if profile_raw else None

        allow_cloud_env = os.environ.get("DEVFORGE_ALLOW_CLOUD_FALLBACK")
        if allow_cloud_env is not None:
            allow_cloud = allow_cloud_env.strip().lower() in ("1", "true", "yes", "on")
        else:
            allow_cloud = bool(raw_cfg.get("allow_cloud_fallback", False))

        telemetry_env = os.environ.get("DEVFORGE_TELEMETRY_LOG", raw_cfg.get("telemetry_log_path"))
        telemetry_path = Path(telemetry_env) if telemetry_env else None

        custom_models = build_default_model_specs(
            base_model_name_or_path=base_model_path,
            stage14b5_adapter_path=stage14b5_path,
            stage14b_adapter_path=stage14b_path,
        )

        for key, spec_dict in raw_cfg.get("models", {}).items():
            custom_models[key] = ModelSpec(
                model_key=key,
                display_name=spec_dict.get("display_name", key),
                base_model_name_or_path=spec_dict.get("base_model_name_or_path", base_model_path),
                role=ModelRole(spec_dict.get("role", ModelRole.COMPARISON.value)),
                is_adapter=bool(spec_dict.get("is_adapter", False)),
                adapter_path=spec_dict.get("adapter_path"),
                fallback_adapter_paths=list(spec_dict.get("fallback_adapter_paths", [])),
                expected_weights_sha256=spec_dict.get("expected_weights_sha256"),
                weights_filename=spec_dict.get("weights_filename", "adapter_model.safetensors"),
                requires_checksum_verification=bool(spec_dict.get("requires_checksum_verification", True)),
                is_cloud=bool(spec_dict.get("is_cloud", False)),
                cloud_endpoint=spec_dict.get("cloud_endpoint"),
                metadata=dict(spec_dict.get("metadata", {})),
            )

        return cls(
            workspace_root=root,
            default_model_key=default_model,
            fallback_model_key=fallback_model,
            allow_cloud_fallback=allow_cloud,
            cloud_fallback_model_key=raw_cfg.get("cloud_fallback_model_key"),
            enforce_memory_limits=bool(raw_cfg.get("enforce_memory_limits", True)),
            memory_profile_override=profile_override,
            quantization_mode=QuantizationMode(raw_cfg.get("quantization_mode", QuantizationMode.AUTO.value)),
            lazy_load=bool(raw_cfg.get("lazy_load", True)),
            auto_unload_on_switch=bool(raw_cfg.get("auto_unload_on_switch", True)),
            telemetry_log_path=telemetry_path,
            config_file_path=config_path,
            custom_models=custom_models,
        )


def build_default_model_specs(
    base_model_name_or_path: str = DEFAULT_BASE_MODEL_ID,
    stage14b5_adapter_path: str = "05_MODELS/stage14b5_qlora_adapter",
    stage14b_adapter_path: str = "05_MODELS/stage14_qlora_adapter",
) -> Dict[str, ModelSpec]:
    """Construct default model registry specifications with configurable paths."""
    return {
        STAGE14B5_MODEL_KEY: ModelSpec(
            model_key=STAGE14B5_MODEL_KEY,
            display_name="DEVFORGE Stage 14B.5 QLoRA (Experimental Default)",
            base_model_name_or_path=base_model_name_or_path,
            role=ModelRole.EXPERIMENTAL_DEFAULT,
            is_adapter=True,
            adapter_path=stage14b5_adapter_path,
            fallback_adapter_paths=[
                "DEVFORGE_V2/02_MODELS/adapters/stage14b5_qlora_adapter",
                "05_MODELS/stage14b5_qlora_adapter",
            ],
            expected_weights_sha256=STAGE14B5_EXPECTED_SHA256,
            metadata={"stage": "14B.5", "training_dataset": "golden_sft_v2_train.jsonl"},
        ),
        STAGE14B_MODEL_KEY: ModelSpec(
            model_key=STAGE14B_MODEL_KEY,
            display_name="DEVFORGE Stage 14B QLoRA (Comparison Model)",
            base_model_name_or_path=base_model_name_or_path,
            role=ModelRole.COMPARISON,
            is_adapter=True,
            adapter_path=stage14b_adapter_path,
            fallback_adapter_paths=[
                "DEVFORGE_V2/02_MODELS/adapters/stage14_qlora_adapter",
                "05_MODELS/stage14_qlora_adapter",
            ],
            expected_weights_sha256=STAGE14B_EXPECTED_SHA256,
            metadata={"stage": "14B", "training_dataset": "golden_sft_v1_train.jsonl"},
        ),
        BASE_MODEL_KEY: ModelSpec(
            model_key=BASE_MODEL_KEY,
            display_name="Qwen2.5-Coder-1.5B-Instruct (Base Fallback)",
            base_model_name_or_path=base_model_name_or_path,
            role=ModelRole.FALLBACK_BASE,
            is_adapter=False,
            adapter_path=None,
            expected_weights_sha256=None,
            requires_checksum_verification=False,
            metadata={"stage": "base"},
        ),
    }
