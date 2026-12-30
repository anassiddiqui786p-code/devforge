"""
DEVFORGE V2 — HYDRA Model Gateway

Unified, UI-independent orchestration gateway exposing:
  - generate(...)
  - stream_generate(...)
  - load_model(...)
  - unload_model()
  - switch_model(...)
  - get_model_status()
  - get_resource_status()
Supports Stage 14B.5 (experimental default), Stage 14B (comparison), base fallback,
custom model specifications, and optional authorized cloud fallback.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

from .adapter_manager import AdapterManager
from .config_schema import InferenceArchitectureConfig
from .fallback_controller import FallbackController
from .generation_config import GenerationConfigManager
from .inference_engine import CloudInferenceHandler, InferenceEngine, InferenceResult, StreamChunk
from .inference_telemetry import InferenceTelemetry
from .model_loader import ModelLoader
from .model_registry import ModelRegistry
from .model_unloader import ModelUnloader
from .prompt_manager import PromptTemplateManager
from .resource_monitor import ResourceMonitor


class HydraModelGateway:
    """Primary Stage 15 inference API independent of any desktop UI."""

    def __init__(
        self,
        config: Optional[InferenceArchitectureConfig] = None,
        *,
        config_path: Optional[Path] = None,
        workspace_root: Optional[Path] = None,
        cloud_handler: Optional[CloudInferenceHandler] = None,
        hf_model_factory: Optional[Callable[..., Any]] = None,
        hf_tokenizer_factory: Optional[Callable[..., Any]] = None,
        resource_monitor: Optional[ResourceMonitor] = None,
    ) -> None:
        self.config = config or InferenceArchitectureConfig.from_file_and_env(
            config_path=config_path,
            workspace_root=workspace_root,
        )
        self.resource_monitor = resource_monitor or ResourceMonitor(
            profile_override=self.config.memory_profile_override
        )
        self.prompt_manager = PromptTemplateManager()
        self.generation_manager = GenerationConfigManager()
        self.registry = ModelRegistry(self.config)
        self.adapter_manager = AdapterManager(self.registry, self.prompt_manager)
        self.unloader = ModelUnloader(self.resource_monitor)
        self.fallback_controller = FallbackController(
            base_fallback_key=self.registry.get_fallback_model_key(),
            allow_cloud_fallback=self.config.allow_cloud_fallback,
            cloud_fallback_key=self.config.cloud_fallback_model_key,
        )
        self.telemetry = InferenceTelemetry(log_path=self.config.telemetry_log_path)
        self.loader = ModelLoader(
            config=self.config,
            registry=self.registry,
            adapter_manager=self.adapter_manager,
            prompt_manager=self.prompt_manager,
            resource_monitor=self.resource_monitor,
            unloader=self.unloader,
            fallback_controller=self.fallback_controller,
            hf_model_factory=hf_model_factory,
            hf_tokenizer_factory=hf_tokenizer_factory,
        )
        self.engine = InferenceEngine(
            loader=self.loader,
            prompt_manager=self.prompt_manager,
            generation_manager=self.generation_manager,
            telemetry=self.telemetry,
            cloud_handler=cloud_handler,
        )

    def generate(
        self,
        prompt: str,
        *,
        task_id: Optional[str] = None,
        model_key: Optional[str] = None,
        input_context: Optional[str] = None,
        history: Optional[List[Dict[str, str]]] = None,
        preset: str = "coding_default",
        generation_overrides: Optional[Dict[str, Any]] = None,
        allow_fallback: bool = True,
        raise_on_context_overflow: bool = False,
    ) -> InferenceResult:
        """Run non-streaming code generation using lazy loading and automatic fallback protection."""
        return self.engine.generate(
            user_prompt=prompt,
            task_id=task_id,
            model_key=model_key,
            input_context=input_context,
            history=history,
            preset=preset,
            generation_overrides=generation_overrides,
            allow_fallback=allow_fallback,
            raise_on_context_overflow=raise_on_context_overflow,
        )

    def stream_generate(
        self,
        prompt: str,
        *,
        task_id: Optional[str] = None,
        model_key: Optional[str] = None,
        input_context: Optional[str] = None,
        history: Optional[List[Dict[str, str]]] = None,
        preset: str = "coding_default",
        generation_overrides: Optional[Dict[str, Any]] = None,
        allow_fallback: bool = True,
        raise_on_context_overflow: bool = False,
    ) -> Iterator[StreamChunk]:
        """Stream generated token deltas via TextIteratorStreamer."""
        return self.engine.stream_generate(
            user_prompt=prompt,
            task_id=task_id,
            model_key=model_key,
            input_context=input_context,
            history=history,
            preset=preset,
            generation_overrides=generation_overrides,
            allow_fallback=allow_fallback,
            raise_on_context_overflow=raise_on_context_overflow,
        )

    def load_model(
        self,
        model_key: Optional[str] = None,
        *,
        force_reload: bool = False,
        allow_fallback: bool = True,
    ) -> Dict[str, Any]:
        """Explicitly load the default or specified model/adapter and return its status."""
        self.loader.load(model_key=model_key, force_reload=force_reload, allow_fallback=allow_fallback)
        return self.get_model_status()

    def unload_model(self) -> Optional[Dict[str, Any]]:
        """Explicitly unload the resident model/adapter and reclaim RAM/VRAM."""
        res = self.loader.unload()
        return res.to_dict() if res is not None else None

    def switch_model(
        self,
        model_key: str,
        *,
        force_reload: bool = False,
        allow_fallback: bool = True,
    ) -> Dict[str, Any]:
        """Switch active adapter or base model, reusing base weights cleanly when compatible."""
        self.loader.load(model_key=model_key, force_reload=force_reload, allow_fallback=allow_fallback)
        return self.get_model_status()

    def get_model_status(self) -> Dict[str, Any]:
        """Inspect currently loaded model/adapter state, default key, and fallback audit log."""
        bundle = self.loader.active_bundle
        return {
            "loaded": bundle is not None,
            "default_model_key": self.registry.get_default_model_key(),
            "fallback_model_key": self.registry.get_fallback_model_key(),
            "active_model_key": bundle.active_model_key if bundle else None,
            "requested_model_key": bundle.requested_model_key if bundle else None,
            "is_adapter_active": bundle.is_adapter_active if bundle else False,
            "base_model": bundle.spec.base_model_name_or_path if bundle else None,
            "adapter_sha256": bundle.integrity_report.weights_sha256 if bundle else None,
            "quantization": bundle.quantization_used.value if bundle else None,
            "device": bundle.device if bundle else None,
            "loaded_at_utc": bundle.loaded_at_utc if bundle else None,
            "fallback_occurred": bool(bundle and bundle.fallback_event is not None),
            "last_fallback_reason": (
                bundle.fallback_event.reason if (bundle and bundle.fallback_event) else None
            ),
            "fallback_events_count": len(self.fallback_controller.get_events()),
            "registered_models": self.registry.list_models(),
        }

    def get_resource_status(self) -> Dict[str, Any]:
        """Inspect live host CPU, RAM, GPU, VRAM, active profile, and 1.5B load feasibility."""
        snap = self.resource_monitor.get_snapshot()
        feasibility = self.resource_monitor.assess_load_feasibility(
            requested_quantization=self.config.quantization_mode,
            allow_cloud_fallback=self.config.allow_cloud_fallback,
            snapshot=snap,
        )
        return {
            "snapshot": snap.to_dict(),
            "default_1_5b_load_feasibility": {
                "allowed": feasibility.allowed,
                "profile": feasibility.profile.value,
                "recommended_quantization": feasibility.recommended_quantization.value,
                "estimated_ram_gb": feasibility.estimated_ram_gb,
                "estimated_vram_gb": feasibility.estimated_vram_gb,
                "reason": feasibility.reason,
                "should_use_cloud_fallback": feasibility.should_use_cloud_fallback,
            },
            "telemetry_summary": self.telemetry.get_summary(),
        }
