"""
DEVFORGE V2 — Model Loader

Lazy-loads base models, tokenizers, and LoRA adapters cleanly with hardware-aware
quantization, pre-load SHA256 verification, memory-limit guards, and explicit error
handling on adapter or OOM failure.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from .adapter_manager import AdapterManager
from .config_schema import InferenceArchitectureConfig, ModelSpec, QuantizationMode
from .fallback_controller import FallbackController, FallbackEvent
from .model_registry import ModelIntegrityReport, ModelRegistry
from .model_unloader import ModelUnloader, UnloadResult
from .prompt_manager import PromptTemplateManager, TokenizerValidationResult
from .resource_monitor import LoadFeasibilityReport, ResourceMonitor

logger = logging.getLogger("devforge.inference.loader")


class ModelLoadError(RuntimeError):
    """Raised when loading the requested model (and any permitted fallback) fails."""


class MemoryLimitError(ModelLoadError):
    """Raised when host RAM or GPU VRAM headroom is insufficient to safely load weights."""


@dataclass
class LoadedModelBundle:
    """Represents the currently resident model/adapter/tokenizer stack in memory."""
    active_model_key: str
    requested_model_key: str
    spec: ModelSpec
    base_model: Any
    model: Any
    tokenizer: Any
    quantization_used: QuantizationMode
    device: str
    tokenizer_validation: TokenizerValidationResult
    integrity_report: ModelIntegrityReport
    feasibility_report: LoadFeasibilityReport
    loaded_at_utc: str
    fallback_event: Optional[FallbackEvent] = None
    is_adapter_active: bool = False


class ModelLoader:
    """
    Coordinates safe lazy loading, adapter hot-switching, fallback recovery,
    and explicit unloading of DEVFORGE models.
    """

    def __init__(
        self,
        config: InferenceArchitectureConfig,
        registry: ModelRegistry,
        adapter_manager: Optional[AdapterManager] = None,
        prompt_manager: Optional[PromptTemplateManager] = None,
        resource_monitor: Optional[ResourceMonitor] = None,
        unloader: Optional[ModelUnloader] = None,
        fallback_controller: Optional[FallbackController] = None,
        hf_model_factory: Optional[Callable[..., Any]] = None,
        hf_tokenizer_factory: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.config = config
        self.registry = registry
        self.prompt_manager = prompt_manager or PromptTemplateManager()
        self.adapter_manager = adapter_manager or AdapterManager(registry, self.prompt_manager)
        self.resource_monitor = resource_monitor or ResourceMonitor(profile_override=config.memory_profile_override)
        self.unloader = unloader or ModelUnloader(self.resource_monitor)
        self.fallback_controller = fallback_controller or FallbackController(
            base_fallback_key=registry.get_fallback_model_key(),
            allow_cloud_fallback=config.allow_cloud_fallback,
            cloud_fallback_key=config.cloud_fallback_model_key,
        )
        self._hf_model_factory = hf_model_factory
        self._hf_tokenizer_factory = hf_tokenizer_factory
        self._active: Optional[LoadedModelBundle] = None

    @property
    def active_bundle(self) -> Optional[LoadedModelBundle]:
        return self._active

    def is_loaded(self) -> bool:
        return self._active is not None

    def load(
        self,
        model_key: Optional[str] = None,
        force_reload: bool = False,
        allow_fallback: bool = True,
    ) -> LoadedModelBundle:
        """
        Load a model or LoRA adapter cleanly.
        If an adapter fails integrity, compatibility, or attachment and `allow_fallback=True`,
        safely falls back to the base model while recording the fallback event and error.
        """
        if model_key is None:
            target_key = (
                self._active.active_model_key
                if self._active is not None
                else self.registry.get_default_model_key()
            )
        else:
            target_key = model_key
        if not force_reload and self._active is not None and self._active.active_model_key == target_key:
            return self._active

        spec = self.registry.get_spec(target_key)

        try:
            return self._load_exact(target_key, requested_key=target_key, fallback_event=None, force_reload=force_reload)
        except Exception as exc:
            logger.error("Failed loading model %r: %s", target_key, exc)
            if not allow_fallback:
                raise

            is_oom = isinstance(exc, MemoryLimitError) or self._is_oom_exception(exc)
            if is_oom:
                # Clear partial allocations immediately before fallback decision
                self.unload()

            event = self.fallback_controller.decide_after_load_failure(
                requested_model_key=target_key,
                exc=exc,
                is_adapter=spec.is_adapter,
                is_memory_limit=is_oom,
            )
            if event is None:
                raise

            fallback_spec = self.registry.get_spec(event.fallback_target_key)
            if fallback_spec.is_cloud:
                # Return a lightweight cloud bundle descriptor (actual inference routed by engine/gateway)
                snap = self.resource_monitor.get_snapshot()
                feasibility = self.resource_monitor.assess_load_feasibility(snapshot=snap)
                integrity = self.registry.verify_model_integrity(fallback_spec.model_key)
                bundle = LoadedModelBundle(
                    active_model_key=fallback_spec.model_key,
                    requested_model_key=target_key,
                    spec=fallback_spec,
                    base_model=None,
                    model=None,
                    tokenizer=None,
                    quantization_used=QuantizationMode.AUTO,
                    device="cloud",
                    tokenizer_validation=self.prompt_manager.validate_tokenizer(None),
                    integrity_report=integrity,
                    feasibility_report=feasibility,
                    loaded_at_utc=datetime.now(timezone.utc).isoformat(),
                    fallback_event=event,
                    is_adapter_active=False,
                )
                self._active = bundle
                return bundle

            return self._load_exact(
                event.fallback_target_key,
                requested_key=target_key,
                fallback_event=event,
                force_reload=force_reload,
            )

    def unload(self) -> Optional[UnloadResult]:
        """Explicitly unload the resident model/adapter and clear caches."""
        if self._active is None:
            return None
        prev_key = self._active.active_model_key
        model_ref = self._active.model
        base_ref = self._active.base_model
        tok_ref = self._active.tokenizer
        self._active = None
        return self.unloader.unload(
            model=model_ref,
            base_model=base_ref,
            tokenizer=tok_ref,
            previous_model_key=prev_key,
        )

    def _load_exact(
        self,
        model_key: str,
        requested_key: str,
        fallback_event: Optional[FallbackEvent],
        force_reload: bool,
    ) -> LoadedModelBundle:
        spec = self.registry.get_spec(model_key)
        integrity = self.registry.verify_model_integrity(model_key)
        if not integrity.verified:
            raise ModelLoadError(
                f"Model integrity check failed for {model_key!r}: {'; '.join(integrity.errors)}"
            )

        if spec.is_cloud:
            snap = self.resource_monitor.get_snapshot()
            feasibility = self.resource_monitor.assess_load_feasibility(snapshot=snap)
            bundle = LoadedModelBundle(
                active_model_key=model_key,
                requested_model_key=requested_key,
                spec=spec,
                base_model=None,
                model=None,
                tokenizer=None,
                quantization_used=QuantizationMode.AUTO,
                device="cloud",
                tokenizer_validation=self.prompt_manager.validate_tokenizer(None),
                integrity_report=integrity,
                feasibility_report=feasibility,
                loaded_at_utc=datetime.now(timezone.utc).isoformat(),
                fallback_event=fallback_event,
                is_adapter_active=False,
            )
            self._active = bundle
            return bundle

        # Validate adapter structure/config before allocating base weights
        if spec.is_adapter:
            val_res = self.adapter_manager.validate_adapter(model_key, verify_checksums=False)
            if not val_res.compatible:
                raise ModelLoadError(
                    f"Adapter {model_key!r} failed compatibility validation: {'; '.join(val_res.errors)}"
                )

        # Hot-switch if compatible base model is already resident and not forcing full reload
        can_reuse_base = (
            not force_reload
            and self._active is not None
            and not self._active.spec.is_cloud
            and self._active.base_model is not None
            and self._active.spec.base_model_name_or_path == spec.base_model_name_or_path
        )

        if can_reuse_base:
            assert self._active is not None
            unwrapped_base = self.adapter_manager.detach_adapter(self._active.model)
            tokenizer = self._active.tokenizer
            tok_val = self._active.tokenizer_validation
            quant_used = self._active.quantization_used
            feasibility = self._active.feasibility_report
        else:
            if self._active is not None:
                self.unload()

            # Check host memory BEFORE calling from_pretrained
            snap = self.resource_monitor.get_snapshot()
            est_ram, est_vram = self._estimate_spec_memory(spec)
            feasibility = self.resource_monitor.assess_load_feasibility(
                requested_quantization=self.config.quantization_mode,
                estimated_ram_override_gb=est_ram,
                estimated_vram_override_gb=est_vram,
                allow_cloud_fallback=self.config.allow_cloud_fallback,
                snapshot=snap,
            )
            if self.config.enforce_memory_limits and not feasibility.allowed:
                raise MemoryLimitError(feasibility.reason)

            quant_used = feasibility.recommended_quantization
            tokenizer = self._load_tokenizer(spec)
            tok_val = self.prompt_manager.validate_tokenizer(tokenizer)
            if not tok_val.compatible:
                raise ModelLoadError(
                    f"Tokenizer validation failed for {model_key!r}: {'; '.join(tok_val.errors)}"
                )
            unwrapped_base = self._load_base_model(spec, quant_used)

        if spec.is_adapter:
            active_model = self.adapter_manager.attach_adapter(
                base_model=unwrapped_base,
                model_key=model_key,
                tokenizer=tokenizer,
                verify_checksums=False,  # Already verified above
            )
            is_adapter_active = True
        else:
            active_model = unwrapped_base
            if hasattr(active_model, "eval"):
                active_model.eval()
            is_adapter_active = False

        device_str = self._infer_model_device(active_model)
        bundle = LoadedModelBundle(
            active_model_key=model_key,
            requested_model_key=requested_key,
            spec=spec,
            base_model=unwrapped_base,
            model=active_model,
            tokenizer=tokenizer,
            quantization_used=quant_used,
            device=device_str,
            tokenizer_validation=tok_val,
            integrity_report=integrity,
            feasibility_report=feasibility,
            loaded_at_utc=datetime.now(timezone.utc).isoformat(),
            fallback_event=fallback_event,
            is_adapter_active=is_adapter_active,
        )
        self._active = bundle
        return bundle

    def _estimate_spec_memory(self, spec: ModelSpec) -> tuple[Optional[float], Optional[float]]:
        """Allow test/small local models to declare custom footprint metadata."""
        meta_ram = spec.metadata.get("estimated_ram_gb")
        meta_vram = spec.metadata.get("estimated_vram_gb")
        return (
            float(meta_ram) if meta_ram is not None else None,
            float(meta_vram) if meta_vram is not None else None,
        )

    def _load_tokenizer(self, spec: ModelSpec) -> Any:
        if self._hf_tokenizer_factory is not None:
            return self._hf_tokenizer_factory(spec)

        from transformers import AutoTokenizer  # type: ignore

        adapter_dir = self.registry.resolve_adapter_path(spec.model_key) if spec.is_adapter else None
        has_full_adapter_tok = (
            adapter_dir is not None
            and (adapter_dir / "tokenizer_config.json").exists()
            and ((adapter_dir / "tokenizer.json").exists() or (adapter_dir / "vocab.json").exists())
        )
        source = str(adapter_dir) if has_full_adapter_tok else spec.base_model_name_or_path
        local_only = Path(source).exists()
        return AutoTokenizer.from_pretrained(
            source,
            trust_remote_code=False,
            local_files_only=local_only,
        )

    def _load_base_model(self, spec: ModelSpec, quant: QuantizationMode) -> Any:
        if self._hf_model_factory is not None:
            return self._hf_model_factory(spec, quant)

        import torch  # type: ignore
        from transformers import AutoModelForCausalLM  # type: ignore

        source = spec.base_model_name_or_path
        local_only = Path(source).exists()
        load_kwargs: Dict[str, Any] = {
            "trust_remote_code": False,
            "local_files_only": local_only,
            "low_cpu_mem_usage": True,
        }

        if torch.cuda.is_available():
            load_kwargs["device_map"] = "auto"
            if quant == QuantizationMode.NF4_4BIT:
                from transformers import BitsAndBytesConfig  # type: ignore
                load_kwargs["quantization_config"] = BitsAndBytesConfig(
                    load_in_4bit=True,
                    bnb_4bit_quant_type="nf4",
                    bnb_4bit_compute_dtype=torch.float16,
                    bnb_4bit_use_double_quant=True,
                )
            elif quant == QuantizationMode.BF16:
                load_kwargs["dtype"] = torch.bfloat16
            elif quant == QuantizationMode.FP16:
                load_kwargs["dtype"] = torch.float16
            else:
                load_kwargs["dtype"] = torch.float32
        else:
            load_kwargs["dtype"] = torch.float32

        try:
            model = AutoModelForCausalLM.from_pretrained(source, **load_kwargs)
        except TypeError:
            if "dtype" in load_kwargs:
                load_kwargs["torch_dtype"] = load_kwargs.pop("dtype")
            model = AutoModelForCausalLM.from_pretrained(source, **load_kwargs)
        model.eval()
        return model

    @staticmethod
    def _infer_model_device(model: Any) -> str:
        if model is None:
            return "none"
        dev = getattr(model, "device", None)
        if dev is not None:
            return str(dev)
        try:
            first_param = next(model.parameters())
            return str(first_param.device)
        except Exception:
            return "unknown"

    @staticmethod
    def _is_oom_exception(exc: Exception) -> bool:
        msg = str(exc).lower()
        return (
            isinstance(exc, MemoryError)
            or "out of memory" in msg
            or "cuda oom" in msg
            or "memory allocation" in msg
        )
