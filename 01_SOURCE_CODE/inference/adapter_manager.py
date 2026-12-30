"""
DEVFORGE V2 — Adapter Manager

Validates LoRA adapter configuration and tokenizer compatibility against the base model,
loads adapters safely in non-trainable inference mode, supports clean adapter switching
between Stage 14B.5 (experimental default) and Stage 14B (comparison), and detaches
cleanly for base fallback.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config_schema import ModelSpec
from .model_registry import ModelIntegrityError, ModelRegistry
from .prompt_manager import EXPECTED_EOS_TOKEN, EXPECTED_PAD_TOKEN, PromptTemplateManager


class AdapterCompatibilityError(RuntimeError):
    """Raised when an adapter fails structural or tokenizer compatibility validation."""


@dataclass(frozen=True)
class AdapterValidationResult:
    """Validation result for an adapter directory prior to attaching to base model."""
    model_key: str
    adapter_dir: str
    compatible: bool
    peft_type: Optional[str]
    base_model_name_or_path: Optional[str]
    rank: Optional[int]
    lora_alpha: Optional[int]
    task_type: Optional[str]
    target_modules: List[str]
    eos_token: Optional[str]
    pad_token: Optional[str]
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AdapterManager:
    """Manages LoRA adapter compatibility validation, attachment, switching, and detachment."""

    def __init__(
        self,
        registry: ModelRegistry,
        prompt_manager: Optional[PromptTemplateManager] = None,
    ) -> None:
        self.registry = registry
        self.prompt_manager = prompt_manager or PromptTemplateManager()

    def validate_adapter(
        self,
        model_key: str,
        expected_base_model: Optional[str] = None,
        verify_checksums: bool = True,
    ) -> AdapterValidationResult:
        """Validate integrity, adapter_config.json schema, base model match, and tokenizer metadata."""
        spec = self.registry.get_spec(model_key)
        if not spec.is_adapter:
            raise AdapterCompatibilityError(f"Model {model_key!r} is not configured as an adapter")

        if verify_checksums:
            integrity = self.registry.verify_model_integrity(model_key)
            if not integrity.verified:
                raise ModelIntegrityError(
                    f"Integrity verification failed for adapter {model_key!r}: {'; '.join(integrity.errors)}"
                )

        adapter_dir = self.registry.resolve_adapter_path(model_key)
        if adapter_dir is None or not adapter_dir.exists():
            raise AdapterCompatibilityError(f"Adapter directory does not exist for {model_key!r}")

        errors: List[str] = []
        warnings: List[str] = []

        cfg_path = adapter_dir / "adapter_config.json"
        if not cfg_path.exists():
            raise AdapterCompatibilityError(f"Missing adapter_config.json in {adapter_dir}")

        try:
            adapter_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise AdapterCompatibilityError(f"Invalid adapter_config.json in {adapter_dir}: {exc}") from exc

        peft_type = adapter_cfg.get("peft_type")
        cfg_base = adapter_cfg.get("base_model_name_or_path")
        rank = adapter_cfg.get("r")
        lora_alpha = adapter_cfg.get("lora_alpha")
        task_type = adapter_cfg.get("task_type")
        target_modules = list(adapter_cfg.get("target_modules") or [])

        if peft_type != "LORA":
            errors.append(f"Unsupported peft_type={peft_type!r} (expected 'LORA')")
        if task_type != "CAUSAL_LM":
            errors.append(f"Unsupported task_type={task_type!r} (expected 'CAUSAL_LM')")
        if not target_modules:
            errors.append("adapter_config.json specifies empty target_modules")

        target_base = expected_base_model or spec.base_model_name_or_path
        if cfg_base and target_base and Path(target_base).name.lower() not in cfg_base.lower() and cfg_base != target_base:
            # Allow local mounted base paths that share Qwen2.5-Coder-1.5B-Instruct family name
            if "qwen2.5-coder-1.5b" not in target_base.lower():
                errors.append(
                    f"Adapter base_model_name_or_path={cfg_base!r} does not match expected base={target_base!r}"
                )

        # Check bundled adapter tokenizer_config.json if present
        tok_cfg_path = adapter_dir / "tokenizer_config.json"
        eos_tok: Optional[str] = None
        pad_tok: Optional[str] = None
        if tok_cfg_path.exists():
            try:
                tok_cfg = json.loads(tok_cfg_path.read_text(encoding="utf-8"))
                eos_tok = tok_cfg.get("eos_token")
                pad_tok = tok_cfg.get("pad_token")
                if eos_tok != EXPECTED_EOS_TOKEN:
                    errors.append(f"Adapter tokenizer eos_token={eos_tok!r}, expected {EXPECTED_EOS_TOKEN!r}")
                if pad_tok is None:
                    errors.append("Adapter tokenizer_config.json has pad_token=None")
                elif pad_tok != EXPECTED_PAD_TOKEN:
                    warnings.append(f"Adapter tokenizer pad_token={pad_tok!r} (expected {EXPECTED_PAD_TOKEN!r})")
            except Exception as exc:
                errors.append(f"Failed to parse adapter tokenizer_config.json: {exc}")
        else:
            warnings.append("Adapter directory has no tokenizer_config.json; base tokenizer will be validated instead")

        return AdapterValidationResult(
            model_key=model_key,
            adapter_dir=str(adapter_dir),
            compatible=(len(errors) == 0),
            peft_type=peft_type,
            base_model_name_or_path=cfg_base,
            rank=int(rank) if rank is not None else None,
            lora_alpha=int(lora_alpha) if lora_alpha is not None else None,
            task_type=task_type,
            target_modules=target_modules,
            eos_token=eos_tok,
            pad_token=pad_tok,
            errors=errors,
            warnings=warnings,
        )

    def attach_adapter(
        self,
        base_model: Any,
        model_key: str,
        tokenizer: Any = None,
        verify_checksums: bool = True,
    ) -> Any:
        """
        Attach a validated LoRA adapter onto an already-loaded base model in read-only
        inference mode (`is_trainable=False`).
        """
        validation = self.validate_adapter(model_key, verify_checksums=verify_checksums)
        if not validation.compatible:
            raise AdapterCompatibilityError(
                f"Adapter {model_key!r} failed compatibility checks: {'; '.join(validation.errors)}"
            )

        if tokenizer is not None:
            tok_res = self.prompt_manager.validate_tokenizer(tokenizer)
            if not tok_res.compatible:
                raise AdapterCompatibilityError(
                    f"Tokenizer failed compatibility check before attaching {model_key!r}: {'; '.join(tok_res.errors)}"
                )

        try:
            from peft import PeftModel  # type: ignore
        except ImportError as exc:
            raise AdapterCompatibilityError("peft package is required to load LoRA adapters") from exc

        # Ensure base_model is unwrapped if previously wrapped with another PeftModel
        clean_base = self.detach_adapter(base_model)
        peft_model = PeftModel.from_pretrained(
            clean_base,
            validation.adapter_dir,
            adapter_name=model_key,
            is_trainable=False,
        )
        peft_model.eval()
        return peft_model

    @staticmethod
    def detach_adapter(model: Any) -> Any:
        """
        Cleanly remove PEFT adapter wrappers and return the underlying base model, if wrapped.
        """
        if model is None:
            return None
        try:
            from peft import PeftModel  # type: ignore
            if isinstance(model, PeftModel):
                # Prefer PeftModel.unload() when available so base model hooks/wrappers are removed cleanly
                if hasattr(model, "unload"):
                    base = model.unload()
                    return base
                if hasattr(model, "get_base_model"):
                    return model.get_base_model()
        except Exception:
            pass
        return model
