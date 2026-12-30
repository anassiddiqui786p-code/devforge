"""
DEVFORGE V2 — Generation Configuration Manager

Manages validated sampling parameters, stopping criteria, EOS/PAD configuration,
and memory-profile clamping for reproducible and bounded generation.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

from .config_schema import HardwareMemoryProfile
from .prompt_manager import EXPECTED_EOS_TOKEN, EXPECTED_PAD_TOKEN


@dataclass
class GenerationConfig:
    """Validated inference generation configuration."""
    preset_name: str = "coding_default"
    temperature: float = 0.2
    top_p: float = 0.90
    top_k: int = 50
    max_new_tokens: int = 1024
    min_new_tokens: int = 0
    max_context_tokens: int = 4096
    repetition_penalty: float = 1.05
    do_sample: Optional[bool] = None
    stop_sequences: List[str] = field(default_factory=lambda: [EXPECTED_EOS_TOKEN, EXPECTED_PAD_TOKEN])
    seed: Optional[int] = None

    def __post_init__(self) -> None:
        self.validate()
        if self.do_sample is None:
            self.do_sample = self.temperature > 0.0

    def validate(self) -> None:
        """Raise ValueError if generation parameters are out of valid bounds."""
        if self.temperature < 0.0 or self.temperature > 2.0:
            raise ValueError(f"temperature must be in [0.0, 2.0], got {self.temperature}")
        if self.top_p <= 0.0 or self.top_p > 1.0:
            raise ValueError(f"top_p must be in (0.0, 1.0], got {self.top_p}")
        if self.top_k < 0:
            raise ValueError(f"top_k must be >= 0, got {self.top_k}")
        if self.max_new_tokens < 1 or self.max_new_tokens > 8192:
            raise ValueError(f"max_new_tokens must be in [1, 8192], got {self.max_new_tokens}")
        if self.min_new_tokens < 0 or self.min_new_tokens > self.max_new_tokens:
            raise ValueError(
                f"min_new_tokens must be in [0, {self.max_new_tokens}], got {self.min_new_tokens}"
            )
        if self.max_context_tokens < 64 or self.max_context_tokens > 32768:
            raise ValueError(f"max_context_tokens must be in [64, 32768], got {self.max_context_tokens}")
        if self.repetition_penalty < 1.0 or self.repetition_penalty > 2.0:
            raise ValueError(f"repetition_penalty must be in [1.0, 2.0], got {self.repetition_penalty}")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_hf_generate_kwargs(self, tokenizer: Any = None) -> Dict[str, Any]:
        """Convert to Hugging Face `model.generate(...)` keyword arguments."""
        do_sample = bool(self.do_sample if self.do_sample is not None else (self.temperature > 0.0))
        kwargs: Dict[str, Any] = {
            "max_new_tokens": int(self.max_new_tokens),
            "do_sample": do_sample,
            "repetition_penalty": float(self.repetition_penalty),
        }
        if self.min_new_tokens > 0:
            kwargs["min_new_tokens"] = int(self.min_new_tokens)
        if do_sample:
            kwargs["temperature"] = float(self.temperature)
            kwargs["top_p"] = float(self.top_p)
            if self.top_k > 0:
                kwargs["top_k"] = int(self.top_k)

        if tokenizer is not None:
            eos_ids: List[int] = []
            if getattr(tokenizer, "eos_token_id", None) is not None:
                eos_ids.append(int(tokenizer.eos_token_id))
            if hasattr(tokenizer, "convert_tokens_to_ids"):
                for tok in (EXPECTED_EOS_TOKEN, EXPECTED_PAD_TOKEN):
                    tid = tokenizer.convert_tokens_to_ids(tok)
                    if isinstance(tid, int) and tid >= 0 and tid not in eos_ids:
                        eos_ids.append(tid)
            if eos_ids:
                kwargs["eos_token_id"] = eos_ids[0] if len(eos_ids) == 1 else eos_ids
            if getattr(tokenizer, "pad_token_id", None) is not None:
                kwargs["pad_token_id"] = int(tokenizer.pad_token_id)
            elif eos_ids:
                kwargs["pad_token_id"] = eos_ids[0]

        return kwargs


class GenerationConfigManager:
    """Factory and policy manager for DEVFORGE generation configurations."""

    PRESETS: Dict[str, Dict[str, Any]] = {
        "coding_default": {
            "temperature": 0.2,
            "top_p": 0.90,
            "top_k": 50,
            "max_new_tokens": 1024,
            "max_context_tokens": 4096,
            "repetition_penalty": 1.05,
        },
        "deterministic_eval": {
            "temperature": 0.0,
            "top_p": 1.0,
            "top_k": 0,
            "max_new_tokens": 1024,
            "max_context_tokens": 4096,
            "repetition_penalty": 1.0,
            "do_sample": False,
        },
        "fast_low_memory": {
            "temperature": 0.2,
            "top_p": 0.90,
            "top_k": 40,
            "max_new_tokens": 512,
            "max_context_tokens": 2048,
            "repetition_penalty": 1.05,
        },
        "expanded_reasoning": {
            "temperature": 0.25,
            "top_p": 0.92,
            "top_k": 50,
            "max_new_tokens": 2048,
            "max_context_tokens": 8192,
            "repetition_penalty": 1.05,
        },
    }

    PROFILE_CEILINGS: Dict[HardwareMemoryProfile, Dict[str, int]] = {
        HardwareMemoryProfile.STRICT_4GB: {
            "max_new_tokens": 512,
            "max_context_tokens": 2048,
        },
        HardwareMemoryProfile.BALANCED_8GB: {
            "max_new_tokens": 1024,
            "max_context_tokens": 4096,
        },
        HardwareMemoryProfile.EXPANDED_16GB: {
            "max_new_tokens": 4096,
            "max_context_tokens": 16384,
        },
    }

    def get_config(
        self,
        preset: str = "coding_default",
        memory_profile: Optional[HardwareMemoryProfile] = None,
        overrides: Optional[Dict[str, Any]] = None,
    ) -> GenerationConfig:
        """Build a validated GenerationConfig clamped to the active hardware memory profile."""
        if preset not in self.PRESETS:
            raise ValueError(f"Unknown generation preset {preset!r}. Available: {sorted(self.PRESETS)}")

        params = dict(self.PRESETS[preset])
        params["preset_name"] = preset
        if overrides:
            params.update({k: v for k, v in overrides.items() if v is not None})

        cfg = GenerationConfig(**params)

        if memory_profile is not None and memory_profile in self.PROFILE_CEILINGS:
            ceilings = self.PROFILE_CEILINGS[memory_profile]
            capped_max = min(cfg.max_new_tokens, ceilings["max_new_tokens"])
            cfg = GenerationConfig(
                preset_name=cfg.preset_name,
                temperature=cfg.temperature,
                top_p=cfg.top_p,
                top_k=cfg.top_k,
                max_new_tokens=capped_max,
                min_new_tokens=min(cfg.min_new_tokens, capped_max),
                max_context_tokens=min(cfg.max_context_tokens, ceilings["max_context_tokens"]),
                repetition_penalty=cfg.repetition_penalty,
                do_sample=cfg.do_sample,
                stop_sequences=list(cfg.stop_sequences),
                seed=cfg.seed,
            )

        return cfg
