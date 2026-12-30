"""
DEVFORGE V2 — Model Unloader

Explicitly unloads models and LoRA adapters, clears CUDA/CPU caches, runs garbage
collection, and tracks memory reclaimed so models never remain unnecessarily resident.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import gc
from typing import Any, Dict, Optional

from .resource_monitor import ResourceMonitor


@dataclass(frozen=True)
class UnloadResult:
    """Summary of an explicit model unload operation."""
    unloaded: bool
    previous_model_key: Optional[str]
    process_rss_mb_before: Optional[float]
    process_rss_mb_after: Optional[float]
    allocated_vram_gb_before: float
    allocated_vram_gb_after: float
    warning: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ModelUnloader:
    """Safely unloads model/adapter objects and releases host RAM & GPU VRAM."""

    def __init__(self, resource_monitor: Optional[ResourceMonitor] = None) -> None:
        self.resource_monitor = resource_monitor or ResourceMonitor()

    def unload(
        self,
        model: Any = None,
        base_model: Any = None,
        tokenizer: Any = None,
        previous_model_key: Optional[str] = None,
    ) -> UnloadResult:
        """
        Release references to active model, unwrapped base model, and tokenizer,
        then invoke garbage collection and CUDA cache cleanup.
        """
        before = self.resource_monitor.get_snapshot()
        warning: Optional[str] = None

        try:
            if model is not None and hasattr(model, "unload"):
                try:
                    model.unload()
                except Exception:
                    pass
        except Exception as exc:
            warning = f"Non-fatal error detaching wrapper during unload: {exc}"

        del model
        del base_model
        del tokenizer

        gc.collect()
        try:
            import sys as _sys

            if "torch" in _sys.modules:
                torch = _sys.modules["torch"]
                if torch.cuda.is_available():
                    torch.cuda.synchronize()
                    torch.cuda.empty_cache()
                    if hasattr(torch.cuda, "ipc_collect"):
                        torch.cuda.ipc_collect()
        except Exception:
            pass
        gc.collect()

        after = self.resource_monitor.get_snapshot()
        return UnloadResult(
            unloaded=True,
            previous_model_key=previous_model_key,
            process_rss_mb_before=before.process_rss_mb,
            process_rss_mb_after=after.process_rss_mb,
            allocated_vram_gb_before=before.allocated_vram_gb,
            allocated_vram_gb_after=after.allocated_vram_gb,
            warning=warning,
        )
