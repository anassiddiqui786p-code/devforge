"""
DEVFORGE V2 — Model Registry

Manages configurable model and LoRA adapter specifications, resolves paths without
hardcoding, performs SHA256 integrity checks prior to loading, and provides structured
listings for local and cloud endpoints.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config_schema import (
    BASE_MODEL_KEY,
    InferenceArchitectureConfig,
    ModelRole,
    ModelSpec,
    STAGE14B5_MODEL_KEY,
)


class ModelRegistryError(RuntimeError):
    """Base error for model registry failures."""


class ModelNotFoundError(ModelRegistryError):
    """Raised when a requested model key does not exist in the registry."""


class ModelIntegrityError(ModelRegistryError):
    """Raised when checksum or required model file verification fails."""


@dataclass(frozen=True)
class ModelIntegrityReport:
    """Verification report produced before loading weights."""
    model_key: str
    verified: bool
    resolved_path: Optional[str]
    weights_sha256: Optional[str]
    expected_sha256: Optional[str]
    manifest_checked: bool
    manifest_files_verified: int
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute hex SHA256 digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class ModelRegistry:
    """Central registry for base, adapter, and optional cloud models."""

    def __init__(self, config: InferenceArchitectureConfig) -> None:
        self.config = config
        self._specs: Dict[str, ModelSpec] = dict(config.custom_models)

    def register_model(self, spec: ModelSpec, overwrite: bool = True) -> None:
        """Register or update a model specification dynamically."""
        if not spec.model_key or not spec.model_key.strip():
            raise ValueError("ModelSpec.model_key must be non-empty")
        if not overwrite and spec.model_key in self._specs:
            raise ModelRegistryError(f"Model key {spec.model_key!r} is already registered")
        self._specs[spec.model_key] = spec

    def has_model(self, model_key: str) -> bool:
        return model_key in self._specs

    def get_spec(self, model_key: str) -> ModelSpec:
        if model_key not in self._specs:
            raise ModelNotFoundError(
                f"Unknown model key {model_key!r}. Registered keys: {sorted(self._specs)}"
            )
        return self._specs[model_key]

    def get_default_model_key(self) -> str:
        if self.config.default_model_key in self._specs:
            return self.config.default_model_key
        if STAGE14B5_MODEL_KEY in self._specs:
            return STAGE14B5_MODEL_KEY
        return BASE_MODEL_KEY

    def get_fallback_model_key(self) -> str:
        if self.config.fallback_model_key in self._specs:
            return self.config.fallback_model_key
        return BASE_MODEL_KEY

    def list_models(self) -> List[Dict[str, Any]]:
        """List all registered models with resolved paths and role metadata."""
        entries: List[Dict[str, Any]] = []
        default_key = self.get_default_model_key()
        for key, spec in self._specs.items():
            resolved = spec.resolve_adapter_dir(self.config.workspace_root) if spec.is_adapter else None
            entries.append(
                {
                    "model_key": key,
                    "display_name": spec.display_name,
                    "role": spec.role.value,
                    "is_default": key == default_key,
                    "is_adapter": spec.is_adapter,
                    "is_cloud": spec.is_cloud,
                    "base_model_name_or_path": spec.base_model_name_or_path,
                    "resolved_adapter_path": str(resolved) if resolved else None,
                    "path_exists": bool(resolved and resolved.exists()) if spec.is_adapter else True,
                    "expected_weights_sha256": spec.expected_weights_sha256,
                    "metadata": dict(spec.metadata),
                }
            )
        return entries

    def resolve_adapter_path(self, model_key: str) -> Optional[Path]:
        spec = self.get_spec(model_key)
        if not spec.is_adapter:
            return None
        return spec.resolve_adapter_dir(self.config.workspace_root)

    def verify_model_integrity(self, model_key: str, verify_manifest_all: bool = True) -> ModelIntegrityReport:
        """
        Verify adapter directory, required config/weights files, expected SHA256,
        and local SHA256_MANIFEST.json before loading.
        """
        spec = self.get_spec(model_key)
        errors: List[str] = []
        warnings: List[str] = []

        if spec.is_cloud:
            if not spec.cloud_endpoint:
                errors.append(f"Cloud model {model_key!r} is missing cloud_endpoint")
            return ModelIntegrityReport(
                model_key=model_key,
                verified=len(errors) == 0,
                resolved_path=spec.cloud_endpoint,
                weights_sha256=None,
                expected_sha256=None,
                manifest_checked=False,
                manifest_files_verified=0,
                errors=errors,
                warnings=warnings,
            )

        if not spec.is_adapter:
            # Base model may be HuggingFace repo ID or local path
            base_ref = spec.base_model_name_or_path
            base_path = Path(base_ref)
            if base_path.is_absolute() or (self.config.workspace_root / base_ref).exists():
                resolved_base = base_path if base_path.is_absolute() else (self.config.workspace_root / base_ref)
                if not resolved_base.exists():
                    errors.append(f"Local base model path does not exist: {resolved_base}")
                return ModelIntegrityReport(
                    model_key=model_key,
                    verified=len(errors) == 0,
                    resolved_path=str(resolved_base),
                    weights_sha256=None,
                    expected_sha256=spec.expected_weights_sha256,
                    manifest_checked=False,
                    manifest_files_verified=0,
                    errors=errors,
                    warnings=warnings,
                )
            return ModelIntegrityReport(
                model_key=model_key,
                verified=True,
                resolved_path=base_ref,
                weights_sha256=None,
                expected_sha256=None,
                manifest_checked=False,
                manifest_files_verified=0,
                errors=[],
                warnings=[],
            )

        adapter_dir = spec.resolve_adapter_dir(self.config.workspace_root)
        if adapter_dir is None or not adapter_dir.exists():
            errors.append(
                f"Adapter directory for {model_key!r} not found (tried primary={spec.adapter_path!r}, "
                f"fallbacks={spec.fallback_adapter_paths!r})"
            )
            return ModelIntegrityReport(
                model_key=model_key,
                verified=False,
                resolved_path=str(adapter_dir) if adapter_dir else None,
                weights_sha256=None,
                expected_sha256=spec.expected_weights_sha256,
                manifest_checked=False,
                manifest_files_verified=0,
                errors=errors,
                warnings=warnings,
            )

        cfg_file = adapter_dir / "adapter_config.json"
        weights_file = adapter_dir / spec.weights_filename
        if not cfg_file.exists():
            errors.append(f"Missing required adapter_config.json in {adapter_dir}")
        if not weights_file.exists():
            errors.append(f"Missing required weights file {spec.weights_filename} in {adapter_dir}")

        actual_sha: Optional[str] = None
        if weights_file.exists():
            actual_sha = compute_sha256(weights_file)
            if spec.requires_checksum_verification and spec.expected_weights_sha256:
                if actual_sha.lower() != spec.expected_weights_sha256.lower():
                    errors.append(
                        f"SHA256 mismatch for {weights_file}: expected {spec.expected_weights_sha256}, "
                        f"got {actual_sha}"
                    )

        manifest_checked = False
        manifest_files_verified = 0
        manifest_path = adapter_dir / "SHA256_MANIFEST.json"
        if verify_manifest_all and manifest_path.exists():
            manifest_checked = True
            try:
                manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
                if isinstance(manifest_data, dict):
                    for rel_name, meta in manifest_data.items():
                        target = adapter_dir / rel_name
                        if not target.exists():
                            errors.append(f"Manifest file missing on disk: {target}")
                            continue
                        expected_entry_sha = meta.get("sha256") if isinstance(meta, dict) else meta
                        if expected_entry_sha:
                            entry_sha = compute_sha256(target)
                            if entry_sha.lower() != str(expected_entry_sha).lower():
                                errors.append(
                                    f"Manifest SHA256 mismatch for {rel_name}: expected {expected_entry_sha}, got {entry_sha}"
                                )
                            else:
                                manifest_files_verified += 1
                else:
                    warnings.append("SHA256_MANIFEST.json is not a dictionary object")
            except Exception as exc:
                errors.append(f"Failed to parse SHA256_MANIFEST.json: {exc}")

        return ModelIntegrityReport(
            model_key=model_key,
            verified=(len(errors) == 0),
            resolved_path=str(adapter_dir),
            weights_sha256=actual_sha,
            expected_sha256=spec.expected_weights_sha256,
            manifest_checked=manifest_checked,
            manifest_files_verified=manifest_files_verified,
            errors=errors,
            warnings=warnings,
        )
