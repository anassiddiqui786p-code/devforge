"""
DEVFORGE V2 — Inference Telemetry & CEICLE Compatibility Layer

Records structured per-request inference telemetry (model identity, adapter checksum,
prompt metadata, generation parameters, latency, tokens/sec, fallback events, RAM/VRAM),
and exposes clean CEICLE verification placeholders where `verification_status` defaults
strictly to UNVERIFIED so unverified outputs never pollute positive training data.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

from .config_schema import VerificationStatus


@dataclass
class InferenceTelemetryRecord:
    """CEICLE-compatible inference telemetry record."""
    task_id: Optional[str]
    model_id: str
    base_model: str
    adapter_version: Optional[str]
    adapter_sha256: Optional[str]
    requested_model_key: str
    active_model_key: str
    prompt_sha256: str
    prompt_char_len: int
    prompt_tokens: int
    system_prompt_preserved: bool
    truncated_context: bool
    generation_params: Dict[str, Any]
    generated_tokens: int
    latency_seconds: float
    tokens_per_second: float
    streaming: bool
    fallback_occurred: bool = False
    fallback_reason: Optional[str] = None
    host_profile: Optional[str] = None
    ram_available_gb_before: Optional[float] = None
    ram_available_gb_after: Optional[float] = None
    vram_allocated_gb_after: Optional[float] = None
    process_rss_mb: Optional[float] = None
    execution_result_ref: Optional[str] = None
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    error: Optional[str] = None
    telemetry_id: str = field(default_factory=lambda: f"tel_{uuid.uuid4().hex[:12]}")
    timestamp_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def mark_verified(self, status: VerificationStatus, execution_result_ref: str) -> None:
        """
        Update verification status only when linked to an external execution artifact.
        """
        if not execution_result_ref or not execution_result_ref.strip():
            raise ValueError("execution_result_ref is required to update verification_status")
        self.verification_status = status
        self.execution_result_ref = execution_result_ref

    def is_eligible_for_positive_training(self) -> bool:
        """
        Enforces Stage 15 rule: generated outputs start UNVERIFIED and are NEVER
        allowed into positive training data unless explicitly VERIFIED_PASS with proof.
        """
        return (
            self.verification_status == VerificationStatus.VERIFIED_PASS
            and bool(self.execution_result_ref)
            and self.error is None
        )

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["verification_status"] = self.verification_status.value
        data["eligible_for_positive_training"] = self.is_eligible_for_positive_training()
        return data


class InferenceTelemetry:
    """In-memory and optional JSONL append-only telemetry sink."""

    def __init__(self, log_path: Optional[Path] = None, max_history: int = 500) -> None:
        self.log_path = Path(log_path) if log_path is not None else None
        self.max_history = max(1, int(max_history))
        self._records: List[InferenceTelemetryRecord] = []

    @staticmethod
    def hash_prompt(prompt_text: str) -> str:
        return hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()

    def record(self, entry: InferenceTelemetryRecord) -> InferenceTelemetryRecord:
        """Append record to bounded history and persist to JSONL if enabled."""
        self._records.append(entry)
        if len(self._records) > self.max_history:
            self._records = self._records[-self.max_history :]

        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry.to_dict(), ensure_ascii=False) + "\n")
        return entry

    def get_records(self) -> List[InferenceTelemetryRecord]:
        return list(self._records)

    def get_summary(self) -> Dict[str, Any]:
        """Aggregate basic latency, throughput, error, fallback, and verification metrics."""
        total = len(self._records)
        if total == 0:
            return {
                "total_requests": 0,
                "successful_requests": 0,
                "failed_requests": 0,
                "fallback_count": 0,
                "avg_latency_seconds": 0.0,
                "avg_tokens_per_second": 0.0,
                "unverified_count": 0,
            }

        ok = [r for r in self._records if r.error is None]
        fallbacks = [r for r in self._records if r.fallback_occurred]
        unverified = [r for r in self._records if r.verification_status == VerificationStatus.UNVERIFIED]
        avg_lat = sum(r.latency_seconds for r in self._records) / total
        avg_tps = sum(r.tokens_per_second for r in ok) / len(ok) if ok else 0.0

        return {
            "total_requests": total,
            "successful_requests": len(ok),
            "failed_requests": total - len(ok),
            "fallback_count": len(fallbacks),
            "avg_latency_seconds": round(avg_lat, 4),
            "avg_tokens_per_second": round(avg_tps, 2),
            "unverified_count": len(unverified),
        }
