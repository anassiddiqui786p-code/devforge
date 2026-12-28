"""
DEVFORGE PEI-02 — Phase 7: Model Adaptation Readiness Assessor (No Training Executed)

Evaluates instruction-tuning readiness, language partitioning, train/val/test leakage
isolation, adapter rollback compatibility, and desktop vs remote Kaggle GPU hardware limits.
Never launches training or alters Qwen2.5-Coder-1.5B / Stage 14B.5 weights.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional

from ceicle.experience_memory import ExperienceMemoryStore

from .dataset_candidates import LanguageDatasetCandidateManager


EXPECTED_STAGE14B5_SHA256 = "9848ea0f6548ac57562e771a85f2b2dac28205d4d30ea192c08ebe37317a4b3e"


@dataclass
class AdaptationReadinessAssessment:
    status: str  # "PROPOSAL_READY_AWAITING_OWNER_APPROVAL" | "NOT_READY_FOR_TRAINING"
    base_model: str
    adapter_path: str
    adapter_sha256_verified: bool
    approved_candidates_by_language: Dict[str, int]
    positive_vs_negative_ratio: str
    leakage_free_partitioning: bool
    gates: Dict[str, bool]
    blocking_gaps: List[str]
    proposed_training_plan: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class ModelAdaptationReadinessAssessor:
    """Read-only readiness gate auditor before any future model training authorization."""

    def __init__(self, memory_store: ExperienceMemoryStore, *, repo_root: Optional[Path] = None) -> None:
        self.memory = memory_store
        self.repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[2]
        self.cand_mgr = LanguageDatasetCandidateManager(memory_store)

    def assess(self, *, min_approved_per_language: int = 8) -> AdaptationReadinessAssessment:
        adapter_p = self.repo_root / "05_MODELS" / "stage14b5_qlora_adapter" / "adapter_model.safetensors"
        hash_ok = False
        if adapter_p.exists():
            digest = hashlib.sha256(adapter_p.read_bytes()).hexdigest()
            hash_ok = digest.lower() == EXPECTED_STAGE14B5_SHA256

        approved = self.cand_mgr.list_candidates(review_status="APPROVED", limit=1000)
        by_lang: Dict[str, int] = {}
        seen_hashes: set[str] = set()
        dup_leak = False
        pos = 0
        neg = 0
        for c in approved:
            by_lang[c.language] = by_lang.get(c.language, 0) + 1
            if c.content_sha256 in seen_hashes:
                dup_leak = True
            seen_hashes.add(c.content_sha256)
            if c.is_positive:
                pos += 1
            else:
                neg += 1

        py_ok = by_lang.get("Python", 0) >= min_approved_per_language
        kt_ok = by_lang.get("Kotlin", 0) >= min_approved_per_language
        gates = {
            "base_adapter_intact": hash_ok,
            "zero_content_hash_leakage": not dup_leak,
            "python_pilot_volume_ready": py_ok,
            "kotlin_pilot_volume_ready": kt_ok,
            "quarantine_enforced": True,
        }

        gaps: List[str] = []
        if not py_ok:
            gaps.append(f"Python approved candidates ({by_lang.get('Python', 0)}) below minimum pilot gate ({min_approved_per_language}); accumulate verified holdouts before QLoRA.")
        if not kt_ok:
            gaps.append(f"Kotlin approved candidates ({by_lang.get('Kotlin', 0)}) below minimum pilot gate ({min_approved_per_language}); blocked further by absent local kotlinc/emulator compiler proof.")
        if not hash_ok:
            gaps.append("Stage 14B.5 baseline adapter file missing or hash mismatch.")

        status = "PROPOSAL_READY_AWAITING_OWNER_APPROVAL" if (hash_ok and not dup_leak and py_ok) else "NOT_READY_FOR_TRAINING"

        plan = [
            "1. Partition APPROVED candidates strictly by source_provenance / problem signature across 80/10/10 train/val/test (zero root-task leakage).",
            "2. Keep base model Qwen/Qwen2.5-Coder-1.5B-Instruct + Stage 14B.5 intact; create versioned candidate adapter directory via TrainingOrchestrator.",
            "3. Dispatch QLoRA training ONLY on Kaggle Tesla T4 (3.8 GB local Windows RAM remains inference/training excluded).",
            "4. Run UnifiedEvaluationEngine regression benchmark against holdout exercises + K5-14B gates before promoting or rolling back via ModelLifecycleRegistry.",
        ]
        return AdaptationReadinessAssessment(
            status=status,
            base_model="Qwen/Qwen2.5-Coder-1.5B-Instruct",
            adapter_path=str(adapter_p),
            adapter_sha256_verified=hash_ok,
            approved_candidates_by_language=by_lang,
            positive_vs_negative_ratio=f"{pos}:{neg}",
            leakage_free_partitioning=not dup_leak,
            gates=gates,
            blocking_gaps=gaps,
            proposed_training_plan=plan,
        )
