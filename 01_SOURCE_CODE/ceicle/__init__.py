"""
DEVFORGE Phase K5 — Persistent Experience Memory, FTS5 Retrieval, Persistent Deduplication & CEICLE Pipeline
"""

from .experience_memory import (
    KNOWLEDGE_CATEGORIES,
    VALID_VERIFICATION_STATUSES,
    ExperienceEvidenceRecord,
    ExperienceFeedbackRecord,
    ExperienceRecord,
    ExperienceSearchResult,
    ExperienceStepRecord,
    ExperienceMemoryStore,
    default_ceicle_db_path,
)

__all__ = [
    "CandidateRecord",
    "CeiclePipeline",
    "DeduplicationDecision",
    "ExperienceEvidenceRecord",
    "ExperienceFeedbackRecord",
    "ExperienceMemoryStore",
    "ExperienceRecord",
    "ExperienceSearchResult",
    "ExperienceStepRecord",
    "KNOWLEDGE_CATEGORIES",
    "PersistentDeduplicationStore",
    "VALID_VERIFICATION_STATUSES",
    "default_ceicle_db_path",
]


def __getattr__(name: str):
    if name in ("CandidateRecord", "CeiclePipeline"):
        from . import pipeline as _pipe
        return getattr(_pipe, name)
    if name in ("DeduplicationDecision", "PersistentDeduplicationStore"):
        from . import deduplication_store as _dd
        return getattr(_dd, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
