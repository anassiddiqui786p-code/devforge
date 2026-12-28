"""
DEVFORGE Phase K8 — Persistent Knowledge Store (FTS5) & Research Engine
"""

from .knowledge_store import (
    FRESHNESS_STATUSES,
    SOURCE_TYPES,
    KnowledgeChunkRecord,
    KnowledgeDocumentRecord,
    KnowledgeSearchResult,
    PersistentKnowledgeStore,
)

__all__ = [
    "AssetAcquisitionRecord",
    "FRESHNESS_STATUSES",
    "KnowledgeChunkRecord",
    "KnowledgeDocumentRecord",
    "KnowledgeSearchResult",
    "PersistentKnowledgeStore",
    "ProjectResearchBundle",
    "ResearchBrief",
    "ResearchEngine",
    "SOURCE_TYPES",
]


def __getattr__(name: str):
    if name in ("AssetAcquisitionRecord", "ProjectResearchBundle", "ResearchBrief", "ResearchEngine"):
        from . import research_engine as _re
        return getattr(_re, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
