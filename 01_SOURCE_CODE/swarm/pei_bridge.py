"""
DEVFORGE DF-SWARM-001 — Stage 8: Personal & Official PEI Integration Bridge.

Integrates DevForge's existing EngineeringKnowledgeRetriever,
OfficialKnowledgeHolder, TechnologyRegistry, VerificationEvaluator, and
candidate staging cleanly while strictly preserving:
  1. Read-only access to live `ceicle_memory.db` (never mutated).
  2. Strict separation between Personal PEI and Official Layer-A KB.
  3. Stage 7 privacy barriers blocking Personal PEI leakage into remote calls.
  4. Pending-only learning candidate staging (never auto-promoted to VERIFIED).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from ceicle.experience_memory import ExperienceMemoryStore, default_ceicle_db_path
from pei.knowledge_retriever import EngineeringKnowledgeRetriever, RetrievalContext
from pei.official_update_manager import OfficialKnowledgeHolder
from pei.technology_registry import TechnologyRegistry
from pei.verification_evaluator import (
    EvidenceArtifact,
    UnresolvedDefect,
    VerificationAssessment,
    VerificationEvaluator,
)

from .consent import RemoteConsentError, ScopedDataFilter, TransmissionScope
from .tech_bridge import TechnologyRegistryBridge


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class SwarmLearningCandidate:
    candidate_id: str
    task_id: str
    title: str
    summary: str
    technology_ids: List[str]
    source_layer: str
    review_status: str  # Always PENDING_REVIEW on creation; never auto-VERIFIED
    evidence_references: List[str]
    created_at_utc: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "task_id": self.task_id,
            "title": self.title,
            "summary": self.summary,
            "technology_ids": list(self.technology_ids),
            "source_layer": self.source_layer,
            "review_status": self.review_status,
            "evidence_references": list(self.evidence_references),
            "created_at_utc": self.created_at_utc,
        }


class SwarmPeiBridge:
    """
    Read-first, isolation-preserving PEI bridge for Swarm planning, research,
    honest verification, and staged learning-candidate generation.
    """

    def __init__(
        self,
        *,
        pei_db_path: Optional[Path] = None,
        official_root: Optional[Path] = None,
        official_trust_ring: Optional[Any] = None,
        swarm_connection: Optional[sqlite3.Connection] = None,
        swarm_lock: Optional[threading.RLock] = None,
        read_only_pei: bool = True,
    ) -> None:
        self._pei_db_path = Path(pei_db_path) if pei_db_path is not None else default_ceicle_db_path()
        self._read_only_pei = bool(read_only_pei)
        self._lock = swarm_lock or threading.RLock()
        self._swarm_conn = swarm_connection

        self._memory: Optional[ExperienceMemoryStore] = None
        if self._pei_db_path.exists():
            self._memory = ExperienceMemoryStore(
                db_path=self._pei_db_path,
                read_only=self._read_only_pei,
            )
            self._tech_registry: Optional[TechnologyRegistry] = TechnologyRegistry(self._memory)
        else:
            self._tech_registry = None

        self._official_holder = OfficialKnowledgeHolder(
            official_root=official_root,
            trust_ring=official_trust_ring,
        )
        self._tech_bridge = TechnologyRegistryBridge(self._tech_registry)
        self._evaluator = VerificationEvaluator()
        self._retriever: Optional[EngineeringKnowledgeRetriever] = (
            EngineeringKnowledgeRetriever(
                self._memory,
                technology_registry=self._tech_registry,
                official_store=self._official_holder,
            )
            if self._memory is not None
            else None
        )
        if self._swarm_conn is not None:
            self._init_candidate_schema()

    def _init_candidate_schema(self) -> None:
        assert self._swarm_conn is not None
        with self._lock, self._swarm_conn:
            self._swarm_conn.execute(
                """
                CREATE TABLE IF NOT EXISTS swarm_learning_candidates (
                    candidate_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    technology_ids_json TEXT NOT NULL,
                    source_layer TEXT NOT NULL,
                    review_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW',
                    evidence_references_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                )
                """
            )

    def close(self) -> None:
        try:
            self._official_holder.close()
        finally:
            if self._memory is not None:
                self._memory.close()

    def retrieve_engineering_guidance(
        self,
        *,
        task_description: str,
        development_stage: str = "implementation",
        language: Optional[str] = None,
        framework: Optional[str] = None,
        database: Optional[str] = None,
        max_items: int = 5,
        include_cautions: bool = True,
        for_remote_transmission: bool = False,
        remote_scope: TransmissionScope = TransmissionScope.SCOPE_1_SUMMARY_ONLY,
    ) -> Dict[str, Any]:
        """
        Retrieves separated Personal PEI and Official KB guidance.
        When `for_remote_transmission=True`, strips private Personal PEI records
        unless explicitly safe and redacted (Personal raw items are never sent externally).
        """
        self._official_holder.refresh_if_needed()
        off_store = self._official_holder.get_store()
        official_version = (
            str(off_store.metadata.get("kb_release_version") or "")
            if off_store is not None
            else ""
        )

        personal_items: List[Dict[str, Any]] = []
        official_items: List[Dict[str, Any]] = []
        cautions: List[Dict[str, Any]] = []

        if self._retriever is not None:
            ctx = RetrievalContext(
                task_description=task_description,
                development_stage=development_stage,
                language=language,
                framework=framework,
                database=database,
                max_items=max_items,
                include_failed_warnings=include_cautions,
            )
            bundle = self._retriever.retrieve(ctx)
            for item in bundle.recommended_items:
                origin = str(getattr(item, "source_layer", "") or getattr(item, "source_origin", "") or "personal").lower()
                row = {
                    "experience_id": item.experience_id,
                    "title": item.title,
                    "knowledge_category": item.knowledge_category,
                    "verification_status": item.verification_status,
                    "summary": getattr(item, "summary", "")[:500],
                    "source_layer": "official" if "official" in origin else "personal",
                }
                if row["source_layer"] == "official":
                    official_items.append(row)
                else:
                    personal_items.append(row)
            for c in bundle.caution_warnings:
                cautions.append(
                    {
                        "experience_id": c.experience_id,
                        "title": c.title,
                        "verification_status": c.verification_status,
                        "summary": getattr(c, "summary", "")[:400],
                    }
                )

        # Explicitly query official knowledge overlay if active & separate
        if off_store is not None and off_store.memory.has_table("experiences") and not official_items:
            off_ret = EngineeringKnowledgeRetriever(off_store.memory)
            off_bundle = off_ret.retrieve(
                RetrievalContext(
                    task_description=task_description,
                    development_stage=development_stage,
                    language=language,
                    framework=framework,
                    database=database,
                    max_items=max_items,
                    include_failed_warnings=include_cautions,
                )
            )
            for item in off_bundle.recommended_items:
                official_items.append(
                    {
                        "experience_id": item.experience_id,
                        "title": item.title,
                        "knowledge_category": item.knowledge_category,
                        "verification_status": item.verification_status,
                        "summary": getattr(item, "summary", "")[:500],
                        "source_layer": "official",
                    }
                )

        if for_remote_transmission:
            # Stage 7/8 invariant: Personal PEI items must NOT be transmitted to external providers
            if remote_scope == TransmissionScope.SCOPE_0_NONE:
                raise RemoteConsentError("Remote transmission forbidden under SCOPE_0_NONE.")
            personal_redacted_count = len(personal_items)
            personal_items = []
            # Redact secrets even in official summaries before remote egress
            sanitized_official = []
            for entry in official_items:
                cleaned_title, _ = ScopedDataFilter.redact_secrets(entry["title"])
                cleaned_sum, _ = ScopedDataFilter.redact_secrets(entry["summary"])
                sanitized_official.append({**entry, "title": cleaned_title, "summary": cleaned_sum})
            official_items = sanitized_official
        else:
            personal_redacted_count = 0

        tech_profiles = self._tech_bridge.list_selectable_technologies()[:20]

        return {
            "personal_layer": {
                "read_only": self._read_only_pei,
                "excluded_for_remote": for_remote_transmission,
                "excluded_count": personal_redacted_count,
                "items": personal_items,
            },
            "official_layer": {
                "active": off_store is not None,
                "kb_release_version": official_version,
                "items": official_items,
            },
            "caution_warnings": cautions,
            "technology_profiles_count": len(tech_profiles),
        }

    def evaluate_swarm_verification(
        self,
        *,
        code_generated: bool = False,
        files_written: bool = False,
        syntax_passed: bool = False,
        security_passed: bool = False,
        integrated: bool = False,
        unit_tests_passed: bool = False,
        integration_or_regression_passed: bool = False,
        requirements_checked: bool = False,
        human_accepted: bool = False,
        evidence_notes: Optional[List[EvidenceArtifact]] = None,
        defects: Optional[List[UnresolvedDefect]] = None,
    ) -> VerificationAssessment:
        """Runs DevForge's existing VerificationEvaluator so Swarm cannot claim optimistic passes."""
        return self._evaluator.evaluate(
            code_generated=code_generated,
            files_written=files_written,
            syntax_passed=syntax_passed,
            security_passed=security_passed,
            integrated=integrated,
            unit_tests_passed=unit_tests_passed,
            integration_or_regression_passed=integration_or_regression_passed,
            requirements_checked=requirements_checked,
            human_accepted=human_accepted,
            evidence_notes=evidence_notes,
            defects=defects,
        )

    def stage_learning_candidate(
        self,
        *,
        task_id: str,
        title: str,
        summary: str,
        technology_ids: Optional[Sequence[str]] = None,
        evidence_references: Optional[Sequence[str]] = None,
        source_layer: str = "swarm_execution",
    ) -> SwarmLearningCandidate:
        """
        Records a strictly PENDING_REVIEW learning candidate into `swarm_runtime.db`
        so live `ceicle_memory.db` is never polluted and owner review remains mandatory.
        """
        if self._swarm_conn is None:
            raise RuntimeError("swarm_connection is required to persist learning candidates.")
        clean_summary, _ = ScopedDataFilter.redact_secrets(summary)
        cand = SwarmLearningCandidate(
            candidate_id=f"cand_{uuid.uuid4().hex[:12]}",
            task_id=task_id,
            title=str(title).strip(),
            summary=clean_summary.strip(),
            technology_ids=list(technology_ids or []),
            source_layer=source_layer,
            review_status="PENDING_REVIEW",
            evidence_references=[str(e) for e in (evidence_references or []) if str(e).strip()],
            created_at_utc=_utc_now_iso(),
        )
        with self._lock, self._swarm_conn:
            self._swarm_conn.execute(
                """
                INSERT INTO swarm_learning_candidates (
                    candidate_id, task_id, title, summary, technology_ids_json,
                    source_layer, review_status, evidence_references_json, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cand.candidate_id,
                    cand.task_id,
                    cand.title,
                    cand.summary,
                    json.dumps(cand.technology_ids),
                    cand.source_layer,
                    cand.review_status,
                    json.dumps(cand.evidence_references),
                    cand.created_at_utc,
                ),
            )
        return cand

    def list_learning_candidates(self, *, task_id: Optional[str] = None) -> List[SwarmLearningCandidate]:
        if self._swarm_conn is None:
            return []
        with self._lock:
            if task_id:
                rows = self._swarm_conn.execute(
                    "SELECT * FROM swarm_learning_candidates WHERE task_id = ? ORDER BY created_at_utc DESC",
                    (task_id,),
                ).fetchall()
            else:
                rows = self._swarm_conn.execute(
                    "SELECT * FROM swarm_learning_candidates ORDER BY created_at_utc DESC"
                ).fetchall()
        return [
            SwarmLearningCandidate(
                candidate_id=r["candidate_id"],
                task_id=r["task_id"],
                title=r["title"],
                summary=r["summary"],
                technology_ids=json.loads(r["technology_ids_json"]),
                source_layer=r["source_layer"],
                review_status=r["review_status"],
                evidence_references=json.loads(r["evidence_references_json"]),
                created_at_utc=r["created_at_utc"],
            )
            for r in rows
        ]
