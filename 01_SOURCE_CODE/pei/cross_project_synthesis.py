"""
DEVFORGE PEI-05 — Stages B & C: Unified Engineering Knowledge Model & Cross-Project Synthesis

Reconciles and formalizes ingested engineering intelligence from:
  1. SkillSync + StudHive (PEI-01B / PEI-LR)
  2. Hovira (PEI-02)
  3. SellerPilot (PEI-03)
  4. BizNexus Phases 0-8 (PEI-04)

Stage B guarantees:
  - Additive schema migrations inside existing ~/.devforge/ceicle_memory.db (zero competing DBs).
  - All 13 canonical categories backed by relational `pei_knowledge_classifications`.
  - Classification history tracking (`classification_history_json`) without silent overwrites.
  - Strict query-level isolation for project_specific, governance_specific, business_domain_specific,
    and failure_caution records.
  - Honest evidence recovery from existing authorized anchors (never fabricating tests/files) and
    explicit separation of historical `lifecycle_status` from `verification_scope` & `runtime_coverage`.
  - Explicit near-duplicate & conditional-conflict relationships in `pei_knowledge_relationships`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from ceicle.experience_memory import ExperienceMemoryStore


UNIFIED_KNOWLEDGE_CATEGORIES: Tuple[str, ...] = (
    "universal_engineering",
    "language_specific",
    "framework_specific",
    "database_specific",
    "architecture_pattern",
    "security_pattern",
    "testing_and_verification",
    "debugging_and_repair",
    "workflow_and_tooling",
    "failure_caution",
    "business_domain_specific",
    "governance_specific",
    "project_specific",
)

_VALID_UNIFIED_SET = frozenset(UNIFIED_KNOWLEDGE_CATEGORIES)

VALID_APPLICABLE_SCOPES = frozenset({
    "cross_project",
    "conditional",
    "stack_scoped",
    "project_only",
    "governance_only",
    "caution_only",
    "insufficiently_evidenced",
})

VALID_ISOLATION_POLICIES = frozenset({
    "STANDARD",
    "CAUTION_ONLY",
    "PROJECT_ISOLATED",
    "GOVERNANCE_ISOLATED",
    "BUSINESS_DOMAIN_ISOLATED",
})

VALID_EVIDENCE_STATUSES = frozenset({
    "COMPLETE",
    "RECOVERED_FROM_AUTHORIZED_SOURCE",
    "INCOMPLETE_UNRESOLVED",
})

VALID_RELATIONSHIP_TYPES = frozenset({
    "similar_to",
    "corroborates",
    "overlaps_with",
    "contradicts",
    "conditional_alternative",
})

_MYSQL_PARTIAL_SCOPE_IDS = frozenset({
    "exp_hist_ss_otp_removal",
    "exp_hist_ss_http500_parity",
    "exp_hist_sh_additive_migrations",
    "exp_hist_sh_auth_csrf_rbac",
    "exp_hist_sh_fake_test_warning",
})

# Only concrete authorized anchors recorded in PEI-01B / PEI-02 docs/code can be structured into experience_evidence.
_RECOVERABLE_EVIDENCE_ANCHORS: Dict[str, Dict[str, str]] = {
    "exp_hist_ss_missing_csrf": {
        "evidence_type": "recovered_authorized_provenance",
        "artifact_reference": "GitHub/SkillSync/login.php;GitHub/SkillSync/register.php (PEI-01B Static Security Audit)",
        "verification_details": "Recovered from PEI-01B authorized audit notes: static PHP inspection confirmed absent CSRF tokens in SkillSync POST handlers (remediated in StudHive).",
    },
    "exp_hist_ss_smtp_blocking_fail": {
        "evidence_type": "recovered_authorized_provenance",
        "artifact_reference": "skillsync:9bf004d7,aa6390ee;GitHub/StudHive/v3_remove_otp_migration.sql",
        "verification_details": "Recovered from PEI-01B authorized transcript/migration records: SMTP port 587 blocking caused login hang until OTP removal migration (15/15 checks).",
    },
    "exp_hovira_aud_binary_endianness": {
        "evidence_type": "recovered_authorized_provenance",
        "artifact_reference": "brain/34ab28da/hovira_architecture_audit.md#F-04;docs/pei/PEI_02_HOVIRA_JOURNEY_REPORT.md",
        "verification_details": "Recovered from PEI-02 authorized Hovira audit report (F-04/F-05/F-06 little-endian framing & uint32 sequence wrap).",
    },
    "exp_hovira_aud_win32_dpi": {
        "evidence_type": "recovered_authorized_provenance",
        "artifact_reference": "brain/34ab28da/hovira_architecture_audit.md#F-01;docs/pei/PEI_02_HOVIRA_JOURNEY_REPORT.md",
        "verification_details": "Recovered from PEI-02 authorized Hovira audit report (F-01 Win32 SM_XVIRTUALSCREEN / Per-Monitor DPI v2 cursor normalization).",
    },
    "exp_hovira_aud_play_protect_scope": {
        "evidence_type": "recovered_authorized_provenance",
        "artifact_reference": "brain/34ab28da/HOVIRA_EVOLUTION_COMPLETION_REPORT.md#2;docs/pei/PEI_02_PREFLIGHT_AUDIT.md",
        "verification_details": "Recovered from PEI-02 authorized Hovira evolution report (canRetrieveWindowContent='false' AccessibilityService restriction; Android SDK absent locally).",
    },
    "exp_hovira_fail_short_pin_udp": {
        "evidence_type": "recovered_authorized_provenance",
        "artifact_reference": "brain/34ab28da/hovira_architecture_audit.md#F-13;docs/pei/PEI_02_ENGINEERING_KNOWLEDGE_REPORT.md",
        "verification_details": "Recovered from PEI-02 authorized Hovira security audit (F-13/F-14 4-digit LAN PIN brute-force & UDP replay caution).",
    },
    "exp_hovira_fail_hardcoded_keystore_pass": {
        "evidence_type": "recovered_authorized_provenance",
        "artifact_reference": "GitHub/Hovira/android/app/build.gradle.kts;docs/pei/PEI_02_HOVIRA_JOURNEY_REPORT.md",
        "verification_details": "Recovered from PEI-02 authorized Gradle build script audit finding hardcoded storePassword/keyPassword caution.",
    },
}

_INCOMPLETE_PROVENANCE_GAP_NOTES: Dict[str, str] = {
    "exp_hist_skillsync_php_patterns": "Unresolved static-only provenance ('skillsync:static_code_parse'): lacks per-file line anchors and live runtime test evidence.",
    "exp_hist_studhive_php_patterns": "Unresolved static-only provenance ('studhive:static_code_parse'): lacks per-file line anchors and live runtime test evidence.",
    "exp_hovira_obs_python_core": "Coarse directory parse ('GitHub/Hovira/hovira'): MediaPipe/ONNX runtime benchmarks unexecuted locally on Windows Python 3.13.",
    "exp_hovira_obs_kotlin_android": "Coarse directory parse ('GitHub/Hovira/android'): kotlinc and Android SDK absent on local host; static AST only.",
}

_RESTRICTED_PROJECT_IDS = frozenset({
    "exp_sp_project_meesho_innerwear_rules",
    "exp_bz_biz_model_abc_and_take_only_exchange",
    "exp_bz_gov_deferred_conditions_and_conditional_accept",
})


@dataclass(frozen=True)
class UnifiedKnowledgeRecord:
    knowledge_id: str
    source_project: str
    source_milestone: str
    unified_categories: List[str]
    lifecycle_status: str
    verification_evidence: str
    known_limitations: List[str]
    applicable_scope: str  # cross_project | conditional | stack_scoped | project_only | governance_only | caution_only | insufficiently_evidenced
    cross_project_reusable: bool
    conflict_notes: str
    source_provenance: str
    evidence_references: List[Dict[str, Any]] = field(default_factory=list)
    evidence_status: str = "COMPLETE"
    evidence_gap_notes: str = ""
    applicable_languages: List[str] = field(default_factory=list)
    applicable_technologies: List[str] = field(default_factory=list)
    applicable_versions: str = ""
    verification_scope: str = ""
    verification_environment: str = ""
    runtime_coverage: str = ""
    unverified_external_deps: List[str] = field(default_factory=list)
    retrieval_confidence: float = 0.5
    counterexamples_and_conditions: List[str] = field(default_factory=list)
    is_caution: bool = False
    isolation_policy: str = "STANDARD"
    classification_rationale: str = ""
    classification_history: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnowledgeRelationship:
    relationship_id: str
    source_knowledge_id: str
    target_knowledge_id: str
    relationship_type: str  # similar_to | corroborates | overlaps_with | contradicts | conditional_alternative
    condition_summary: str
    workload_condition: str = ""
    threat_model_condition: str = ""
    deployment_condition: str = ""
    compatibility_notes: str = ""
    provenance: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CrossProjectPattern:
    pattern_id: str
    title: str
    domain_area: str
    supporting_projects: List[str]
    supporting_experience_ids: List[str]
    common_principle: str
    implementation_differences: str
    applicability_conditions: str
    counterexamples_and_limitations: str
    confidence: float
    verification_status: str
    pattern_kind: str = "invariant"  # invariant | conditional_alternative | repeated_failure_caution | framework_pattern | database_pattern | security_threat_pattern
    category: str = "universal_engineering"
    evidence_references: List[str] = field(default_factory=list)
    evidence_quality_score: float = 0.0
    is_caution_pattern: bool = False
    known_limitations: List[str] = field(default_factory=list)
    last_verified_at: str = ""
    reconciliation_review_note: str = ""
    reconciliation_status: str = "DISCOVERED"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class StageCDiscoveryReport:
    patterns_reviewed: int
    active_non_caution_patterns: int
    caution_patterns_isolated: int
    conditional_patterns_tracked: int
    rejected_weak_candidates: List[Dict[str, Any]]
    existing_pattern_audits: List[Dict[str, Any]]
    pplr_prior_report_audit: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class StageBReconciliationSummary:
    unified_records_reconciled: int
    classification_history_updates: int
    recovered_evidence_rows_added: int
    incomplete_evidence_records: int
    mysql_scope_qualified_records: int
    relationships_registered: int
    isolated_project_domain_gov: int
    cautions_isolated: int
    existing_cross_project_patterns_preserved: int
    classification_breakdown: Dict[str, int]
    status_breakdown: Dict[str, int]
    evidence_status_breakdown: Dict[str, int]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CrossProjectSynthesisSummary:
    unified_records_classified: int
    cross_project_patterns_stored: int
    single_source_isolated: int
    cautions_consolidated: int
    conflicts_documented: int
    classification_breakdown: Dict[str, int]
    status_breakdown: Dict[str, int]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class CrossProjectSynthesisEngine:
    """PEI-05 Unified Knowledge Model (Stage B) & Synthesis Engine (Stage C) sharing ceicle_memory.db."""

    _STAGE_B_ADDITIVE_COLUMNS: Tuple[Tuple[str, str], ...] = (
        ("evidence_references_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("evidence_status", "TEXT NOT NULL DEFAULT 'COMPLETE'"),
        ("evidence_gap_notes", "TEXT NOT NULL DEFAULT ''"),
        ("applicable_languages_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("applicable_technologies_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("applicable_versions", "TEXT NOT NULL DEFAULT ''"),
        ("verification_scope", "TEXT NOT NULL DEFAULT ''"),
        ("verification_environment", "TEXT NOT NULL DEFAULT ''"),
        ("runtime_coverage", "TEXT NOT NULL DEFAULT ''"),
        ("unverified_external_deps_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("retrieval_confidence", "REAL NOT NULL DEFAULT 0.5"),
        ("counterexamples_and_conditions_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("is_caution", "INTEGER NOT NULL DEFAULT 0"),
        ("isolation_policy", "TEXT NOT NULL DEFAULT 'STANDARD'"),
        ("classification_rationale", "TEXT NOT NULL DEFAULT ''"),
        ("classification_history_json", "TEXT NOT NULL DEFAULT '[]'"),
    )

    _STAGE_C_PATTERN_COLUMNS: Tuple[Tuple[str, str], ...] = (
        ("pattern_kind", "TEXT NOT NULL DEFAULT 'invariant'"),
        ("category", "TEXT NOT NULL DEFAULT 'universal_engineering'"),
        ("evidence_references_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("evidence_quality_score", "REAL NOT NULL DEFAULT 0.0"),
        ("is_caution_pattern", "INTEGER NOT NULL DEFAULT 0"),
        ("known_limitations_json", "TEXT NOT NULL DEFAULT '[]'"),
        ("last_verified_at", "TEXT NOT NULL DEFAULT ''"),
        ("reconciliation_review_note", "TEXT NOT NULL DEFAULT ''"),
        ("reconciliation_status", "TEXT NOT NULL DEFAULT 'DISCOVERED'"),
    )

    def __init__(self, memory_store: ExperienceMemoryStore) -> None:
        self.memory = memory_store
        if not getattr(self.memory, "read_only", False):
            self._init_schema()

    def _init_schema(self) -> None:
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pei_unified_knowledge_model (
                    knowledge_id TEXT PRIMARY KEY,
                    source_project TEXT NOT NULL,
                    source_milestone TEXT NOT NULL,
                    unified_categories_json TEXT NOT NULL,
                    lifecycle_status TEXT NOT NULL,
                    verification_evidence TEXT NOT NULL DEFAULT '',
                    known_limitations_json TEXT NOT NULL DEFAULT '[]',
                    applicable_scope TEXT NOT NULL,
                    cross_project_reusable INTEGER NOT NULL DEFAULT 0,
                    conflict_notes TEXT NOT NULL DEFAULT '',
                    source_provenance TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            existing_cols = {
                r[1]
                for r in self.memory.connection.execute(
                    "PRAGMA table_info(pei_unified_knowledge_model)"
                ).fetchall()
            }
            for col_name, col_def in self._STAGE_B_ADDITIVE_COLUMNS:
                if col_name not in existing_cols:
                    self.memory.connection.execute(
                        f"ALTER TABLE pei_unified_knowledge_model ADD COLUMN {col_name} {col_def}"
                    )

            self.memory.connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pei_knowledge_classifications (
                    knowledge_id TEXT NOT NULL REFERENCES pei_unified_knowledge_model(knowledge_id) ON DELETE CASCADE,
                    category TEXT NOT NULL,
                    assigned_reason TEXT NOT NULL DEFAULT '',
                    assigned_at TEXT NOT NULL,
                    PRIMARY KEY (knowledge_id, category)
                )
                """
            )
            self.memory.connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_pei_ukc_category ON pei_knowledge_classifications(category, knowledge_id)"
            )
            self.memory.connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_pei_ukm_scope_iso ON pei_unified_knowledge_model(isolation_policy, is_caution, cross_project_reusable)"
            )

            self.memory.connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pei_knowledge_relationships (
                    relationship_id TEXT PRIMARY KEY,
                    source_knowledge_id TEXT NOT NULL,
                    target_knowledge_id TEXT NOT NULL,
                    relationship_type TEXT NOT NULL,
                    condition_summary TEXT NOT NULL DEFAULT '',
                    workload_condition TEXT NOT NULL DEFAULT '',
                    threat_model_condition TEXT NOT NULL DEFAULT '',
                    deployment_condition TEXT NOT NULL DEFAULT '',
                    compatibility_notes TEXT NOT NULL DEFAULT '',
                    provenance TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )
            self.memory.connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_pei_rel_src ON pei_knowledge_relationships(source_knowledge_id, relationship_type)"
            )
            self.memory.connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_pei_rel_tgt ON pei_knowledge_relationships(target_knowledge_id, relationship_type)"
            )

            self.memory.connection.execute(
                """
                CREATE TABLE IF NOT EXISTS pei_cross_project_patterns (
                    pattern_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    domain_area TEXT NOT NULL,
                    supporting_projects_json TEXT NOT NULL,
                    supporting_experience_ids_json TEXT NOT NULL,
                    common_principle TEXT NOT NULL,
                    implementation_differences TEXT NOT NULL,
                    applicability_conditions TEXT NOT NULL,
                    counterexamples_and_limitations TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    verification_status TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            existing_pat_cols = {
                r[1]
                for r in self.memory.connection.execute(
                    "PRAGMA table_info(pei_cross_project_patterns)"
                ).fetchall()
            }
            for col_name, col_def in self._STAGE_C_PATTERN_COLUMNS:
                if col_name not in existing_pat_cols:
                    self.memory.connection.execute(
                        f"ALTER TABLE pei_cross_project_patterns ADD COLUMN {col_name} {col_def}"
                    )
            from .revision_coherency import ensure_revision_schema_and_triggers

            ensure_revision_schema_and_triggers(self.memory.connection)

    @staticmethod
    def _row_to_unified(r: Any) -> UnifiedKnowledgeRecord:
        return UnifiedKnowledgeRecord(
            knowledge_id=r["knowledge_id"],
            source_project=r["source_project"],
            source_milestone=r["source_milestone"],
            unified_categories=json.loads(r["unified_categories_json"] or "[]"),
            lifecycle_status=r["lifecycle_status"],
            verification_evidence=r["verification_evidence"],
            known_limitations=json.loads(r["known_limitations_json"] or "[]"),
            applicable_scope=r["applicable_scope"],
            cross_project_reusable=bool(r["cross_project_reusable"]),
            conflict_notes=r["conflict_notes"],
            source_provenance=r["source_provenance"],
            evidence_references=json.loads(r["evidence_references_json"] or "[]"),
            evidence_status=r["evidence_status"] or "COMPLETE",
            evidence_gap_notes=r["evidence_gap_notes"] or "",
            applicable_languages=json.loads(r["applicable_languages_json"] or "[]"),
            applicable_technologies=json.loads(r["applicable_technologies_json"] or "[]"),
            applicable_versions=r["applicable_versions"] or "",
            verification_scope=r["verification_scope"] or "",
            verification_environment=r["verification_environment"] or "",
            runtime_coverage=r["runtime_coverage"] or "",
            unverified_external_deps=json.loads(r["unverified_external_deps_json"] or "[]"),
            retrieval_confidence=float(r["retrieval_confidence"] if r["retrieval_confidence"] is not None else 0.5),
            counterexamples_and_conditions=json.loads(r["counterexamples_and_conditions_json"] or "[]"),
            is_caution=bool(r["is_caution"]),
            isolation_policy=r["isolation_policy"] or "STANDARD",
            classification_rationale=r["classification_rationale"] or "",
            classification_history=json.loads(r["classification_history_json"] or "[]"),
        )

    def get_unified_record(self, knowledge_id: str) -> Optional[UnifiedKnowledgeRecord]:
        if not self.memory.has_table("pei_unified_knowledge_model"):
            return None
        with self.memory.lock:
            row = self.memory.connection.execute(
                "SELECT * FROM pei_unified_knowledge_model WHERE knowledge_id = ?",
                (knowledge_id,),
            ).fetchone()
            return self._row_to_unified(row) if row is not None else None

    def list_unified_classifications(self) -> List[UnifiedKnowledgeRecord]:
        if not self.memory.has_table("pei_unified_knowledge_model"):
            return []
        with self.memory.lock:
            rows = self.memory.connection.execute(
                "SELECT * FROM pei_unified_knowledge_model ORDER BY source_milestone ASC, knowledge_id ASC"
            ).fetchall()
            return [self._row_to_unified(r) for r in rows]

    def register_relationship(self, rel: KnowledgeRelationship) -> None:
        if rel.relationship_type not in VALID_RELATIONSHIP_TYPES:
            raise ValueError(f"Unsupported relationship_type: {rel.relationship_type!r}")
        now_iso = datetime.now(timezone.utc).isoformat()
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO pei_knowledge_relationships (
                    relationship_id, source_knowledge_id, target_knowledge_id,
                    relationship_type, condition_summary, workload_condition,
                    threat_model_condition, deployment_condition, compatibility_notes,
                    provenance, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rel.relationship_id,
                    rel.source_knowledge_id,
                    rel.target_knowledge_id,
                    rel.relationship_type,
                    rel.condition_summary,
                    rel.workload_condition,
                    rel.threat_model_condition,
                    rel.deployment_condition,
                    rel.compatibility_notes,
                    rel.provenance,
                    now_iso,
                ),
            )

    def list_knowledge_relationships(self, knowledge_id: Optional[str] = None) -> List[KnowledgeRelationship]:
        with self.memory.lock:
            if knowledge_id:
                rows = self.memory.connection.execute(
                    """
                    SELECT * FROM pei_knowledge_relationships
                    WHERE source_knowledge_id = ? OR target_knowledge_id = ?
                    ORDER BY relationship_id ASC
                    """,
                    (knowledge_id, knowledge_id),
                ).fetchall()
            else:
                rows = self.memory.connection.execute(
                    "SELECT * FROM pei_knowledge_relationships ORDER BY relationship_id ASC"
                ).fetchall()
            return [
                KnowledgeRelationship(
                    relationship_id=r["relationship_id"],
                    source_knowledge_id=r["source_knowledge_id"],
                    target_knowledge_id=r["target_knowledge_id"],
                    relationship_type=r["relationship_type"],
                    condition_summary=r["condition_summary"],
                    workload_condition=r["workload_condition"],
                    threat_model_condition=r["threat_model_condition"],
                    deployment_condition=r["deployment_condition"],
                    compatibility_notes=r["compatibility_notes"],
                    provenance=r["provenance"],
                )
                for r in rows
            ]

    def query_unified_knowledge(
        self,
        *,
        categories: Optional[Sequence[str]] = None,
        universal_only: bool = False,
        exclude_cautions: bool = True,
        exclude_project_specific: bool = True,
        exclude_governance: bool = True,
        exclude_business_domain: bool = True,
        exclude_incomplete_evidence: bool = False,
        cross_project_only: bool = False,
        language: Optional[str] = None,
        technology: Optional[str] = None,
    ) -> List[UnifiedKnowledgeRecord]:
        """SQL-level isolated retrieval over pei_unified_knowledge_model & pei_knowledge_classifications."""
        if not self.memory.has_table("pei_unified_knowledge_model"):
            return []
        clauses: List[str] = ["1=1"]
        params: List[Any] = []

        if universal_only:
            clauses.append("m.cross_project_reusable = 1")
            clauses.append("m.isolation_policy = 'STANDARD'")
            clauses.append("m.is_caution = 0")
            clauses.append(
                "EXISTS (SELECT 1 FROM pei_knowledge_classifications c "
                "WHERE c.knowledge_id = m.knowledge_id AND c.category = 'universal_engineering')"
            )
            clauses.append(
                "NOT EXISTS (SELECT 1 FROM pei_knowledge_classifications c "
                "WHERE c.knowledge_id = m.knowledge_id AND c.category IN "
                "('business_domain_specific', 'governance_specific', 'project_specific', 'failure_caution'))"
            )
        else:
            if exclude_cautions:
                clauses.append("m.is_caution = 0")
                clauses.append(
                    "NOT EXISTS (SELECT 1 FROM pei_knowledge_classifications c "
                    "WHERE c.knowledge_id = m.knowledge_id AND c.category = 'failure_caution')"
                )
            blocked_cats: List[str] = []
            if exclude_project_specific:
                blocked_cats.append("'project_specific'")
                clauses.append("m.isolation_policy != 'PROJECT_ISOLATED'")
            if exclude_governance:
                blocked_cats.append("'governance_specific'")
                clauses.append("m.isolation_policy != 'GOVERNANCE_ISOLATED'")
            if exclude_business_domain:
                blocked_cats.append("'business_domain_specific'")
                clauses.append("m.isolation_policy != 'BUSINESS_DOMAIN_ISOLATED'")
            if blocked_cats:
                clauses.append(
                    "NOT EXISTS (SELECT 1 FROM pei_knowledge_classifications c "
                    f"WHERE c.knowledge_id = m.knowledge_id AND c.category IN ({','.join(blocked_cats)}))"
                )

        if cross_project_only:
            clauses.append("m.cross_project_reusable = 1")

        if exclude_incomplete_evidence:
            clauses.append("m.evidence_status != 'INCOMPLETE_UNRESOLVED'")

        if categories:
            clean_cats = [c for c in categories if c in _VALID_UNIFIED_SET]
            if not clean_cats:
                return []
            ph = ",".join("?" for _ in clean_cats)
            clauses.append(
                "EXISTS (SELECT 1 FROM pei_knowledge_classifications c "
                f"WHERE c.knowledge_id = m.knowledge_id AND c.category IN ({ph}))"
            )
            params.extend(clean_cats)

        sql = (
            "SELECT m.* FROM pei_unified_knowledge_model m "
            f"WHERE {' AND '.join(clauses)} "
            "ORDER BY m.retrieval_confidence DESC, m.knowledge_id ASC"
        )
        with self.memory.lock:
            rows = self.memory.connection.execute(sql, tuple(params)).fetchall()
        results = [self._row_to_unified(r) for r in rows]

        if language:
            lang_l = language.strip().lower()
            results = [
                r for r in results
                if not r.applicable_languages or any(lang_l == x.lower() for x in r.applicable_languages)
            ]
        if technology:
            tech_l = technology.strip().lower()
            results = [
                r for r in results
                if any(tech_l in x.lower() for x in (r.applicable_technologies + r.applicable_languages))
            ]
        return results

    def query_failure_cautions(self) -> List[UnifiedKnowledgeRecord]:
        return self.query_unified_knowledge(
            categories=["failure_caution"],
            universal_only=False,
            exclude_cautions=False,
            exclude_project_specific=False,
            exclude_governance=False,
            exclude_business_domain=False,
        )

    def _compute_pattern_evidence(self, exp_ids: Sequence[str]) -> Tuple[List[str], float, List[str]]:
        """Gather real artifact refs and objective evidence-quality score for candidate pattern IDs."""
        if not exp_ids:
            return [], 0.0, []
        ev_refs: List[str] = []
        scores: List[float] = []
        blocked_hits: List[str] = []
        with self.memory.lock:
            for eid in exp_ids:
                u = self.memory.connection.execute(
                    "SELECT isolation_policy, lifecycle_status, evidence_status, retrieval_confidence, "
                    "evidence_references_json, source_provenance "
                    "FROM pei_unified_knowledge_model WHERE knowledge_id = ?",
                    (eid,),
                ).fetchone()
                if u is None:
                    continue
                if u["isolation_policy"] in ("PROJECT_ISOLATED", "GOVERNANCE_ISOLATED", "BUSINESS_DOMAIN_ISOLATED"):
                    blocked_hits.append(eid)
                ev_list = json.loads(u["evidence_references_json"] or "[]")
                for ev in ev_list:
                    ref = str(ev.get("artifact_reference") or "").strip()
                    if ref and ref not in ev_refs:
                        ev_refs.append(ref)
                if not ev_list and u["source_provenance"]:
                    prov = str(u["source_provenance"]).strip()
                    if prov not in ev_refs:
                        ev_refs.append(prov)
                st_w = {"VERIFIED": 1.0, "AUDITED": 0.8, "CAPTURED": 0.5, "OBSERVED": 0.25}.get(u["lifecycle_status"], 0.3)
                ev_w = {"COMPLETE": 1.0, "RECOVERED_FROM_AUTHORIZED_SOURCE": 0.85, "INCOMPLETE_UNRESOLVED": 0.25}.get(u["evidence_status"], 0.5)
                scores.append(round((st_w * 0.55) + (ev_w * 0.45), 3))
        avg_q = round(sum(scores) / len(scores), 3) if scores else 0.0
        return ev_refs, avg_q, blocked_hits

    def evaluate_pattern_candidate(
        self,
        pat: CrossProjectPattern,
        *,
        min_projects: int = 2,
        min_evidence_quality: float = 0.45,
    ) -> Tuple[bool, str, float, List[str]]:
        """Validate provenance, multi-family support, isolation boundaries, and evidence quality."""
        distinct_families = {p.strip().lower() for p in pat.supporting_projects if p.strip()}
        if len(distinct_families) < min_projects:
            return False, f"Requires >= {min_projects} independent project families; got {pat.supporting_projects!r}", 0.0, list(pat.evidence_references)

        ev_refs, avg_q, blocked_hits = self._compute_pattern_evidence(pat.supporting_experience_ids)
        merged_refs = list(pat.evidence_references) or ev_refs
        eff_q = pat.evidence_quality_score if pat.evidence_quality_score > 0.0 else avg_q

        if blocked_hits and not pat.is_caution_pattern:
            return False, f"Cannot generalize isolated project/domain/governance records: {blocked_hits}", eff_q, merged_refs
        if pat.supporting_experience_ids and self.memory.connection.execute(
            "SELECT COUNT(*) FROM pei_unified_knowledge_model"
        ).fetchone()[0] > 0 and eff_q < min_evidence_quality:
            return False, f"Insufficient evidence quality ({eff_q:.2f} < {min_evidence_quality:.2f})", eff_q, merged_refs
        return True, "ACCEPTED", eff_q, merged_refs

    def register_cross_project_pattern(self, pat: CrossProjectPattern) -> None:
        ok, reason, eff_q, merged_refs = self.evaluate_pattern_candidate(pat, min_evidence_quality=0.0)
        if not ok:
            raise ValueError(f"Cross-project pattern {pat.pattern_id!r} rejected: {reason}")
        now_iso = datetime.now(timezone.utc).isoformat()
        last_ver = pat.last_verified_at or now_iso
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO pei_cross_project_patterns (
                    pattern_id, title, domain_area, supporting_projects_json,
                    supporting_experience_ids_json, common_principle,
                    implementation_differences, applicability_conditions,
                    counterexamples_and_limitations, confidence, verification_status, updated_at,
                    pattern_kind, category, evidence_references_json, evidence_quality_score,
                    is_caution_pattern, known_limitations_json, last_verified_at,
                    reconciliation_review_note, reconciliation_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pat.pattern_id,
                    pat.title,
                    pat.domain_area,
                    json.dumps(pat.supporting_projects),
                    json.dumps(pat.supporting_experience_ids),
                    pat.common_principle,
                    pat.implementation_differences,
                    pat.applicability_conditions,
                    pat.counterexamples_and_limitations,
                    float(pat.confidence),
                    pat.verification_status,
                    now_iso,
                    pat.pattern_kind,
                    pat.category,
                    json.dumps(merged_refs),
                    float(eff_q),
                    1 if pat.is_caution_pattern else 0,
                    json.dumps(pat.known_limitations),
                    last_ver,
                    pat.reconciliation_review_note,
                    pat.reconciliation_status,
                ),
            )

    @staticmethod
    def _row_to_pattern(r: Any) -> CrossProjectPattern:
        return CrossProjectPattern(
            pattern_id=r["pattern_id"],
            title=r["title"],
            domain_area=r["domain_area"],
            supporting_projects=json.loads(r["supporting_projects_json"] or "[]"),
            supporting_experience_ids=json.loads(r["supporting_experience_ids_json"] or "[]"),
            common_principle=r["common_principle"],
            implementation_differences=r["implementation_differences"],
            applicability_conditions=r["applicability_conditions"],
            counterexamples_and_limitations=r["counterexamples_and_limitations"],
            confidence=float(r["confidence"]),
            verification_status=r["verification_status"],
            pattern_kind=r["pattern_kind"] or "invariant",
            category=r["category"] or "universal_engineering",
            evidence_references=json.loads(r["evidence_references_json"] or "[]"),
            evidence_quality_score=float(r["evidence_quality_score"] or 0.0),
            is_caution_pattern=bool(r["is_caution_pattern"]),
            known_limitations=json.loads(r["known_limitations_json"] or "[]"),
            last_verified_at=r["last_verified_at"] or "",
            reconciliation_review_note=r["reconciliation_review_note"] or "",
            reconciliation_status=r["reconciliation_status"] or "DISCOVERED",
        )

    def list_cross_project_patterns(
        self,
        *,
        include_cautions: bool = False,
        pattern_kind: Optional[str] = None,
        category: Optional[str] = None,
    ) -> List[CrossProjectPattern]:
        if not self.memory.has_table("pei_cross_project_patterns"):
            return []
        clauses: List[str] = []
        params: List[Any] = []
        if not include_cautions:
            clauses.append("is_caution_pattern = 0")
        if pattern_kind:
            clauses.append("pattern_kind = ?")
            params.append(pattern_kind)
        if category:
            clauses.append("category = ?")
            params.append(category)
        where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        with self.memory.lock:
            rows = self.memory.connection.execute(
                f"SELECT * FROM pei_cross_project_patterns {where_sql} ORDER BY pattern_id ASC",
                tuple(params),
            ).fetchall()
            return [self._row_to_pattern(r) for r in rows]

    def list_caution_patterns(self) -> List[CrossProjectPattern]:
        if not self.memory.has_table("pei_cross_project_patterns"):
            return []
        with self.memory.lock:
            rows = self.memory.connection.execute(
                "SELECT * FROM pei_cross_project_patterns WHERE is_caution_pattern = 1 ORDER BY pattern_id ASC"
            ).fetchall()
            return [self._row_to_pattern(r) for r in rows]

    def list_conditional_patterns(self) -> List[CrossProjectPattern]:
        return self.list_cross_project_patterns(include_cautions=False, pattern_kind="conditional_alternative")

    @staticmethod
    def _infer_project_and_milestone(exp: Any, exp_tags: Set[str]) -> Tuple[str, str]:
        eid = exp.experience_id
        rt = (exp.root_task_id or "").lower()
        pid = (exp.project_id or "").lower()
        # Check explicit cross-project IDs first so historical cross-project principles keep multi-family provenance
        if eid.startswith("exp_cross_"):
            return "cross_project", "PEI-01B/PEI-LR"
        if "biznexus" in pid or eid.startswith("exp_bz_") or "pei04" in rt:
            return "biznexus_p0_p8", "PEI-04"
        if "sellerpilot" in pid or eid.startswith("exp_sp_") or "pei03" in rt:
            return "sellerpilot", "PEI-03"
        if "hovira" in pid or eid.startswith("exp_hovira_") or "hovira" in rt:
            return "hovira", "PEI-02"
        if "studhive" in pid or eid.startswith("exp_hist_sh_") or "studhive" in rt:
            return "studhive", "PEI-01B"
        if "skillsync" in pid or eid.startswith(("exp_hist_ss_", "exp_rec_ss_", "exp_hist_skillsync")) or "skillsync" in rt:
            return "skillsync", "PEI-01B/PEI-LR"
        if "cross_project" in exp_tags:
            return "cross_project", "PEI-05"
        return pid or "devforge_runtime", "RUNTIME"

    def _recover_missing_evidence_if_authorized(self, exp: Any) -> int:
        """
        Stage B4: Recover structured experience_evidence ONLY from existing authorized PEI anchors.
        Never fabricates tests or files and never changes exp.verification_status.
        """
        eid = exp.experience_id
        if eid not in _RECOVERABLE_EVIDENCE_ANCHORS:
            return 0
        with self.memory.lock:
            existing_cnt = self.memory.connection.execute(
                "SELECT COUNT(*) FROM experience_evidence WHERE experience_id = ?",
                (eid,),
            ).fetchone()[0]
            if existing_cnt > 0:
                return 0
        spec = _RECOVERABLE_EVIDENCE_ANCHORS[eid]
        self.memory.add_evidence(
            experience_id=eid,
            evidence_type=spec["evidence_type"],
            artifact_reference=spec["artifact_reference"],
            verification_details=spec["verification_details"],
        )
        return 1

    def _classify_experience(
        self,
        exp: Any,
        exp_tags: Set[str],
        ev_rows: Sequence[Dict[str, Any]],
        prior_row: Optional[Dict[str, Any]] = None,
    ) -> UnifiedKnowledgeRecord:
        eid = exp.experience_id
        proj, milestone = self._infer_project_and_milestone(exp, exp_tags)
        cats: Set[str] = set()
        rationale_parts: List[str] = []

        kcat = (exp.knowledge_category or "").lower()
        lang_l = (exp.language or "").strip().lower()
        fw_l = (exp.framework or "").strip().lower()
        text_blob = f"{exp.title} {exp.problem_description} {exp.knowledge_content}".lower()

        # 1. Universal engineering (only when principle is genuinely multi-project or stack-agnostic architecture/security)
        if eid not in _RESTRICTED_PROJECT_IDS and (
            "universal" in exp_tags
            or "universal_engineering" in exp_tags
            or "universal_pattern" in exp_tags
            or eid.startswith("exp_cross_")
        ):
            cats.add("universal_engineering")
            rationale_parts.append("universal_engineering: general principle verified/supported beyond one codebase")

        # 2. Architecture & Security
        if kcat == "architecture_decision" or "architecture_pattern" in exp_tags or "architecture" in exp_tags:
            cats.add("architecture_pattern")
            rationale_parts.append("architecture_pattern: structural/system design decision")
        if kcat == "security_knowledge" or "security_pattern" in exp_tags or "security" in exp_tags or "rbac" in exp_tags or "csrf" in exp_tags:
            cats.add("security_pattern")
            rationale_parts.append("security_pattern: defensive auth/validation/integrity control")

        # 3. Testing & Debugging
        if kcat == "testing_strategy" or "testing" in exp_tags or "qa" in exp_tags:
            cats.add("testing_and_verification")
            rationale_parts.append("testing_and_verification: regression or evidence honesty standard")
        if kcat == "debugging_lesson" or "debugging" in exp_tags or "http_500" in exp_tags:
            cats.add("debugging_and_repair")
            rationale_parts.append("debugging_and_repair: documented defect diagnosis & repair")

        # 4. Failure Caution
        is_caution = bool(
            "failed_approach" in (kcat, exp.experience_type)
            or exp.is_failed_approach
            or "failure_caution" in exp_tags
            or "caution" in exp_tags
        )
        if is_caution:
            cats.add("failure_caution")
            rationale_parts.append("failure_caution: documented anti-pattern/vulnerability (strict caution isolation)")

        # 5. Language, Framework, Database specifics (clean separation!)
        if lang_l in ("php", "python", "kotlin", "typescript", "javascript", "java"):
            cats.add("language_specific")
            rationale_parts.append(f"language_specific: {exp.language}")

        _DB_ENGINES = {"sql", "sqlite", "mysql", "postgresql", "mariadb"}
        if fw_l and fw_l not in _DB_ENGINES:
            cats.add("framework_specific")
            rationale_parts.append(f"framework_specific: {exp.framework}")

        db_applicable = (
            lang_l in _DB_ENGINES
            or fw_l in ("sqlite", "postgresql", "sqlalchemy", "drizzle", "prisma")
            or (
                fw_l == "mysql"
                and (
                    any(t in exp_tags for t in ("sql", "database", "migration", "schema", "php_patterns", "shared_host_sql"))
                    or any(w in text_blob for w in ("sql", "table", "column", "schema", "migration", "pdo", "prepared statement", "database"))
                )
            )
            or any(t in exp_tags for t in ("database", "migration", "sqlite", "postgresql", "alembic"))
        )
        if db_applicable:
            cats.add("database_specific")
            rationale_parts.append("database_specific: depends on SQL engine/dialect/migration semantics")

        # 6. Workflow & Tooling
        if any(t in exp_tags for t in ("alembic", "gradle", "vite", "ci", "pg-boss", "outbox", "deployment", "win32_api", "env_parity", "parity")) or eid in ("exp_cross_env_parity",):
            cats.add("workflow_and_tooling")
            rationale_parts.append("workflow_and_tooling: build/migration/env/worker tooling")

        # 7. Restricted domain/governance/project rules
        if "business_domain_specific" in exp_tags or "meesho" in exp_tags or "model_b" in exp_tags or eid in ("exp_sp_project_meesho_innerwear_rules", "exp_bz_biz_model_abc_and_take_only_exchange"):
            cats.add("business_domain_specific")
            cats.add("project_specific")
            cats.discard("universal_engineering")
            rationale_parts.append("business_domain_specific: commercial/tax policy bound to origin project")

        if "governance_specific" in exp_tags or eid == "exp_bz_gov_deferred_conditions_and_conditional_accept":
            cats.add("governance_specific")
            cats.add("project_specific")
            cats.discard("universal_engineering")
            rationale_parts.append("governance_specific: owner approval/deferral/acceptance condition record")

        if "project_specific" in exp_tags or kcat == "project_experience":
            cats.add("project_specific")

        if not cats:
            cats.add("project_specific")

        # Evidence integrity & A2-06 verification scope
        ev_refs = [
            {
                "evidence_id": str(r["evidence_id"]),
                "evidence_type": str(r["evidence_type"]),
                "artifact_reference": str(r["artifact_reference"]),
                "verification_details": str(r["verification_details"]),
                "recovered_flag": str(r["evidence_type"]) == "recovered_authorized_provenance",
            }
            for r in ev_rows
        ]
        if eid in _INCOMPLETE_PROVENANCE_GAP_NOTES:
            ev_status = "INCOMPLETE_UNRESOLVED"
            ev_gap = _INCOMPLETE_PROVENANCE_GAP_NOTES[eid]
        elif eid in _RECOVERABLE_EVIDENCE_ANCHORS or any(x["recovered_flag"] for x in ev_refs):
            ev_status = "RECOVERED_FROM_AUTHORIZED_SOURCE"
            ev_gap = "" if ev_refs else "No structured row found; awaiting authorized backfill."
        elif ev_refs:
            ev_status = "COMPLETE"
            ev_gap = ""
        else:
            ev_status = "INCOMPLETE_UNRESOLVED"
            ev_gap = "Zero structured rows in experience_evidence; original source_reference retained only."

        # Determine Isolation Policy & Scope
        if "governance_specific" in cats:
            iso_policy = "GOVERNANCE_ISOLATED"
            scope = "governance_only"
            reusable = False
        elif "business_domain_specific" in cats:
            iso_policy = "BUSINESS_DOMAIN_ISOLATED"
            scope = "project_only"
            reusable = False
        elif "project_specific" in cats and "universal_engineering" not in cats and not (cats & {"architecture_pattern", "security_pattern"}):
            iso_policy = "PROJECT_ISOLATED"
            scope = "project_only"
            reusable = False
        elif is_caution:
            iso_policy = "CAUTION_ONLY"
            scope = "caution_only"
            reusable = True
        elif ev_status == "INCOMPLETE_UNRESOLVED" and exp.verification_status == "OBSERVED":
            iso_policy = "STANDARD"
            scope = "insufficiently_evidenced"
            reusable = False
        elif eid == "exp_hovira_aud_play_protect_scope":
            iso_policy = "STANDARD"
            scope = "stack_scoped"
            reusable = False
        elif "universal_engineering" in cats or bool(cats & {"architecture_pattern", "security_pattern"}):
            iso_policy = "STANDARD"
            if fw_l in ("mysql", "nestjs", "next.js", "drizzle", "pg-boss", "android") or lang_l in ("kotlin", "typescript"):
                scope = "conditional"
            else:
                scope = "cross_project"
            reusable = True
        else:
            iso_policy = "STANDARD"
            scope = "stack_scoped"
            reusable = bool(exp.verification_status in ("VERIFIED", "AUDITED"))

        # Verification scope vs historical lifecycle_status (Stage B4 A2-06 resolution)
        limitations: List[str] = []
        counterexamples: List[str] = []
        unverified_deps: List[str] = []

        if exp.verification_status == "OBSERVED":
            ver_scope = "STATIC_OBSERVATION_ONLY"
            ver_env = "Static source/AST inspection on local host (no live execution recorded)"
            runtime_cov = "No runtime execution recorded"
            if fw_l == "mysql":
                unverified_deps.extend(["MySQL / MariaDB 3306", "InfinityFree Apache Hosting"])
            elif fw_l == "android" or lang_l == "kotlin":
                unverified_deps.extend(["kotlinc", "Android SDK"])
            elif lang_l == "typescript" or fw_l in ("nestjs", "next.js", "react"):
                unverified_deps.extend(["tsc", "Node CI runtime"])
            ret_conf = 0.35
        elif eid in _MYSQL_PARTIAL_SCOPE_IDS or fw_l == "mysql":
            ver_scope = "PHP_CLI_VERIFIED_MYSQL_RUNTIME_UNVERIFIED"
            ver_env = "Windows PHP 8.1.25 CLI + SQLite transfer tests (live MySQL / InfinityFree offline)"
            runtime_cov = "CLI syntax & SQLite parity verified; external TCP 3306 MySQL / remote shared hosting unexecuted"
            unverified_deps.extend(["MySQL / MariaDB 3306", "InfinityFree Apache Hosting"])
            limitations.append("Live MySQL/InfinityFree server offline locally; CLI/SQLite parity verified only.")
            counterexamples.append("Requires MySQL/MariaDB server validation before claiming remote DB runtime readiness.")
            ret_conf = 0.78 if exp.verification_status == "VERIFIED" else 0.60
        elif eid.startswith("exp_cross_"):
            ver_scope = "CROSS_PROJECT_LOCAL_TRANSFER_VERIFIED"
            ver_env = "Local Windows 10 Python 3.13 + SQLite WAL + PHP 8.1.25 CLI"
            runtime_cov = "Reproduced & verified in >=2 project families and DEVFORGE transfer suites"
            ret_conf = 0.94
        elif fw_l in ("android", "nestjs", "next.js", "drizzle", "pg-boss") or lang_l in ("kotlin", "typescript"):
            ver_scope = "HOST_TOOLCHAIN_ABSENT_STATIC_AUDIT_ONLY"
            ver_env = "Static source & ADR inspection on Windows host (kotlinc / tsc / PG17 absent)"
            runtime_cov = "Architectural/logical invariants verified in Python where noted; native target compilation unexecuted locally"
            if lang_l == "kotlin" or fw_l == "android":
                unverified_deps.extend(["kotlinc", "Android SDK"])
            if lang_l == "typescript" or fw_l in ("nestjs", "next.js", "drizzle", "pg-boss"):
                unverified_deps.extend(["tsc", "Node CI / PostgreSQL 17"])
            limitations.append("Target compiler/runtime (kotlinc/Android SDK, tsc, PG17) unavailable locally; non-VERIFIED.")
            ret_conf = 0.62 if exp.verification_status == "AUDITED" else 0.35
        elif exp.verification_status == "AUDITED" and lang_l == "python":
            ver_scope = "PYTHON_FASTAPI_SQLITE_LOCAL_VERIFIED"
            ver_env = "Local Windows Python 3.13 + FastAPI TestClient + SQLite WAL"
            runtime_cov = "Verified locally via holdout & transfer evaluation harnesses"
            ret_conf = 0.88
        else:
            ver_scope = "STATIC_OBSERVATION_ONLY" if exp.verification_status == "OBSERVED" else "LOCAL_AUDIT_ONLY"
            ver_env = "Local repository inspection"
            runtime_cov = "No live execution recorded" if exp.verification_status == "OBSERVED" else "Audit-backed evidence"
            ret_conf = 0.35 if exp.verification_status == "OBSERVED" else 0.72

        if is_caution:
            counterexamples.append("FAILURE CAUTION: Never recommend as positive implementation.")
        if iso_policy in ("BUSINESS_DOMAIN_ISOLATED", "GOVERNANCE_ISOLATED", "PROJECT_ISOLATED"):
            limitations.append("Strictly isolated to originating project domain/governance policy; excluded from universal retrieval.")

        conflict = ""
        if eid in ("exp_hovira_aud_binary_endianness", "exp_hovira_fail_short_pin_udp"):
            conflict = "Ephemeral datagram security pattern (conditional alternative to persistent DB lockouts in SellerPilot/BizNexus)."
            counterexamples.append("Condition: Applies only to stateless high-rate LAN UDP protocols, not persistent web auth.")
        elif db_applicable:
            conflict = "Database selection is workload-conditional (SQLite WAL single-node vs PG17 multi-portal ACID vs MySQL shared host)."
            counterexamples.append("Condition: Single-writer SQLite bottlenecks under multi-instance parallel servers; PG17 requires external server.")

        langs = [exp.language] if exp.language else []
        techs = sorted({x for x in ([exp.framework] + list(exp.prerequisites or [])) if x and x != exp.language})

        new_cats = sorted(cats & _VALID_UNIFIED_SET)
        history: List[Dict[str, Any]] = []
        if prior_row is not None:
            prior_hist = json.loads(prior_row.get("classification_history_json") or "[]")
            if isinstance(prior_hist, list):
                history.extend(prior_hist)
            prev_cats = sorted(json.loads(prior_row.get("unified_categories_json") or "[]"))
            prev_scope = prior_row.get("applicable_scope") or ""
            if prev_cats != new_cats or prev_scope != scope:
                history.append(
                    {
                        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "stage": "PEI-05_STAGE_B_RECONCILIATION",
                        "previous_categories": prev_cats,
                        "new_categories": new_cats,
                        "previous_scope": prev_scope,
                        "new_scope": scope,
                        "reason": "Reconciled provenance, DB-applicability precision, scope isolation, and verification_scope metadata.",
                    }
                )
        else:
            history.append(
                {
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                    "stage": "PEI-05_STAGE_B_INITIAL",
                    "previous_categories": [],
                    "new_categories": new_cats,
                    "previous_scope": "",
                    "new_scope": scope,
                    "reason": "Initial Stage B classification.",
                }
            )

        return UnifiedKnowledgeRecord(
            knowledge_id=eid,
            source_project=proj,
            source_milestone=milestone,
            unified_categories=new_cats,
            lifecycle_status=exp.verification_status,
            verification_evidence=exp.audit_notes or exp.version_context or exp.source_type,
            known_limitations=limitations,
            applicable_scope=scope,
            cross_project_reusable=reusable,
            conflict_notes=conflict,
            source_provenance=exp.source_reference or exp.source_type,
            evidence_references=ev_refs,
            evidence_status=ev_status,
            evidence_gap_notes=ev_gap,
            applicable_languages=langs,
            applicable_technologies=techs,
            applicable_versions=exp.version_context or "",
            verification_scope=ver_scope,
            verification_environment=ver_env,
            runtime_coverage=runtime_cov,
            unverified_external_deps=sorted(set(unverified_deps)),
            retrieval_confidence=round(ret_conf, 3),
            counterexamples_and_conditions=counterexamples,
            is_caution=is_caution,
            isolation_policy=iso_policy,
            classification_rationale="; ".join(rationale_parts),
            classification_history=history,
        )

    def _register_stage_b_relationships(self, present_ids: Set[str]) -> int:
        """Stage B5: Represent A2-02 near-duplicates & A2-03 workload/threat-model conflicts non-destructively."""
        specs = [
            KnowledgeRelationship(
                relationship_id="rel_dup_php_patterns_ss_sh",
                source_knowledge_id="exp_hist_skillsync_php_patterns",
                target_knowledge_id="exp_hist_studhive_php_patterns",
                relationship_type="similar_to",
                condition_summary="Both are OBSERVED PHP/MySQL prepared-statement static code parses across SkillSync and its StudHive successor; kept separate to preserve project lineage.",
                workload_condition="Shared PHP/MySQL web apps",
                compatibility_notes="Prefer synthesis deduplication over deleting either historical static parse.",
                provenance="PEI-05 Stage A2-02 / PEI-01B",
            ),
            KnowledgeRelationship(
                relationship_id="rel_corrob_cross_mig_studhive",
                source_knowledge_id="exp_cross_migration_safety",
                target_knowledge_id="exp_hist_sh_additive_migrations",
                relationship_type="corroborates",
                condition_summary="Cross-project non-destructive migration principle is corroborated by StudHive v3_1..v3_3 conditional information_schema ALTER migration.",
                workload_condition="All persistent SQL stores",
                deployment_condition="Live production or existing user databases",
                compatibility_notes="General principle applies broadly; StudHive implementation targets MySQL/MariaDB syntax.",
                provenance="PEI-05 Stage A2-02 / PEI-01B",
            ),
            KnowledgeRelationship(
                relationship_id="rel_overlap_cross_mig_studhive",
                source_knowledge_id="exp_cross_migration_safety",
                target_knowledge_id="exp_hist_sh_additive_migrations",
                relationship_type="overlaps_with",
                condition_summary="Avoid duplicate injection in retrieval when SQL migration context pulls both general principle and StudHive MySQL procedure.",
                workload_condition="Database migration planning",
                provenance="PEI-05 Stage A2-02",
            ),
            KnowledgeRelationship(
                relationship_id="rel_cond_db_sqlite_vs_pg17",
                source_knowledge_id="exp_sp_sqlite_wal_alembic_batch",
                target_knowledge_id="exp_bz_immutable_ledger_bigint",
                relationship_type="conditional_alternative",
                condition_summary="Workload-conditional topology conflict: SQLite WAL (single-node local) vs PostgreSQL 17 ACID (concurrent multi-portal financial ledger).",
                workload_condition="Single-user/single-node local tool (SQLite WAL) vs concurrent multi-portal backend (PostgreSQL 17)",
                deployment_condition="Local Windows low-RAM desktop vs multi-container cloud API",
                compatibility_notes="SQLite lacks concurrent multi-writer row locks and BigInt trigger parity assumes PostgreSQL.",
                provenance="PEI-05 Stage A2-03 / SellerPilot + BizNexus",
            ),
            KnowledgeRelationship(
                relationship_id="rel_cond_db_sqlite_vs_mysql",
                source_knowledge_id="exp_sp_sqlite_wal_alembic_batch",
                target_knowledge_id="exp_hist_sh_additive_migrations",
                relationship_type="conditional_alternative",
                condition_summary="Deployment-conditional conflict: Alembic batch rebuild for SQLite vs information_schema prepared DDL for MySQL shared hosting.",
                workload_condition="Local embedded DB vs shared PHP/MySQL hosting",
                deployment_condition="SQLite file vs remote MariaDB/MySQL host",
                compatibility_notes="Never emit MySQL DELIMITER or ENGINE=InnoDB syntax into SQLite targets.",
                provenance="PEI-05 Stage A2-03 / StudHive + SellerPilot",
            ),
            KnowledgeRelationship(
                relationship_id="rel_cond_sec_udp_vs_db_lockout",
                source_knowledge_id="exp_hovira_aud_binary_endianness",
                target_knowledge_id="exp_sp_pbkdf2_mutex_lockout",
                relationship_type="conditional_alternative",
                condition_summary="Threat-model conditional conflict: stateless LAN UDP uint32 sequence-wrap verification vs persistent SQLite lockout HTTP login.",
                threat_model_condition="Low-latency ephemeral LAN sensor stream vs credentialed HTTP endpoint under brute-force risk",
                compatibility_notes="UDP stream cannot afford synchronous SQLite commit per packet; auth endpoints cannot hold lockout only in RAM.",
                provenance="PEI-05 Stage A2-03 / Hovira + SellerPilot",
            ),
            KnowledgeRelationship(
                relationship_id="rel_cond_sec_pin_caution_vs_rbac",
                source_knowledge_id="exp_hovira_fail_short_pin_udp",
                target_knowledge_id="exp_bz_rbac_single_org_maker_checker",
                relationship_type="contradicts",
                condition_summary="Hovira 4-digit LAN PIN vulnerability exemplifies insecure authentication that enterprise MFA + Maker-Checker identity guards explicitly prohibit.",
                threat_model_condition="Unauthenticated local pairing vs audited multi-org RBAC",
                compatibility_notes="Failure caution warns against weak short secrets without lockout.",
                provenance="PEI-05 Stage A2-03 / Hovira + BizNexus",
            ),
        ]
        stored = 0
        for rel in specs:
            if rel.source_knowledge_id in present_ids and rel.target_knowledge_id in present_ids:
                self.register_relationship(rel)
                stored += 1
        return stored

    def run_stage_b_reconciliation(self) -> StageBReconciliationSummary:
        """
        Execute Stage B ONLY:
          - Additive classification + history reconciliation (preserves prior rows/classifications)
          - Authorized evidence recovery + A2-06 verification scope annotations (never alters lifecycle_status)
          - Normalized `pei_knowledge_classifications` population
          - Near-duplicate & conflict relationships in `pei_knowledge_relationships`
          - Leaves `pei_cross_project_patterns` untouched for Stage C.
        """
        with self.memory.lock:
            tag_rows = self.memory.connection.execute(
                "SELECT experience_id, LOWER(tag) FROM experience_tags"
            ).fetchall()
            prior_rows = {
                r["knowledge_id"]: dict(r)
                for r in self.memory.connection.execute("SELECT * FROM pei_unified_knowledge_model").fetchall()
            }
            existing_patterns_cnt = self.memory.connection.execute(
                "SELECT COUNT(*) FROM pei_cross_project_patterns"
            ).fetchone()[0]

        tags_map: Dict[str, Set[str]] = {}
        for eid, tag in tag_rows:
            tags_map.setdefault(str(eid), set()).add(str(tag))

        all_exps = self.memory.list_experiences(limit=500)
        pei_exps = [
            e for e in all_exps
            if e.source_type not in ("hydra_router", "connector_lifecycle_manager", "research_engine", "project_orchestrator", "workflow_engine")
        ]

        recovered_ev_cnt = 0
        for exp in pei_exps:
            recovered_ev_cnt += self._recover_missing_evidence_if_authorized(exp)

        with self.memory.lock:
            ev_map: Dict[str, List[Dict[str, Any]]] = {}
            for r in self.memory.connection.execute(
                "SELECT evidence_id, experience_id, evidence_type, artifact_reference, verification_details FROM experience_evidence"
            ).fetchall():
                ev_map.setdefault(str(r["experience_id"]), []).append(dict(r))

        cat_counts: Dict[str, int] = {k: 0 for k in UNIFIED_KNOWLEDGE_CATEGORIES}
        st_counts: Dict[str, int] = {}
        ev_status_counts: Dict[str, int] = {}
        history_updates = 0
        incomplete_ev = 0
        mysql_qualified = 0
        isolated_pdg = 0
        cautions_isolated = 0
        present_ids: Set[str] = set()
        now_iso = datetime.now(timezone.utc).isoformat()

        for exp in pei_exps:
            eid = exp.experience_id
            present_ids.add(eid)
            prior = prior_rows.get(eid)
            rec = self._classify_experience(exp, tags_map.get(eid, set()), ev_map.get(eid, []), prior_row=prior)

            st_counts[rec.lifecycle_status] = st_counts.get(rec.lifecycle_status, 0) + 1
            ev_status_counts[rec.evidence_status] = ev_status_counts.get(rec.evidence_status, 0) + 1
            for c_name in rec.unified_categories:
                cat_counts[c_name] = cat_counts.get(c_name, 0) + 1

            if prior is not None and len(rec.classification_history) > len(json.loads(prior.get("classification_history_json") or "[]")):
                history_updates += 1
            if rec.evidence_status == "INCOMPLETE_UNRESOLVED":
                incomplete_ev += 1
            if rec.verification_scope == "PHP_CLI_VERIFIED_MYSQL_RUNTIME_UNVERIFIED":
                mysql_qualified += 1
            if rec.isolation_policy in ("PROJECT_ISOLATED", "GOVERNANCE_ISOLATED", "BUSINESS_DOMAIN_ISOLATED"):
                isolated_pdg += 1
            if rec.is_caution:
                cautions_isolated += 1

            with self.memory.lock, self.memory.connection:
                self.memory.connection.execute(
                    """
                    INSERT OR REPLACE INTO pei_unified_knowledge_model (
                        knowledge_id, source_project, source_milestone,
                        unified_categories_json, lifecycle_status, verification_evidence,
                        known_limitations_json, applicable_scope, cross_project_reusable,
                        conflict_notes, source_provenance, updated_at,
                        evidence_references_json, evidence_status, evidence_gap_notes,
                        applicable_languages_json, applicable_technologies_json, applicable_versions,
                        verification_scope, verification_environment, runtime_coverage,
                        unverified_external_deps_json, retrieval_confidence,
                        counterexamples_and_conditions_json, is_caution, isolation_policy,
                        classification_rationale, classification_history_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec.knowledge_id,
                        rec.source_project,
                        rec.source_milestone,
                        json.dumps(rec.unified_categories),
                        rec.lifecycle_status,
                        rec.verification_evidence,
                        json.dumps(rec.known_limitations),
                        rec.applicable_scope,
                        1 if rec.cross_project_reusable else 0,
                        rec.conflict_notes,
                        rec.source_provenance,
                        now_iso,
                        json.dumps(rec.evidence_references),
                        rec.evidence_status,
                        rec.evidence_gap_notes,
                        json.dumps(rec.applicable_languages),
                        json.dumps(rec.applicable_technologies),
                        rec.applicable_versions,
                        rec.verification_scope,
                        rec.verification_environment,
                        rec.runtime_coverage,
                        json.dumps(rec.unverified_external_deps),
                        float(rec.retrieval_confidence),
                        json.dumps(rec.counterexamples_and_conditions),
                        1 if rec.is_caution else 0,
                        rec.isolation_policy,
                        rec.classification_rationale,
                        json.dumps(rec.classification_history),
                    ),
                )
                self.memory.connection.execute(
                    "DELETE FROM pei_knowledge_classifications WHERE knowledge_id = ?",
                    (rec.knowledge_id,),
                )
                for cat_name in rec.unified_categories:
                    self.memory.connection.execute(
                        """
                        INSERT INTO pei_knowledge_classifications (knowledge_id, category, assigned_reason, assigned_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (rec.knowledge_id, cat_name, rec.classification_rationale, now_iso),
                    )

        rel_cnt = self._register_stage_b_relationships(present_ids)
        return StageBReconciliationSummary(
            unified_records_reconciled=len(pei_exps),
            classification_history_updates=history_updates,
            recovered_evidence_rows_added=recovered_ev_cnt,
            incomplete_evidence_records=incomplete_ev,
            mysql_scope_qualified_records=mysql_qualified,
            relationships_registered=rel_cnt,
            isolated_project_domain_gov=isolated_pdg,
            cautions_isolated=cautions_isolated,
            existing_cross_project_patterns_preserved=existing_patterns_cnt,
            classification_breakdown=cat_counts,
            status_breakdown=st_counts,
            evidence_status_breakdown=ev_status_counts,
        )

    def discover_cross_project_patterns(
        self,
        *,
        min_projects: int = 2,
        min_evidence_quality: float = 0.45,
        include_stage_c_discoveries: bool = True,
    ) -> StageCDiscoveryReport:
        """
        Stage C Pattern Discovery & Reconciliation Engine:
          1. Audits all pre-existing `pei_cross_project_patterns` rows individually against evidence.
          2. Audits prior report `pplr_97fbe7a4f3` for over-stated technology classifications.
          3. Validates & stores reconciled invariants, conditional alternatives, and repeated
             failure caution patterns (strictly isolated via `is_caution_pattern = 1`).
          4. Rejects single-project, isolated-domain, or weak OBSERVED-only candidates.
        """
        with self.memory.lock:
            prior_patterns = [
                dict(r)
                for r in self.memory.connection.execute(
                    "SELECT * FROM pei_cross_project_patterns ORDER BY pattern_id ASC"
                ).fetchall()
            ]
            has_pplr = self.memory.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='post_project_learning_reports'"
            ).fetchone()
            pplr_row = (
                self.memory.connection.execute(
                    "SELECT report_json FROM post_project_learning_reports WHERE report_id = 'pplr_97fbe7a4f3'"
                ).fetchone()
                if has_pplr
                else None
            )

        pplr_audit: Dict[str, Any] = {"present": bool(pplr_row)}
        if pplr_row:
            rj = json.loads(pplr_row["report_json"])
            overclaimed = [
                x["item"]
                for x in (rj.get("languages_discovered", []) + rj.get("frameworks_discovered", []) + rj.get("databases_discovered", []))
                if x.get("classification") == "practised" and (
                    "DISCOVERED" in x.get("evidence", "") or "ANALYSED" in x.get("evidence", "") or "KNOWLEDGE_AVAILABLE" in x.get("evidence", "")
                )
            ]
            pplr_audit = {
                "present": True,
                "report_id": "pplr_97fbe7a4f3",
                "completion_status": rj.get("completion_status"),
                "overclaimed_practised_count": len(overclaimed),
                "overclaimed_items": overclaimed,
                "finding": "Labeled DISCOVERED/ANALYSED/KNOWLEDGE_AVAILABLE stacks as 'practised' during prior combined synthesis; scheduled for Stage D/G honesty tightening.",
            }

        existing_audits: List[Dict[str, Any]] = []
        for pr in prior_patterns:
            exp_ids = json.loads(pr["supporting_experience_ids_json"] or "[]")
            projs = json.loads(pr["supporting_projects_json"] or "[]")
            ev_refs, ev_q, blocked = self._compute_pattern_evidence(exp_ids)
            is_bundled = pr["pattern_id"] == "xpat_db_topology_and_financial_invariants"
            audit_note = (
                "Bundled DB topology (4 projects) with SellerPilot-only balance-sheet tax separation; refined to conditional DB topology scope."
                if is_bundled
                else "Supported by >=2 independent project families and traceable evidence_references."
            )
            existing_audits.append({
                "pattern_id": pr["pattern_id"],
                "supporting_projects": projs,
                "evidence_quality_score": ev_q,
                "evidence_ref_count": len(ev_refs),
                "blocked_isolated_ids": blocked,
                "conditional": ("conditional" in pr["pattern_id"] or "db_topology" in pr["pattern_id"] or "auth" in pr["pattern_id"]),
                "over_generalization_flagged": is_bundled,
                "review_note": audit_note,
            })

        now_iso = datetime.now(timezone.utc).isoformat()
        candidate_specs: List[CrossProjectPattern] = [
            CrossProjectPattern(
                pattern_id="xpat_idempotent_non_destructive_migrations",
                title="Additive Idempotent Schema Evolution & Safe Rollback Separation",
                domain_area="Database Schema & Migration Design",
                supporting_projects=["SkillSync", "StudHive", "SellerPilot", "BizNexus"],
                supporting_experience_ids=["exp_cross_migration_safety", "exp_hist_sh_additive_migrations", "exp_sp_sqlite_wal_alembic_batch", "exp_bz_immutable_ledger_bigint"],
                common_principle="Schema evolution must check existing column/table state or track sequential migrations non-destructively without truncating or overwriting prior data.",
                implementation_differences="SkillSync/StudHive used idempotent SQL DDL scripts; SellerPilot used Alembic batch mode + PRAGMA table_info; BizNexus used sequential numbered PostgreSQL migrations (0000-0011) with explicit rollback scripts.",
                applicability_conditions="All persistent relational databases retaining user, learning, or financial records across releases; syntax is engine-conditional (MySQL/SQLite/PostgreSQL).",
                counterexamples_and_limitations="Destructive drop/recreate resets fail production data retention; MySQL & PG17 live servers remain offline locally.",
                confidence=0.92,
                verification_status="VERIFIED",
                pattern_kind="invariant",
                category="database_specific",
                known_limitations=["SQLite lacks native ALTER COLUMN without Alembic batch rebuilds; MySQL & PG17 live daemons offline locally."],
                last_verified_at=now_iso,
                reconciliation_review_note="Reviewed in Stage C: Multi-project principle verified; DDL specifics annotated as engine-conditional.",
                reconciliation_status="RECONCILED_CONDITIONAL",
            ),
            CrossProjectPattern(
                pattern_id="xpat_auth_defense_and_persistent_lockout",
                title="Fail-Closed Authentication, High-Work-Factor Hashing, RBAC Boundaries & Persistent Lockout",
                domain_area="Authentication, Authorization & Multi-Org Security",
                supporting_projects=["StudHive", "Hovira", "SellerPilot", "BizNexus"],
                supporting_experience_ids=["exp_hist_sh_auth_csrf_rbac", "exp_sp_pbkdf2_mutex_lockout", "exp_bz_rbac_single_org_maker_checker"],
                common_principle="Never ship default credentials, rely on client-side checks, or hold brute-force counters only in volatile memory; enforce salted cryptographic verification, server-side role/org guards, and persistent lockout.",
                implementation_differences="StudHive enforced PHP session/CSRF hash_equals & server role gates; SellerPilot enforced 600k PBKDF2 + mutex + SQLite locked_until; BizNexus enforced NestJS guards, single active org resolution, MFA, and Maker!=Checker digest sign-off.",
                applicability_conditions="All authenticated APIs, multi-role portals, and sensitive administrative endpoints (ephemeral UDP telemetry excluded — see conditional security alternative).",
                counterexamples_and_limitations="Hovira 4-digit PIN caution (`exp_hovira_fail_short_pin_udp`) demonstrates failure mode without lockout; stateless UDP sensor streams require monotonic nonces instead of DB rows.",
                confidence=0.91,
                verification_status="AUDITED",
                pattern_kind="security_threat_pattern",
                category="security_pattern",
                known_limitations=["Removed caution record from positive ID list into counterexamples; NestJS runtime tests offline locally."],
                last_verified_at=now_iso,
                reconciliation_review_note="Reviewed in Stage C: Separated positive auth controls from caution counterexample.",
                reconciliation_status="RECONCILED_VALIDATED",
            ),
            CrossProjectPattern(
                pattern_id="xpat_fail_closed_validation_and_injection_guards",
                title="Fail-Closed Input Validation, SQL Parameterization & Export/URL Sanitization",
                domain_area="Input Validation, SSRF & Injection Defense",
                supporting_projects=["SkillSync", "StudHive", "SellerPilot", "BizNexus"],
                supporting_experience_ids=["exp_hist_sh_auth_csrf_rbac", "exp_sp_ssrf_path_csv_guards", "exp_bz_zod_pipe_metadata_and_drizzle_peer"],
                common_principle="Reject invalid inputs, internal/loopback URLs, path traversals, unallowlisted DB constraints, and CSV formula prefixes at server boundaries before execution or export.",
                implementation_differences="StudHive used PDO prepared statements & CSRF tokens; SellerPilot combined CIDR SSRF checks, Path.relative_to, and CSV quote-prefixing; BizNexus enforced Zod .strict() body-only pipes, explicit PG 23505 constraint maps, and CSV neutralization.",
                applicability_conditions="Every external HTTP endpoint, file/URL handler, SQL query builder, and spreadsheet export.",
                counterexamples_and_limitations="SkillSync missing-CSRF caution (`exp_hist_ss_missing_csrf`) serves as negative counterexample; global method pipes without metadata guards block NestJS request injection (ADR-014).",
                confidence=0.91,
                verification_status="AUDITED",
                pattern_kind="security_threat_pattern",
                category="security_pattern",
                known_limitations=["NestJS Zod pipe verified in GitHub CI Run #103 & ADRs, not executed on local Node runtime."],
                last_verified_at=now_iso,
                reconciliation_review_note="Reviewed in Stage C: Moved SkillSync negative CSRF caution reference into counterexamples.",
                reconciliation_status="RECONCILED_VALIDATED",
            ),
            CrossProjectPattern(
                pattern_id="xpat_evidence_honest_verification_and_caution_gates",
                title="Non-Presumptive Diagnostics, Anti-Stub Verification & Failure Caution Segregation",
                domain_area="Testing, Verification & Operational Truthfulness",
                supporting_projects=["StudHive", "Hovira", "SellerPilot", "BizNexus"],
                supporting_experience_ids=["exp_hist_sh_fake_test_warning", "exp_cross_req_traceability_qa", "exp_sp_non_presumptive_provider_probe"],
                common_principle="Never infer runtime readiness or competence from env var presence, static helper imports, UI mocks, or unprobed keys; verify behavior end-to-end and store failures as explicit cautions.",
                implementation_differences="StudHive replaced static helper tests with functional SQL/session tests; SellerPilot split CONFIGURED vs live API probe statuses; BizNexus required Playwright E2E + DB immutability verification + binary scan checks.",
                applicability_conditions="All test harnesses, health checks, technology registries, and CI release gates.",
                counterexamples_and_limitations="Host toolchain omissions (`kotlinc`, `tsc`, `PG17`, live `MySQL`) constrain local verification to Python/SQLite/FastAPI/PHP CLI subsets.",
                confidence=0.95,
                verification_status="VERIFIED",
                pattern_kind="invariant",
                category="testing_and_verification",
                known_limitations=["External service checks remain offline unless explicitly probed."],
                last_verified_at=now_iso,
                reconciliation_review_note="Reviewed in Stage C: Validated across 4 project families with direct test evidence.",
                reconciliation_status="RECONCILED_VALIDATED",
            ),
            CrossProjectPattern(
                pattern_id="xpat_auditability_and_immutable_state_histories",
                title="Append-Only Audit Trails, Immutable State Transitions & Idempotency",
                domain_area="Financial & Workflow Integrity",
                supporting_projects=["Hovira", "SellerPilot", "BizNexus"],
                supporting_experience_ids=["exp_hovira_aud_binary_endianness", "exp_sp_disjoint_risk_and_tax_asset_sep", "exp_bz_immutable_ledger_bigint", "exp_bz_transactional_outbox_lease"],
                common_principle="High-integrity state machines and ledgers derive state from append-only events/lines, prevent in-place overwrite, enforce monotonic sequence/idempotency keys, and normalize integer/timestamp invariants.",
                implementation_differences="Hovira enforced circular uint32 packet sequence checks; SellerPilot enforced deterministic settlement line audits; BizNexus enforced SQL immutable ledger triggers, integer minor units, and SKIP LOCKED outbox leases.",
                applicability_conditions="Financial ledgers, settlement reconcilers, asynchronous job outboxes, and replay-sensitive protocols.",
                counterexamples_and_limitations="Append-only tables grow monotonically; requires explicit retention/archival strategies outside sandbox fixtures.",
                confidence=0.91,
                verification_status="AUDITED",
                pattern_kind="invariant",
                category="architecture_pattern",
                known_limitations=["PG17 outbox / BigInt ledger behavior transferred locally via SQLite trigger equivalents."],
                last_verified_at=now_iso,
                reconciliation_review_note="Reviewed in Stage C: Validated across 3 families.",
                reconciliation_status="RECONCILED_VALIDATED",
            ),
            CrossProjectPattern(
                pattern_id="xpat_env_parity_and_graceful_fallback",
                title="Environment Parity Checking & Capability-Probed Fallbacks",
                domain_area="Deployment Compatibility & Resilience",
                supporting_projects=["SkillSync", "StudHive", "Hovira", "SellerPilot"],
                supporting_experience_ids=["exp_cross_env_parity", "exp_rec_ss_linux_case_path_guard", "exp_rec_ss_shared_host_sql_dialect", "exp_sp_non_presumptive_provider_probe", "exp_sp_python313_tz_cleanup"],
                common_principle="Avoid hardcoding OS-specific casing, hardcoded local DB names, rigid C-extension availability, or ephemeral cloud model identifiers; probe capabilities at runtime with explicit degradations.",
                implementation_differences="SkillSync fixed Windows->Linux PHPMailer case & shared-host SQL; Hovira probed ONNX fallback when Python 3.13 lacked MediaPipe wheels; SellerPilot migrated gemini-1.5-flash -> env-configurable gemini-2.5-flash with Ollama/deterministic fallback.",
                applicability_conditions="Cross-OS Python/PHP apps and multi-provider AI integrations.",
                counterexamples_and_limitations="Fallback modes must never spoof full fidelity without surfacing degraded capability status.",
                confidence=0.94,
                verification_status="VERIFIED",
                pattern_kind="invariant",
                category="workflow_and_tooling",
                known_limitations=["Remote shared PHP/MySQL host remains offline locally."],
                last_verified_at=now_iso,
                reconciliation_review_note="Reviewed in Stage C: Validated across 4 projects.",
                reconciliation_status="RECONCILED_VALIDATED",
            ),
            CrossProjectPattern(
                pattern_id="xpat_db_topology_and_financial_invariants",
                title="Workload-Matched Database Topology Selection (SQLite WAL vs PostgreSQL vs MySQL)",
                domain_area="Architecture & Database Selection (Conditional Alternative)",
                supporting_projects=["SkillSync", "StudHive", "SellerPilot", "BizNexus"],
                supporting_experience_ids=["exp_sp_sqlite_wal_alembic_batch", "exp_bz_protocol_p1_sorted_locks_pg_map", "exp_bz_immutable_ledger_bigint", "exp_hist_sh_additive_migrations"],
                common_principle="Select SQLite WAL for low-RAM/single-node tools, PostgreSQL 17 for concurrent multi-portal ACID transactions & SKIP LOCKED queues, and MySQL-portable DDL only where shared PHP hosting dictates.",
                implementation_differences="SellerPilot bound per-connection SQLite WAL+FK pragmas; BizNexus used PG17 row locking + explicit 23505 constraint maps; StudHive used MySQL information_schema DDL.",
                applicability_conditions="Conditional on concurrency model, host RAM, and deployment target — never force SQLite into multi-instance high-concurrency or PG17 onto local low-RAM desktop without need.",
                counterexamples_and_limitations="Single-writer SQLite bottlenecks under parallel workers; stripped SellerPilot-only tax balance-sheet invariant into project-scoped accounting guidance.",
                confidence=0.89,
                verification_status="AUDITED",
                pattern_kind="conditional_alternative",
                category="database_specific",
                known_limitations=["PG17 and MySQL live daemons unavailable locally; local runtime tested with SQLite WAL only."],
                last_verified_at=now_iso,
                reconciliation_review_note="Refined in Stage C: Removed single-project SellerPilot balance-sheet over-generalization and converted to explicit workload-conditional DB topology pattern.",
                reconciliation_status="RECONCILED_REFINED",
            ),
        ]

        if include_stage_c_discoveries:
            candidate_specs.extend([
                CrossProjectPattern(
                    pattern_id="xpat_cond_ephemeral_datagram_vs_persistent_lockout",
                    title="Conditional Security Pattern: Stateless Datagram Nonce Guards vs Persistent DB Auth Lockout",
                    domain_area="Threat-Model-Specific Security Selection",
                    supporting_projects=["Hovira", "SellerPilot", "BizNexus"],
                    supporting_experience_ids=["exp_hovira_aud_binary_endianness", "exp_sp_pbkdf2_mutex_lockout", "exp_bz_rbac_single_org_maker_checker"],
                    common_principle="Match replay/brute-force controls to transport & persistence constraints: high-rate ephemeral LAN UDP streams enforce sliding circular sequence windows + HMAC, whereas HTTP login APIs persist lockout state in DB.",
                    implementation_differences="Hovira checks uint32 sequence monotonicity in memory per UDP frame; SellerPilot writes `locked_until` to SQLite under mutex; BizNexus enforces DB sessions, MFA, and Maker!=Checker.",
                    applicability_conditions="Require transport threat model (stateless LAN datagram vs stateful HTTP session) before picking defense.",
                    counterexamples_and_limitations="Applying blocking SQLite commits to 60Hz UDP cursor packets destroys latency; keeping web login lockouts only in process RAM resets brute-force counters on restart.",
                    confidence=0.88,
                    verification_status="AUDITED",
                    pattern_kind="conditional_alternative",
                    category="security_pattern",
                    known_limitations=["Do not select either indiscriminately when transport threat model is unspecified."],
                    last_verified_at=now_iso,
                    reconciliation_review_note="Discovered in Stage C from Stage B conflict relationship `rel_cond_sec_udp_vs_db_lockout`.",
                    reconciliation_status="DISCOVERED",
                ),
                CrossProjectPattern(
                    pattern_id="xpat_caution_repeated_hardcoded_secrets_and_missing_boundaries",
                    title="CAUTION: Recurring Hardcoded Secrets, Unchecked Auth/CSRF/UDP Boundaries & Blocking Sync I/O",
                    domain_area="Cross-Project Repeated Failure Pattern (Caution Only)",
                    supporting_projects=["SkillSync", "Hovira", "SellerPilot", "BizNexus"],
                    supporting_experience_ids=[
                        "exp_hist_ss_missing_csrf",
                        "exp_hist_ss_smtp_blocking_fail",
                        "exp_hovira_fail_short_pin_udp",
                        "exp_hovira_fail_hardcoded_keystore_pass",
                        "exp_sp_caution_hardcoded_pin_retired_model",
                        "exp_bz_caution_quick_approve_and_git_scan_gap",
                    ],
                    common_principle="DO NOT ship hardcoded signing/PIN secrets, default fallback credentials, 1-tap approval bypasses, un-nonced UDP/un-CSRF POST handlers, or blocking SMTP I/O inside synchronous auth requests.",
                    implementation_differences="Recurred across PHP login (SkillSync), Gradle/UDP pairing (Hovira), fallback PIN/Gemini IDs (SellerPilot), and Quick Approve/.git scan misses (BizNexus).",
                    applicability_conditions="ALWAYS emit strictly as failure warnings (`is_caution_pattern = 1`); NEVER suggest as recommended implementation.",
                    counterexamples_and_limitations="Strict warning pattern only.",
                    confidence=0.93,
                    verification_status="AUDITED",
                    pattern_kind="repeated_failure_caution",
                    category="failure_caution",
                    is_caution_pattern=True,
                    known_limitations=["Strictly isolated from positive pattern recommendations."],
                    last_verified_at=now_iso,
                    reconciliation_review_note="Consolidated repeated failure caution cluster across 4 independent project families.",
                    reconciliation_status="DISCOVERED_CAUTION",
                ),
            ])

        # Weak/isolated candidates intentionally tested against gate & rejected
        weak_or_blocked_proposals = [
            CrossProjectPattern(
                pattern_id="xpat_reject_observed_php_static_pair",
                title="Static PHP Prepared-Statement Pair (Weak Evidence)",
                domain_area="Language Observation",
                supporting_projects=["SkillSync", "StudHive"],
                supporting_experience_ids=["exp_hist_skillsync_php_patterns", "exp_hist_studhive_php_patterns"],
                common_principle="Observed PHP PDO queries without runtime evidence.",
                implementation_differences="Static parse only.",
                applicability_conditions="N/A",
                counterexamples_and_limitations="INCOMPLETE_UNRESOLVED evidence & OBSERVED status only.",
                confidence=0.35,
                verification_status="OBSERVED",
            ),
            CrossProjectPattern(
                pattern_id="xpat_reject_single_project_meesho",
                title="Meesho Innerwear Commercial Rule (Isolated Single-Project)",
                domain_area="Business Domain",
                supporting_projects=["SellerPilot"],
                supporting_experience_ids=["exp_sp_project_meesho_innerwear_rules"],
                common_principle="Meesho-specific tax rule.",
                implementation_differences="Single project.",
                applicability_conditions="SellerPilot only.",
                counterexamples_and_limitations="Business-domain isolated.",
                confidence=0.90,
                verification_status="AUDITED",
            ),
            CrossProjectPattern(
                pattern_id="xpat_reject_single_project_biznexus_model_b",
                title="BizNexus Model B 50/50 & Take-Only Exchange (Isolated Business Domain)",
                domain_area="Business Domain",
                supporting_projects=["BizNexus"],
                supporting_experience_ids=["exp_bz_biz_model_abc_and_take_only_exchange"],
                common_principle="BizNexus Model B revenue share.",
                implementation_differences="Single project.",
                applicability_conditions="BizNexus only.",
                counterexamples_and_limitations="Business-domain isolated.",
                confidence=0.90,
                verification_status="AUDITED",
            ),
        ]

        rejected_log: List[Dict[str, Any]] = []
        for wc in weak_or_blocked_proposals:
            ok, reason, eff_q, _ = self.evaluate_pattern_candidate(
                wc,
                min_projects=min_projects,
                min_evidence_quality=min_evidence_quality,
            )
            if not ok:
                rejected_log.append({
                    "pattern_id": wc.pattern_id,
                    "supporting_projects": wc.supporting_projects,
                    "evidence_quality_score": eff_q,
                    "rejection_reason": reason,
                    "status": "REJECTED_INSUFFICIENT_OR_ISOLATED",
                })

        for pat in candidate_specs:
            ok, reason, _, _ = self.evaluate_pattern_candidate(
                pat,
                min_projects=min_projects,
                min_evidence_quality=min_evidence_quality,
            )
            if ok:
                self.register_cross_project_pattern(pat)
            else:
                rejected_log.append({
                    "pattern_id": pat.pattern_id,
                    "supporting_projects": pat.supporting_projects,
                    "rejection_reason": reason,
                    "status": "REJECTED_GATE",
                })

        non_cautions = self.list_cross_project_patterns(include_cautions=False)
        cautions = self.list_caution_patterns()
        conditionals = self.list_conditional_patterns()
        return StageCDiscoveryReport(
            patterns_reviewed=len(prior_patterns),
            active_non_caution_patterns=len(non_cautions),
            caution_patterns_isolated=len(cautions),
            conditional_patterns_tracked=len(conditionals),
            rejected_weak_candidates=rejected_log,
            existing_pattern_audits=existing_audits,
            pplr_prior_report_audit=pplr_audit,
        )

    def run_synthesis(self) -> CrossProjectSynthesisSummary:
        """Stage B+C combined entrypoint (preserved for full synthesis pipelines and existing tests)."""
        stage_b = self.run_stage_b_reconciliation()
        stage_c = self.discover_cross_project_patterns(include_stage_c_discoveries=False)
        single_source = 0
        conflict_cnt = 0
        for rec in self.list_unified_classifications():
            if not rec.cross_project_reusable:
                single_source += 1
            if rec.conflict_notes:
                conflict_cnt += 1

        return CrossProjectSynthesisSummary(
            unified_records_classified=stage_b.unified_records_reconciled,
            cross_project_patterns_stored=stage_c.active_non_caution_patterns,
            single_source_isolated=single_source,
            cautions_consolidated=stage_b.cautions_isolated,
            conflicts_documented=conflict_cnt,
            classification_breakdown=stage_b.classification_breakdown,
            status_breakdown=stage_b.status_breakdown,
        )
