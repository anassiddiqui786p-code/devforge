"""
DEVFORGE PEI-01A / PEI-05 Stage E — Contextual Engineering Knowledge Retrieval Engine

Retrieves task-, stage-, language-, framework-, database-, version-, workload-, OS-,
threat-model-, and evidence-scoped knowledge across ExperienceMemoryStore,
PersistentKnowledgeStore, pei_unified_knowledge_model, pei_knowledge_relationships,
pei_cross_project_patterns, and TechnologyRegistry.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
import json
import re
from typing import Any, Dict, List, Optional, Set

from ceicle.experience_memory import ExperienceMemoryStore, ExperienceRecord
from research.knowledge_store import PersistentKnowledgeStore


RETRIEVAL_STAGES = (
    "requirement_analysis",
    "technology_selection",
    "architecture_design",
    "implementation_planning",
    "code_generation",
    "debugging_and_repair",
    "testing",
    "security_review",
    "verification",
    "deployment_preparation",
)

_LANGUAGE_FAMILIES: Dict[str, str] = {
    "php": "php",
    "python": "python",
    "javascript": "js",
    "typescript": "ts",
    "kotlin": "kotlin",
    "java": "java",
    "html": "web_markup",
    "css": "web_markup",
}

_UNIVERSAL_TAGS: Set[str] = {
    "http", "rest", "security", "auth", "authentication",
    "testing", "docker", "architecture", "general", "universal", "",
}

_DATABASE_TAGS: Set[str] = {"sql", "mysql", "postgresql", "postgres", "sqlite", "database"}


@dataclass(frozen=True)
class RetrievalContext:
    task_description: str
    intent_category: str = ""
    development_stage: str = "implementation"
    language: Optional[str] = None
    framework: Optional[str] = None
    database: Optional[str] = None
    dependencies: List[str] = field(default_factory=list)
    error_signals: List[str] = field(default_factory=list)
    max_items: int = 5
    include_failed_warnings: bool = True
    universal_only: bool = False
    exclude_incomplete_evidence: bool = False
    require_verified_evidence: bool = False
    technology_versions: Dict[str, str] = field(default_factory=dict)
    operating_system: str = ""
    deployment_environment: str = ""
    workload: str = ""
    architecture: str = ""
    threat_model: str = ""
    available_tools: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class ConflictAnalysis:
    conflict_id: str
    left_id: str
    right_id: str
    relationship_type: str
    condition_summary: str
    left_condition: str
    right_condition: str
    selected_id: Optional[str]
    resolution_rationale: str
    clarification_needed: bool
    clarification_question: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RetrievedKnowledgeItem:
    experience_id: str
    title: str
    knowledge_category: str
    verification_status: str
    confidence: float
    language: str
    framework: str
    content: str
    prerequisites: List[str]
    version_context: str
    source_reference: str
    is_failed_approach: bool
    score: float
    retrieval_reasons: List[str]
    source_project: str = ""
    evidence_status: str = ""
    verification_scope: str = ""
    technology_compatibility: str = "COMPATIBLE"
    retrieval_confidence: float = 0.5
    applicability_conditions: str = ""
    known_limitations: List[str] = field(default_factory=list)
    knowledge_layer: str = "PERSONAL"
    official_release_version: str = ""
    verification_tier: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnowledgeRetrievalBundle:
    context: Dict[str, Any]
    recommended_items: List[RetrievedKnowledgeItem]
    caution_warnings: List[RetrievedKnowledgeItem]
    knowledge_doc_hits: List[Dict[str, Any]]
    excluded_count: int
    explanation_summary: str
    conflicts_resolved: int = 0
    matched_patterns: List[Dict[str, Any]] = field(default_factory=list)
    caution_patterns: List[Dict[str, Any]] = field(default_factory=list)
    conflict_analyses: List[ConflictAnalysis] = field(default_factory=list)
    clarification_needed: bool = False
    clarification_questions: List[str] = field(default_factory=list)
    registry_warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "context": dict(self.context),
            "recommended_items": [i.to_dict() for i in self.recommended_items],
            "caution_warnings": [w.to_dict() for w in self.caution_warnings],
            "knowledge_doc_hits": list(self.knowledge_doc_hits),
            "excluded_count": self.excluded_count,
            "explanation_summary": self.explanation_summary,
            "conflicts_resolved": self.conflicts_resolved,
            "matched_patterns": list(self.matched_patterns),
            "caution_patterns": list(self.caution_patterns),
            "conflict_analyses": [c.to_dict() for c in self.conflict_analyses],
            "clarification_needed": self.clarification_needed,
            "clarification_questions": list(self.clarification_questions),
            "registry_warnings": list(self.registry_warnings),
        }


class EngineeringKnowledgeRetriever:
    """Right-time context-scoped retriever atop ExperienceMemoryStore, Unified Model & Registry."""

    def __init__(
        self,
        memory_store: ExperienceMemoryStore,
        knowledge_store: Optional[PersistentKnowledgeStore] = None,
        technology_registry: Optional[Any] = None,
        official_store: Optional[Any] = None,
    ) -> None:
        self.memory = memory_store
        self.knowledge_store = knowledge_store
        self.technology_registry = technology_registry
        self.official_store = official_store

    def _resolve_official_store(self) -> Optional[Any]:
        if self.official_store is None:
            return None
        getter = getattr(self.official_store, "get_store", None)
        if callable(getter):
            return getter()
        return self.official_store

    def retrieve(self, ctx: RetrievalContext) -> KnowledgeRetrievalBundle:
        _stop = {
            "and", "the", "for", "with", "from", "that", "this", "into",
            "when", "what", "use", "using", "build", "make", "create",
            "implementation", "small", "app", "application", "project",
        }
        tokens = {
            t
            for t in re.findall(
                r"[A-Za-z0-9_]{3,}",
                f"{ctx.task_description} {' '.join(ctx.error_signals)} {ctx.workload} {ctx.threat_model} {ctx.architecture}".lower(),
            )
            if t not in _stop
        }
        search_terms = " ".join(
            [ctx.task_description[:160]]
            + list(ctx.error_signals[:3])
            + ([ctx.language] if ctx.language else [])
            + ([ctx.framework] if ctx.framework else [])
            + ([ctx.database] if ctx.database else [])
            + ([ctx.development_stage] if ctx.development_stage else [])
        ).strip()

        raw_candidates: Dict[str, ExperienceRecord] = {}
        for hit in self.memory.search(search_terms, limit=50):
            raw_candidates[hit.experience.experience_id] = hit.experience
        for rec in self.memory.list_experiences(limit=60):
            if rec.experience_id not in raw_candidates:
                raw_candidates[rec.experience_id] = rec

        active_lang = (ctx.language or "").strip().lower()
        active_family = _LANGUAGE_FAMILIES.get(active_lang, active_lang)
        active_fw = (ctx.framework or "").strip().lower()
        active_db = (ctx.database or "").strip().lower()
        if "postgres" in active_db:
            active_db = "postgresql"
        elif "mysql" in active_db or "mariadb" in active_db:
            active_db = "mysql"
        elif "sqlite" in active_db:
            active_db = "sqlite"

        active_stage = (ctx.development_stage or "").strip().lower()
        active_os = (ctx.operating_system or "").strip().lower()
        active_deploy = (ctx.deployment_environment or "").strip().lower()
        active_workload = (ctx.workload or "").strip().lower()
        active_threat = (ctx.threat_model or "").strip().lower()
        active_deps = {d.strip().lower() for d in ctx.dependencies if d.strip()}
        for x in (active_fw, active_lang, active_db):
            if x:
                active_deps.add(x)

        recommended: List[RetrievedKnowledgeItem] = []
        warnings: List[RetrievedKnowledgeItem] = []
        excluded_count = 0

        cand_ids = list(raw_candidates.keys())
        tags_by_id: Dict[str, Set[str]] = {}
        unified_by_id: Dict[str, Set[str]] = {}
        unified_meta_by_id: Dict[str, Dict[str, Any]] = {}
        if cand_ids:
            with self.memory.lock:
                ph = ",".join("?" for _ in cand_ids)
                t_rows = self.memory.connection.execute(
                    f"SELECT experience_id, LOWER(tag) FROM experience_tags WHERE experience_id IN ({ph})",
                    tuple(cand_ids),
                ).fetchall()
                for eid, tval in t_rows:
                    tags_by_id.setdefault(str(eid), set()).add(str(tval))
                has_unified = self.memory.connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='pei_unified_knowledge_model'"
                ).fetchone()
                if has_unified:
                    cols_u = {
                        r[1]
                        for r in self.memory.connection.execute("PRAGMA table_info(pei_unified_knowledge_model)").fetchall()
                    }
                    sel_cols = ["knowledge_id", "source_project", "unified_categories_json", "known_limitations_json", "conflict_notes"]
                    for opt_col in (
                        "isolation_policy",
                        "verification_scope",
                        "evidence_status",
                        "retrieval_confidence",
                        "cross_project_reusable",
                        "counterexamples_and_conditions_json",
                        "applicable_versions",
                    ):
                        if opt_col in cols_u:
                            sel_cols.append(opt_col)
                    u_rows = self.memory.connection.execute(
                        f"SELECT {','.join(sel_cols)} FROM pei_unified_knowledge_model WHERE knowledge_id IN ({ph})",
                        tuple(cand_ids),
                    ).fetchall()
                    for row in u_rows:
                        kid = str(row["knowledge_id"])
                        try:
                            unified_by_id[kid] = {str(x).lower() for x in json.loads(row["unified_categories_json"] or "[]")}
                        except Exception:
                            pass
                        unified_meta_by_id[kid] = dict(row)

        low_q = ctx.task_description.lower()
        wants_db = bool(active_db) or active_stage in ("database_migration", "technology_selection", "architecture_design") or any(
            k in low_q for k in ("sql", "mysql", "postgres", "sqlite", "database", "migration", "schema", "query", "table")
        )
        ts_js_pair = {"js", "ts"}
        _RESTRICTED_SCOPES = {"business_domain_specific", "governance_specific", "project_specific"}

        # Check TechnologyRegistry honesty warnings if available
        reg_warnings: List[str] = []
        reg_obj = self.technology_registry
        with self.memory.lock:
            has_tr = self.memory.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='technology_registry'"
            ).fetchone()
        if reg_obj is None and has_tr:
            from .technology_registry import TechnologyRegistry
            reg_obj = TechnologyRegistry(self.memory)
        if reg_obj is not None:
            val_s = reg_obj.validate_stack_selection(
                language=ctx.language or "",
                framework=ctx.framework or "",
                database=ctx.database or "",
            )
            reg_warnings.extend(val_s.get("warnings") or [])
            for cat, prof in (val_s.get("selections") or {}).items():
                if prof and prof.get("known_limitations"):
                    for lim in prof["known_limitations"][:1]:
                        lim_msg = f"LIMITATION ({cat} {prof['name']}): {lim}"
                        if lim_msg not in reg_warnings:
                            reg_warnings.append(lim_msg)

        for exp in raw_candidates.values():
            if exp.verification_status == "REJECTED":
                excluded_count += 1
                continue

            exp_tags = tags_by_id.get(exp.experience_id, set()) | unified_by_id.get(exp.experience_id, set())
            u_meta = unified_meta_by_id.get(exp.experience_id, {})
            ev_status = str(u_meta.get("evidence_status") or ("COMPLETE" if exp.verification_status in ("VERIFIED", "AUDITED") else ""))

            if (ctx.exclude_incomplete_evidence or ctx.require_verified_evidence) and ev_status == "INCOMPLETE_UNRESOLVED":
                excluded_count += 1
                continue
            if ctx.require_verified_evidence and exp.verification_status not in ("VERIFIED", "AUDITED"):
                excluded_count += 1
                continue

            if "database_specific" in exp_tags and not (wants_db or (exp.framework or "").strip().lower() in active_deps or (exp.language or "").strip().lower() in active_deps):
                if "universal_engineering" not in exp_tags:
                    excluded_count += 1
                    continue

            restricted_hit = exp_tags & _RESTRICTED_SCOPES
            exp_rmeta = exp.retrieval_metadata if isinstance(getattr(exp, "retrieval_metadata", None), dict) else {}
            iso_policy = str(u_meta.get("isolation_policy") or exp_rmeta.get("isolation_policy") or "")
            raw_app_scope = str(exp_rmeta.get("applicable_scope") or "").upper()
            is_isolated_policy = (
                iso_policy in ("PROJECT_ISOLATED", "GOVERNANCE_ISOLATED", "BUSINESS_DOMAIN_ISOLATED", "DOMAIN_ISOLATED")
                or raw_app_scope in ("PROJECT_ISOLATED", "BUSINESS_DOMAIN_ISOLATED")
            )
            if ctx.universal_only and (restricted_hit or is_isolated_policy or "universal_engineering" not in exp_tags):
                excluded_count += 1
                continue
            if (restricted_hit or is_isolated_policy) and (is_isolated_policy or not (exp_tags & {"universal_engineering", "architecture_pattern", "security_pattern"})):
                proj_tok = (exp.project_id or "").strip().lower()
                explicit_request = bool(
                    (not ctx.universal_only)
                    and (
                        (proj_tok and proj_tok in low_q)
                        or ("exchange" in exp_tags and "exchange" in low_q and "biznexus" in low_q)
                        or ("meesho" in exp_tags and "meesho" in low_q)
                        or ("model_b" in exp_tags and "biznexus" in low_q and ("model b" in low_q or "50/50" in low_q))
                    )
                )
                if not explicit_request:
                    excluded_count += 1
                    continue

            item_lang = (exp.language or "").strip().lower()
            item_family = _LANGUAGE_FAMILIES.get(item_lang, item_lang)
            item_fw = (exp.framework or "").strip().lower()

            # Stack isolation rule 1: strict language boundary
            if active_family and item_family:
                if item_family in _UNIVERSAL_TAGS:
                    pass
                elif item_family in _DATABASE_TAGS:
                    fw_match = bool(active_fw and item_fw and active_fw == item_fw)
                    dep_match = item_fw in active_deps or item_lang in active_deps or (active_db and active_db == item_fw)
                    if not (wants_db or fw_match or dep_match):
                        excluded_count += 1
                        continue
                elif item_family != active_family:
                    if not ({active_family, item_family} == ts_js_pair and (active_fw in ("react", "next.js") or "typescript" in low_q)):
                        excluded_count += 1
                        continue

            # Stack isolation rule 2: incompatible framework gate (similarity NEVER overrides incompatibility)
            _CONFLICTING_FWS = {
                "fastapi": {"django", "flask", "laravel", "express", "spring boot", "android"},
                "django": {"fastapi", "flask", "laravel", "spring boot", "android"},
                "spring boot": {"fastapi", "django", "laravel", "express", "react", "android"},
                "react": {"spring boot", "fastapi", "laravel", "android"},
                "android": {"spring boot", "fastapi", "react", "express", "laravel"},
                "express": {"fastapi", "django", "spring boot", "android", "laravel"},
            }
            if active_fw in _CONFLICTING_FWS and item_fw in _CONFLICTING_FWS[active_fw]:
                excluded_count += 1
                continue

            # Stack isolation rule 3: strict database engine compatibility when ctx.database is explicit
            item_db_engine = ""
            if item_fw in ("sqlite", "sqlalchemy") or "sqlite" in exp_tags:
                item_db_engine = "sqlite"
            elif item_fw in ("mysql", "mariadb"):
                item_db_engine = "mysql"
            elif item_fw in ("postgresql", "drizzle", "pg-boss") or "postgresql" in exp_tags:
                item_db_engine = "postgresql"

            if active_db and item_db_engine and item_db_engine != active_db:
                # Allow cross-engine universal architecture patterns ONLY if not tightly bound to incompatible engine DDL
                if "universal_engineering" not in exp_tags and "architecture_pattern" not in exp_tags:
                    excluded_count += 1
                    continue

            reasons: List[str] = []
            score = 0.0

            # Verification & evidence priority
            if exp.verification_status == "VERIFIED":
                score += 120.0
                reasons.append(f"Verified evidence-backed knowledge (confidence={exp.confidence:.2f})")
            elif exp.verification_status == "AUDITED":
                score += 60.0
                reasons.append(f"Audited engineering lesson (confidence={exp.confidence:.2f})")
            elif exp.verification_status in ("CAPTURED", "OBSERVED"):
                score += 10.0
                reasons.append(f"Unverified observation ({exp.verification_status}) — lower priority")
            else:
                score += 2.0

            if ev_status == "INCOMPLETE_UNRESOLVED":
                score -= 15.0
                reasons.append("EvidenceGap=INCOMPLETE_UNRESOLVED (demoted below verified items)")

            blob = " ".join(
                [
                    exp.title,
                    exp.problem_description,
                    exp.solution_summary,
                    exp.knowledge_content,
                    exp.knowledge_category,
                    " ".join(exp.prerequisites),
                    exp.framework,
                    exp.version_context,
                ]
            ).lower()
            overlap = [tok for tok in tokens if tok in blob]
            if overlap:
                score += min(len(overlap), 8) * 6.0
                reasons.append(f"Matched task/domain terms: {', '.join(sorted(overlap)[:4])}")

            # Language, framework & DB alignment
            lang_matched = False
            if active_family and item_family == active_family:
                score += 40.0
                lang_matched = True
                reasons.append(f"Language match: {exp.language}")
            elif not item_family or item_family in _UNIVERSAL_TAGS or (wants_db and item_family in _DATABASE_TAGS):
                score += 8.0

            if active_fw and item_fw and active_fw == item_fw:
                score += 35.0
                reasons.append(f"Framework match: {exp.framework}")
            if active_db and item_db_engine == active_db:
                score += 32.0
                reasons.append(f"Database match: {ctx.database}")

            # Version compatibility adjustment
            tech_compat = "COMPATIBLE"
            v_ctx_low = (exp.version_context or "").lower()
            for t_name, t_ver in ctx.technology_versions.items():
                if t_name.lower() in blob or t_name.lower() == item_lang or t_name.lower() == item_fw:
                    if str(t_ver).lower() in v_ctx_low:
                        score += 20.0
                        reasons.append(f"Version match: {t_name} {t_ver}")
                    elif v_ctx_low and any(ch.isdigit() for ch in v_ctx_low):
                        # Soft version note if explicit different version detected
                        tech_compat = f"VERSION_CONDITIONAL ({t_name} requested={t_ver} vs context={exp.version_context})"

            # OS / deployment / workload / threat-model boosts
            if active_os == "linux" and ("linux" in blob or "case" in blob):
                score += 18.0
                reasons.append("OS alignment: Linux deployment parity")
            if active_deploy and active_deploy in blob:
                score += 14.0
                reasons.append(f"Deployment alignment: {ctx.deployment_environment}")
            if active_workload and ("single" in active_workload or "low_ram" in active_workload) and item_db_engine == "sqlite":
                score += 22.0
                reasons.append("Workload alignment: single-node/low-RAM -> SQLite WAL")
            if active_workload and ("concurrent" in active_workload or "multi" in active_workload) and item_db_engine == "postgresql":
                score += 22.0
                reasons.append("Workload alignment: multi-user concurrency -> PostgreSQL")
            if active_threat and ("udp" in active_threat or "datagram" in active_threat) and ("udp" in blob or "endian" in blob):
                score += 25.0
                reasons.append(f"Threat-model alignment: {ctx.threat_model}")

            # 10 Retrieval Stage alignment
            stage_hit = False
            stage_category_map = {
                "requirement_analysis": {"project_experience", "architecture_decision", "testing_strategy"},
                "technology_selection": {"architecture_decision", "framework_knowledge", "implementation_procedure"},
                "architecture_design": {"architecture_decision", "framework_knowledge"},
                "architecture": {"architecture_decision", "framework_knowledge"},
                "implementation_planning": {"implementation_procedure", "architecture_decision"},
                "code_generation": {"programming_knowledge", "implementation_procedure", "framework_knowledge", "verified_reusable_skill"},
                "implementation": {"programming_knowledge", "implementation_procedure", "verified_reusable_skill"},
                "debugging_and_repair": {"debugging_lesson", "failed_approach"},
                "debugging": {"debugging_lesson", "failed_approach"},
                "testing": {"testing_strategy", "debugging_lesson"},
                "security_review": {"security_knowledge", "failed_approach", "debugging_lesson"},
                "security": {"security_knowledge", "debugging_lesson"},
                "authentication": {"security_knowledge", "implementation_procedure", "debugging_lesson"},
                "verification": {"testing_strategy", "verified_reusable_skill"},
                "deployment_preparation": {"implementation_procedure", "debugging_lesson", "architecture_decision"},
                "database_migration": {"implementation_procedure", "architecture_decision", "security_knowledge"},
            }
            if active_stage in stage_category_map and exp.knowledge_category in stage_category_map[active_stage]:
                score += 28.0
                stage_hit = True
                reasons.append(f"Stage alignment: {active_stage} -> {exp.knowledge_category}")
            if active_stage and active_stage in blob:
                score += 18.0
                stage_hit = True

            # Error signals & Prerequisites match
            err_matched = [es for es in ctx.error_signals if es.lower() in blob]
            if err_matched:
                score += 45.0
                reasons.append(f"Matches active error signal(s): {', '.join(err_matched)}")

            matched_prereqs = [p for p in exp.prerequisites if p.strip().lower() in active_deps]
            if matched_prereqs:
                score += min(len(matched_prereqs), 2) * 15.0
                reasons.append(f"Satisfied prerequisites: {matched_prereqs}")

            is_universal = not item_family and not item_fw
            if not overlap and not err_matched and not stage_hit and not lang_matched and not (is_universal and active_stage):
                excluded_count += 1
                continue

            is_failed = bool(exp.is_failed_approach or exp.knowledge_category == "failed_approach")
            stack_lbl = f"{exp.language or 'Universal'}{('/' + exp.framework) if exp.framework else ''}"
            src_lbl = exp.source_reference or exp.source_type
            v_scope = str(u_meta.get("verification_scope") or "")
            if v_scope:
                reasons.append(f"VerificationScope={v_scope}")
            reasons.append(
                f"Role={'CAUTION (anti-pattern)' if is_failed else 'RECOMMENDED'} | "
                f"Stack={stack_lbl} | Source={src_lbl} | Prereqs={list(exp.prerequisites)}"
            )

            known_lims = []
            try:
                known_lims = json.loads(u_meta.get("known_limitations_json") or "[]")
            except Exception:
                pass
            conds = []
            try:
                conds = json.loads(u_meta.get("counterexamples_and_conditions_json") or "[]")
            except Exception:
                pass
            app_cond = "; ".join([str(u_meta.get("conflict_notes") or "")] + [str(c) for c in conds]).strip("; ")
            ret_conf = float(u_meta.get("retrieval_confidence") if u_meta.get("retrieval_confidence") is not None else exp.confidence)

            score += float(exp.quality_score or 0.0) * 15.0 + ret_conf * 10.0
            content = exp.knowledge_content or exp.solution_summary or exp.problem_description
            item = RetrievedKnowledgeItem(
                experience_id=exp.experience_id,
                title=exp.title,
                knowledge_category=exp.knowledge_category,
                verification_status=exp.verification_status,
                confidence=exp.confidence,
                language=exp.language,
                framework=exp.framework,
                content=content,
                prerequisites=list(exp.prerequisites),
                version_context=exp.version_context,
                source_reference=src_lbl,
                is_failed_approach=is_failed,
                score=round(score, 3),
                retrieval_reasons=reasons,
                source_project=str(u_meta.get("source_project") or exp.project_id or ""),
                evidence_status=ev_status or "LEGACY",
                verification_scope=v_scope or "LEGACY_UNSCOPED",
                technology_compatibility=tech_compat,
                retrieval_confidence=ret_conf,
                applicability_conditions=app_cond,
                known_limitations=known_lims,
            )
            if item.is_failed_approach:
                if ctx.include_failed_warnings:
                    warnings.append(item)
                else:
                    excluded_count += 1
            else:
                recommended.append(item)

        recommended.sort(key=lambda x: (x.score, x.confidence), reverse=True)
        warnings.sort(key=lambda x: x.score, reverse=True)

        # Stage E Deduplication: suppress weaker overlapping candidate in same topic bucket
        conflicts_resolved = 0
        deduped_rec: List[RetrievedKnowledgeItem] = []
        seen_topic_buckets: Dict[str, RetrievedKnowledgeItem] = {}
        _status_tier = {"VERIFIED": 4, "AUDITED": 3, "CAPTURED": 2, "OBSERVED": 1}
        for item in recommended:
            bucket = f"{item.knowledge_category}|{(item.language or '').lower()}|{''.join(sorted(w for w in item.title.lower().split() if len(w) > 5)[:2])}"
            prev = seen_topic_buckets.get(bucket)
            if prev is not None and _status_tier.get(prev.verification_status, 0) > _status_tier.get(item.verification_status, 0):
                conflicts_resolved += 1
                excluded_count += 1
                continue
            seen_topic_buckets[bucket] = item
            deduped_rec.append(item)
        recommended = deduped_rec

        # Stage E 6.6 Contradiction Handling over pei_knowledge_relationships
        conflict_analyses: List[ConflictAnalysis] = []
        clarification_needed = False
        clarification_questions: List[str] = []
        rec_by_id = {r.experience_id: r for r in recommended}
        blocked_ambiguous_ids: Set[str] = set()

        with self.memory.lock:
            has_rels = self.memory.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='pei_knowledge_relationships'"
            ).fetchone()
        if has_rels and rec_by_id:
            with self.memory.lock:
                rel_rows = self.memory.connection.execute(
                    "SELECT * FROM pei_knowledge_relationships WHERE relationship_type IN ('conditional_alternative', 'contradicts')"
                ).fetchall()
            for rel in rel_rows:
                sid = str(rel["source_knowledge_id"])
                tid = str(rel["target_knowledge_id"])
                if sid in rec_by_id and tid in rec_by_id:
                    selected: Optional[str] = None
                    need_clar = False
                    clar_q = ""
                    rationale = ""
                    w_cond = str(rel["workload_condition"] or "")
                    t_cond = str(rel["threat_model_condition"] or "")
                    d_cond = str(rel["deployment_condition"] or "")

                    if rel["relationship_id"] == "rel_cond_db_sqlite_vs_pg17":
                        if active_db == "sqlite" or "single" in active_workload or "low_ram" in active_workload or "local" in active_deploy:
                            selected = sid
                            rationale = "Selected SQLite WAL based on single-node/low-RAM/local context; PG17 retained for multi-portal server comparison."
                        elif active_db == "postgresql" or "concurrent" in active_workload or "multi" in active_workload or "cloud" in active_deploy:
                            selected = tid
                            rationale = "Selected PostgreSQL ledger pattern based on multi-portal concurrency context; SQLite WAL retained for embedded nodes."
                        else:
                            need_clar = True
                            clar_q = "Specify workload & concurrency requirements (single-node/low-RAM SQLite WAL vs concurrent multi-portal PostgreSQL 17) before selecting a DB strategy."
                            rationale = "Both SQLite WAL and PostgreSQL 17 match query terms but apply to incompatible deployment topologies; selecting neither until clarified."
                    elif rel["relationship_id"] == "rel_cond_db_sqlite_vs_mysql":
                        if active_db == "sqlite" or "local" in active_deploy:
                            selected = sid
                            rationale = "Selected SQLite/Alembic batch migration matching local SQLite target."
                        elif active_db == "mysql" or "shared" in active_deploy:
                            selected = tid
                            rationale = "Selected MySQL information_schema DDL matching shared-host MySQL target."
                        else:
                            need_clar = True
                            clar_q = "Clarify target relational engine (local SQLite vs shared-host MySQL/MariaDB) because DDL migration syntax differs."
                            rationale = "Conflicting engine DDL migrations detected without explicit engine context; selecting neither."
                    elif rel["relationship_id"] == "rel_cond_sec_udp_vs_db_lockout":
                        if "udp" in active_threat or "datagram" in active_threat or "lan" in active_workload:
                            selected = sid
                            rationale = "Selected stateless little-endian/uint32 sequence framing for high-rate ephemeral LAN UDP threat model."
                        elif "http" in active_threat or "login" in active_threat or "auth" in active_threat or "session" in active_threat:
                            selected = tid
                            rationale = "Selected persistent DB auth lockout for credentialed HTTP login threat model."
                        else:
                            need_clar = True
                            clar_q = "Clarify transport & threat model (stateless LAN UDP stream vs persistent HTTP authentication) before choosing replay/lockout controls."
                            rationale = "Ephemeral datagram framing vs persistent SQLite lockout target mutually incompatible threat models; selecting neither."
                    else:
                        rationale = f"Conflict relationship `{rel['relationship_type']}` surfaced: {rel['condition_summary']}"

                    if need_clar:
                        clarification_needed = True
                        if clar_q and clar_q not in clarification_questions:
                            clarification_questions.append(clar_q)
                        blocked_ambiguous_ids.update([sid, tid])
                    elif selected is not None:
                        conflicts_resolved += 1

                    conflict_analyses.append(
                        ConflictAnalysis(
                            conflict_id=str(rel["relationship_id"]),
                            left_id=sid,
                            right_id=tid,
                            relationship_type=str(rel["relationship_type"]),
                            condition_summary=str(rel["condition_summary"]),
                            left_condition=w_cond or t_cond or d_cond or str(rel["compatibility_notes"] or ""),
                            right_condition=d_cond or str(rel["compatibility_notes"] or ""),
                            selected_id=selected,
                            resolution_rationale=rationale,
                            clarification_needed=need_clar,
                            clarification_question=clar_q,
                        )
                    )

        if blocked_ambiguous_ids:
            recommended = [r for r in recommended if r.experience_id not in blocked_ambiguous_ids]
            excluded_count += len(blocked_ambiguous_ids)

        cap = max(1, int(ctx.max_items))
        top_rec = [
            replace(
                r,
                knowledge_layer="PERSONAL",
                verification_tier=r.verification_tier or f"LOCAL_{r.verification_status}",
            )
            for r in recommended[:cap]
        ]
        top_warn = [
            replace(
                w,
                knowledge_layer="PERSONAL",
                verification_tier=w.verification_tier or f"LOCAL_{w.verification_status}",
            )
            for w in warnings[: max(1, min(3, cap))]
        ]

        # Retrieve matching Stage C Cross-Project Patterns (respecting isolation & caution rules)
        matched_patterns: List[Dict[str, Any]] = []
        caution_patterns: List[Dict[str, Any]] = []
        with self.memory.lock:
            has_pats = self.memory.connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='pei_cross_project_patterns'"
            ).fetchone()
        if has_pats:
            with self.memory.lock:
                prows = self.memory.connection.execute(
                    "SELECT * FROM pei_cross_project_patterns ORDER BY confidence DESC"
                ).fetchall()
            for pr in prows:
                p_blob = f"{pr['title']} {pr['domain_area']} {pr['common_principle']} {pr['applicability_conditions']}".lower()
                is_caut = bool(pr["is_caution_pattern"]) if "is_caution_pattern" in pr.keys() else False
                if any(tok in p_blob for tok in tokens) or (active_stage and active_stage in p_blob):
                    pdict = {
                        "pattern_id": pr["pattern_id"],
                        "title": pr["title"],
                        "domain_area": pr["domain_area"],
                        "pattern_kind": pr["pattern_kind"] if "pattern_kind" in pr.keys() else "invariant",
                        "supporting_projects": json.loads(pr["supporting_projects_json"] or "[]"),
                        "applicability_conditions": pr["applicability_conditions"],
                        "confidence": float(pr["confidence"]),
                        "is_caution_pattern": is_caut,
                    }
                    if is_caut:
                        if ctx.include_failed_warnings:
                            caution_patterns.append(pdict)
                    else:
                        matched_patterns.append(pdict)

        doc_hits: List[Dict[str, Any]] = []
        if self.knowledge_store is not None:
            for dhit in self.knowledge_store.search(ctx.task_description, limit=min(3, cap)):
                if active_family and dhit.document.domain:
                    dom_low = dhit.document.domain.lower()
                    for other_lang in ("php", "python", "kotlin"):
                        if other_lang != active_family and other_lang in dom_low:
                            break
                    else:
                        doc_hits.append(dhit.to_dict())
                        continue
                    continue
                doc_hits.append(dhit.to_dict())

        off_store = self._resolve_official_store()
        if off_store is not None and getattr(off_store, "memory", None) is not None:
            from .technology_registry import TechnologyRegistry as _OffTechReg

            off_ver = ""
            meta_attr = getattr(off_store, "metadata", None)
            if isinstance(meta_attr, dict):
                off_ver = str(meta_attr.get("kb_release_version") or "")
            off_reg = _OffTechReg(off_store.memory) if off_store.memory.has_table("technology_registry") else None
            off_retriever = EngineeringKnowledgeRetriever(
                off_store.memory,
                knowledge_store=None,
                technology_registry=off_reg,
                official_store=None,
            )
            off_bundle = off_retriever.retrieve(ctx)
            off_rec = [
                replace(
                    r,
                    knowledge_layer="OFFICIAL",
                    official_release_version=off_ver,
                    verification_tier="OWNER_SIGNED_OFFICIAL",
                    retrieval_reasons=list(r.retrieval_reasons) + [f"Layer=OFFICIAL ({off_ver or 'signed'})"],
                )
                for r in off_bundle.recommended_items
            ]
            off_warn = [
                replace(
                    w,
                    knowledge_layer="OFFICIAL",
                    official_release_version=off_ver,
                    verification_tier="OWNER_SIGNED_OFFICIAL",
                    retrieval_reasons=list(w.retrieval_reasons) + [f"Layer=OFFICIAL ({off_ver or 'signed'})"],
                )
                for w in off_bundle.caution_warnings
            ]
            merged_rec: Dict[str, RetrievedKnowledgeItem] = {}
            for item in off_rec + top_rec:
                if item.experience_id not in merged_rec:
                    merged_rec[item.experience_id] = item
                else:
                    # Keep distinct provenance key if same ID exists in both layers
                    merged_rec[f"{item.knowledge_layer}:{item.experience_id}"] = item
            top_rec = sorted(
                merged_rec.values(),
                key=lambda x: (x.score, 1 if x.knowledge_layer == "OFFICIAL" else 0, x.confidence),
                reverse=True,
            )[:cap]

            merged_warn: Dict[str, RetrievedKnowledgeItem] = {}
            for w in off_warn + top_warn:
                key = f"{w.knowledge_layer}:{w.experience_id}"
                merged_warn[key] = w
            top_warn = sorted(merged_warn.values(), key=lambda x: x.score, reverse=True)[: max(1, min(3, cap))]

            for op in off_bundle.matched_patterns:
                op_copy = dict(op)
                op_copy["knowledge_layer"] = "OFFICIAL"
                op_copy["official_release_version"] = off_ver
                matched_patterns.append(op_copy)
            for oc in off_bundle.caution_patterns:
                oc_copy = dict(oc)
                oc_copy["knowledge_layer"] = "OFFICIAL"
                oc_copy["official_release_version"] = off_ver
                caution_patterns.append(oc_copy)
            for rw in off_bundle.registry_warnings:
                tagged_rw = f"[OFFICIAL {off_ver}] {rw}"
                if tagged_rw not in reg_warnings:
                    reg_warnings.append(tagged_rw)

        summary_lines = [
            f"Retrieved {len(top_rec)} recommended item(s), {len(matched_patterns)} pattern(s), and {len(top_warn)} caution warning(s) "
            f"(excluded {excluded_count} mismatched/isolated item(s); resolved {conflicts_resolved} conflict(s); clarification_needed={clarification_needed})."
        ]
        for r in top_rec[:3]:
            summary_lines.append(
                f"- [{r.verification_status} | {r.verification_scope}] {r.title} -> {'; '.join(r.retrieval_reasons[:2])}"
            )
        if clarification_questions:
            for q in clarification_questions:
                summary_lines.append(f"? CLARIFICATION REQUIRED: {q}")

        return KnowledgeRetrievalBundle(
            context=asdict(ctx),
            recommended_items=top_rec,
            caution_warnings=top_warn,
            knowledge_doc_hits=doc_hits,
            excluded_count=excluded_count,
            explanation_summary="\n".join(summary_lines),
            conflicts_resolved=conflicts_resolved,
            matched_patterns=matched_patterns[:4],
            caution_patterns=caution_patterns[:2],
            conflict_analyses=conflict_analyses,
            clarification_needed=clarification_needed,
            clarification_questions=clarification_questions,
            registry_warnings=reg_warnings,
        )

    @staticmethod
    def format_compact_context(
        bundle: KnowledgeRetrievalBundle,
        *,
        char_budget: int = 1600,
    ) -> str:
        """Render strictly bounded right-time advisory context (verified patterns + cautions separated)."""
        budget = max(200, int(char_budget))
        sections: List[str] = []
        if bundle.recommended_items:
            rec_lines: List[str] = []
            for item in bundle.recommended_items[:4]:
                snippet = (item.content or "").replace("\n", " ").strip()[:180]
                rec_lines.append(
                    f"- [{item.verification_status} | {item.knowledge_category}] {item.title}: {snippet}"
                )
            sections.append("Verified/Curated Engineering Guidance:\n" + "\n".join(rec_lines))
        if bundle.caution_warnings:
            warn_lines: List[str] = []
            for w in bundle.caution_warnings[:2]:
                snippet = (w.content or "").replace("\n", " ").strip()[:140]
                warn_lines.append(f"- [CAUTION: DO NOT REPEAT] {w.title}: {snippet}")
            sections.append("Caution / Anti-Pattern Warnings:\n" + "\n".join(warn_lines))
        if bundle.registry_warnings:
            sections.append("Registry Capability Warnings: " + "; ".join(bundle.registry_warnings[:2]))
        text = "\n\n".join(sections).strip()
        if len(text) > budget:
            text = text[: budget - 3].rstrip() + "..."
        return text

    def retrieve_advisory_with_ids(
        self,
        task_description: str,
        *,
        development_stage: str = "code_generation",
        language: Optional[str] = None,
        framework: Optional[str] = None,
        database: Optional[str] = None,
        technology_versions: Optional[Dict[str, str]] = None,
        error_signals: Optional[List[str]] = None,
        max_items: int = 4,
        char_budget: int = 1600,
        require_verified_evidence: bool = True,
    ) -> tuple[str, List[str]]:
        """Right-time lookup returning both compact context text and retrieved knowledge IDs."""
        ctx = RetrievalContext(
            task_description=task_description,
            development_stage=development_stage,
            language=language,
            framework=framework,
            database=database,
            technology_versions=dict(technology_versions or {}),
            error_signals=list(error_signals or []),
            max_items=max_items,
            include_failed_warnings=True,
            require_verified_evidence=require_verified_evidence,
        )
        bundle = self.retrieve(ctx)
        ids: List[str] = []
        for item in list(bundle.recommended_items) + list(bundle.caution_warnings):
            if item.experience_id and item.experience_id not in ids:
                ids.append(item.experience_id)
        return self.format_compact_context(bundle, char_budget=char_budget), ids

    def retrieve_compact_advisory(
        self,
        task_description: str,
        *,
        development_stage: str = "code_generation",
        language: Optional[str] = None,
        framework: Optional[str] = None,
        database: Optional[str] = None,
        technology_versions: Optional[Dict[str, str]] = None,
        error_signals: Optional[List[str]] = None,
        max_items: int = 4,
        char_budget: int = 1600,
        require_verified_evidence: bool = True,
    ) -> str:
        """Convenience right-time lookup returning compact context directly for planners/coders."""
        text, _ids = self.retrieve_advisory_with_ids(
            task_description,
            development_stage=development_stage,
            language=language,
            framework=framework,
            database=database,
            technology_versions=technology_versions,
            error_signals=error_signals,
            max_items=max_items,
            char_budget=char_budget,
            require_verified_evidence=require_verified_evidence,
        )
        return text
