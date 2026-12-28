"""
DEVFORGE PEI-02 / PEI-05 Stage G — Persistent Post-Project Engineering Learning Report Generator

Analyzes project completion events with strict provenance, 10 canonical evidence
classifications, technology-level honest capability assessments (never auto-promoting
or marking unverified stacks as practised), incomplete-project safety, duplicate
completion prevention, and SQLite persistence across restarts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Dict, List, Optional
import uuid

from ceicle.experience_memory import ExperienceMemoryStore

from .technology_registry import TechnologyRegistry


LEARNING_EVIDENCE_CLASSIFICATIONS = (
    "previously_known",
    "newly_discovered",
    "analysed",
    "learned_and_stored",
    "practised",
    "independently_verified",
    "unresolved",
    "failed_or_rejected",
    "existing_knowledge_reinforced",
    "no_new_verified_capability",
)

_INCOMPLETE_STATUSES = frozenset({
    "FAILED",
    "PAUSED_INTERRUPTED",
    "INITIALIZED",
    "PLANNED",
    "CANCELLED",
    "INCOMPLETE",
})


@dataclass(frozen=True)
class ClassifiedFinding:
    item: str
    classification: str  # one of LEARNING_EVIDENCE_CLASSIFICATIONS
    evidence: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TechnologyLearningAssessment:
    technology_name: str
    category: str
    previously_registered_status: str
    new_knowledge_discovered: str
    new_evidence: str
    practical_evaluation: str
    runtime_verification: str
    current_capability_tier: str
    remaining_limitations: List[str]
    recommended_next_evaluation: str
    classification: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PostProjectLearningReport:
    report_id: str
    project_id: str
    project_name: str
    completion_status: str
    languages_discovered: List[ClassifiedFinding]
    frameworks_discovered: List[ClassifiedFinding]
    databases_discovered: List[ClassifiedFinding]
    tools_discovered: List[ClassifiedFinding]
    architecture_patterns: List[ClassifiedFinding]
    new_engineering_techniques: List[ClassifiedFinding]
    reused_knowledge_ids: List[str]
    newly_extracted_knowledge_ids: List[str]
    practical_exercises_completed: List[str]
    verification_results: Dict[str, Any]
    dataset_candidates_created: List[str]
    outstanding_knowledge_gaps: List[str]
    recommended_next_activities: List[str]
    summary_notice: str
    created_at: str
    # Stage G extensions (all backward-compatible defaults)
    project_completion_reference: str = ""
    source_knowledge_ids: List[str] = field(default_factory=list)
    evidence_references: List[str] = field(default_factory=list)
    evaluation_references: List[str] = field(default_factory=list)
    registry_changes: List[Dict[str, Any]] = field(default_factory=list)
    unresolved_issues: List[str] = field(default_factory=list)
    failed_or_rejected_items: List[ClassifiedFinding] = field(default_factory=list)
    reinforced_knowledge_ids: List[str] = field(default_factory=list)
    technology_assessments: List[TechnologyLearningAssessment] = field(default_factory=list)
    category_summary: Dict[str, int] = field(default_factory=dict)
    no_new_verified_capability: bool = True
    project_completed: bool = True
    report_version: int = 1

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        for key in (
            "languages_discovered",
            "frameworks_discovered",
            "databases_discovered",
            "tools_discovered",
            "architecture_patterns",
            "new_engineering_techniques",
            "failed_or_rejected_items",
            "technology_assessments",
        ):
            d[key] = [x.to_dict() if hasattr(x, "to_dict") else x for x in getattr(self, key)]
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PostProjectLearningReport":
        def _cf_list(vals: Any) -> List[ClassifiedFinding]:
            return [x if isinstance(x, ClassifiedFinding) else ClassifiedFinding(**x) for x in (vals or [])]

        def _ta_list(vals: Any) -> List[TechnologyLearningAssessment]:
            return [x if isinstance(x, TechnologyLearningAssessment) else TechnologyLearningAssessment(**x) for x in (vals or [])]

        return cls(
            report_id=str(data["report_id"]),
            project_id=str(data["project_id"]),
            project_name=str(data["project_name"]),
            completion_status=str(data["completion_status"]),
            languages_discovered=_cf_list(data.get("languages_discovered")),
            frameworks_discovered=_cf_list(data.get("frameworks_discovered")),
            databases_discovered=_cf_list(data.get("databases_discovered")),
            tools_discovered=_cf_list(data.get("tools_discovered")),
            architecture_patterns=_cf_list(data.get("architecture_patterns")),
            new_engineering_techniques=_cf_list(data.get("new_engineering_techniques")),
            reused_knowledge_ids=list(data.get("reused_knowledge_ids") or []),
            newly_extracted_knowledge_ids=list(data.get("newly_extracted_knowledge_ids") or []),
            practical_exercises_completed=list(data.get("practical_exercises_completed") or []),
            verification_results=dict(data.get("verification_results") or {}),
            dataset_candidates_created=list(data.get("dataset_candidates_created") or []),
            outstanding_knowledge_gaps=list(data.get("outstanding_knowledge_gaps") or []),
            recommended_next_activities=list(data.get("recommended_next_activities") or []),
            summary_notice=str(data.get("summary_notice") or ""),
            created_at=str(data.get("created_at") or ""),
            project_completion_reference=str(data.get("project_completion_reference") or ""),
            source_knowledge_ids=list(data.get("source_knowledge_ids") or []),
            evidence_references=list(data.get("evidence_references") or []),
            evaluation_references=list(data.get("evaluation_references") or []),
            registry_changes=list(data.get("registry_changes") or []),
            unresolved_issues=list(data.get("unresolved_issues") or []),
            failed_or_rejected_items=_cf_list(data.get("failed_or_rejected_items")),
            reinforced_knowledge_ids=list(data.get("reinforced_knowledge_ids") or []),
            technology_assessments=_ta_list(data.get("technology_assessments")),
            category_summary=dict(data.get("category_summary") or {}),
            no_new_verified_capability=bool(data.get("no_new_verified_capability", True)),
            project_completed=bool(data.get("project_completed", True)),
            report_version=int(data.get("report_version", 1)),
        )


class PostProjectLearningReportGenerator:
    """Builds and persists post-project learning reports linked to ceicle_memory.db."""

    _STAGE_G_COLUMNS = (
        ("completion_ref", "TEXT NOT NULL DEFAULT ''"),
        ("completion_fingerprint", "TEXT NOT NULL DEFAULT ''"),
        ("report_version", "INTEGER NOT NULL DEFAULT 1"),
        ("project_completed", "INTEGER NOT NULL DEFAULT 1"),
    )

    def __init__(
        self,
        memory_store: ExperienceMemoryStore,
        registry: Optional[TechnologyRegistry] = None,
    ) -> None:
        self.memory = memory_store
        self.registry = registry or TechnologyRegistry(memory_store)
        if not getattr(self.memory, "read_only", False):
            self._init_schema()

    def _init_schema(self) -> None:
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                CREATE TABLE IF NOT EXISTS post_project_learning_reports (
                    report_id TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    project_name TEXT NOT NULL,
                    completion_status TEXT NOT NULL,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            existing_cols = {
                r[1]
                for r in self.memory.connection.execute("PRAGMA table_info(post_project_learning_reports)").fetchall()
            }
            for cname, cdef in self._STAGE_G_COLUMNS:
                if cname not in existing_cols:
                    self.memory.connection.execute(
                        f"ALTER TABLE post_project_learning_reports ADD COLUMN {cname} {cdef}"
                    )
            self.memory.connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_pplr_proj ON post_project_learning_reports(project_id, created_at DESC)"
            )
            self.memory.connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_pplr_fp ON post_project_learning_reports(project_id, completion_fingerprint)"
            )
            try:
                from .revision_coherency import ensure_revision_schema_and_triggers

                ensure_revision_schema_and_triggers(self.memory.connection)
            except Exception:
                pass

    def _classify_tech_with_assessment(
        self,
        tech_name: str,
        *,
        runtime_tested: bool,
        project_completed: bool,
        category: str,
        new_knowledge_ids: List[str],
        evidence_refs: List[str],
    ) -> tuple[ClassifiedFinding, TechnologyLearningAssessment]:
        profiles = self.registry.get_all_capability_profiles(category=category)
        matches = [
            t for t in profiles
            if t["name"].lower() == tech_name.lower() or tech_name.lower() in t["name"].lower()
        ]
        if matches:
            prof = matches[0]
            st = prof["status"]
            tier = prof["ui_selectable_tier"]
            lims = list(prof.get("known_limitations") or [])
            rv_here = bool(runtime_tested and project_completed and prof.get("runtime_verified"))

            if rv_here and st in ("VERIFIED", "ADAPTED"):
                cls = "independently_verified"
                ev = f"Verified in TechnologyRegistry ({prof['practical_eval_status']}) AND exercised cleanly in project verification."
                prac_txt = "Passed independent runtime verification checks"
                rt_txt = "Verified locally"
            elif rv_here and st == "EVALUATED":
                cls = "practised"
                ev = f"Registry status={st}; practically exercised in runtime-supported scope."
                prac_txt = "Exercised under local contract/transfer checks"
                rt_txt = "Evaluated locally"
            elif st == "DISCOVERED":
                cls = "unresolved"
                ev = f"Registry status=DISCOVERED [{tier}]; local runtime unverified — NEVER claimed as practised or verified."
                prac_txt = "Not practically evaluated"
                rt_txt = "Unverified (DISCOVERY_ONLY)"
            elif st == "ANALYSED":
                cls = "analysed"
                ev = f"Registry status=ANALYSED [{tier}]; static analysis only, target runtime absent locally."
                prac_txt = "Static inspection only"
                rt_txt = "Unavailable locally"
            else:
                cls = "previously_known"
                ev = f"Registry status={st} [{tier}]; referenced without new runtime verification."
                prac_txt = "Referenced only"
                rt_txt = "Bounded to prior registry evidence"

            assess = TechnologyLearningAssessment(
                technology_name=prof["name"],
                category=category,
                previously_registered_status=st,
                new_knowledge_discovered=", ".join(new_knowledge_ids[:3]) if new_knowledge_ids else "None",
                new_evidence=", ".join(evidence_refs[:2]) if evidence_refs else "No new verification artifact",
                practical_evaluation=prac_txt,
                runtime_verification=rt_txt,
                current_capability_tier=tier,
                remaining_limitations=lims,
                recommended_next_evaluation=str(prof.get("next_verification_requirements") or ""),
                classification=cls,
            )
            return ClassifiedFinding(tech_name, cls, ev), assess

        # Unknown new technology -> newly_discovered, NEVER automatically verified
        finding = ClassifiedFinding(
            tech_name,
            "newly_discovered",
            "Detected in project files/dependencies; NOT automatically verified competence.",
        )
        assess = TechnologyLearningAssessment(
            technology_name=tech_name,
            category=category,
            previously_registered_status="UNREGISTERED",
            new_knowledge_discovered="Detected dependency/artifact",
            new_evidence="Discovery metadata only",
            practical_evaluation="None",
            runtime_verification="Unverified",
            current_capability_tier="DISCOVERY_ONLY",
            remaining_limitations=["Unregistered dependency requires explicit ingestion and verification."],
            recommended_next_evaluation="Register candidate and run isolated runtime verification.",
            classification="newly_discovered",
        )
        return finding, assess

    def generate_and_store(
        self,
        *,
        project_id: str,
        project_name: str,
        completion_status: str,
        languages: Optional[List[str]] = None,
        frameworks: Optional[List[str]] = None,
        databases: Optional[List[str]] = None,
        tools: Optional[List[str]] = None,
        architecture_patterns: Optional[List[str]] = None,
        new_techniques: Optional[List[str]] = None,
        reused_knowledge_ids: Optional[List[str]] = None,
        reinforced_knowledge_ids: Optional[List[str]] = None,
        newly_extracted_knowledge_ids: Optional[List[str]] = None,
        practical_exercises: Optional[List[str]] = None,
        verification_results: Optional[Dict[str, Any]] = None,
        dataset_candidates_created: Optional[List[str]] = None,
        failed_or_rejected: Optional[List[Dict[str, str]]] = None,
        gaps: Optional[List[str]] = None,
        next_activities: Optional[List[str]] = None,
        project_completion_reference: str = "",
        evidence_references: Optional[List[str]] = None,
        evaluation_references: Optional[List[str]] = None,
        registry_changes: Optional[List[Dict[str, Any]]] = None,
        force_new_version: bool = False,
    ) -> PostProjectLearningReport:
        norm_status = (completion_status or "").strip().upper()
        project_completed = norm_status not in _INCOMPLETE_STATUSES
        ver = dict(verification_results or {})
        runtime_ok = bool(ver.get("tests_passed", False)) and project_completed

        ev_refs = list(evidence_references or [])
        eval_refs = list(evaluation_references or [])
        new_k = list(newly_extracted_knowledge_ids or [])
        reused_k = list(reused_knowledge_ids or [])
        reinforced_k = list(reinforced_knowledge_ids or reused_k)
        cands = list(dataset_candidates_created or [])
        comp_ref = project_completion_reference or f"{project_id}:{norm_status}"

        fp_payload = json.dumps(
            {
                "project_id": project_id,
                "status": norm_status,
                "comp_ref": comp_ref,
                "langs": sorted(languages or []),
                "fws": sorted(frameworks or []),
                "dbs": sorted(databases or []),
                "tools": sorted(tools or []),
                "arch": sorted(architecture_patterns or []),
                "techs": sorted(new_techniques or []),
                "reinf": sorted(reinforced_k),
                "gaps": sorted(gaps or []),
                "new_k": sorted(new_k),
                "cands": sorted(cands),
                "ver": ver,
            },
            sort_keys=True,
        )
        comp_fp = hashlib.sha256(fp_payload.encode("utf-8")).hexdigest()[:24]

        with self.memory.lock:
            existing = self.memory.connection.execute(
                "SELECT report_json FROM post_project_learning_reports WHERE project_id = ? AND completion_fingerprint = ? ORDER BY report_version DESC LIMIT 1",
                (project_id, comp_fp),
            ).fetchone()
            if existing is not None and not force_new_version:
                return PostProjectLearningReport.from_dict(json.loads(existing["report_json"]))
            prev_ver_row = self.memory.connection.execute(
                "SELECT MAX(report_version) FROM post_project_learning_reports WHERE project_id = ?",
                (project_id,),
            ).fetchone()
            next_version = int(prev_ver_row[0] or 0) + 1 if prev_ver_row else 1

        tech_assessments: List[TechnologyLearningAssessment] = []
        l_findings: List[ClassifiedFinding] = []
        for l in (languages or []):
            cf, ta = self._classify_tech_with_assessment(
                l, runtime_tested=runtime_ok, project_completed=project_completed, category="language",
                new_knowledge_ids=new_k, evidence_refs=ev_refs,
            )
            l_findings.append(cf)
            tech_assessments.append(ta)

        f_findings: List[ClassifiedFinding] = []
        for fw in (frameworks or []):
            cf, ta = self._classify_tech_with_assessment(
                fw, runtime_tested=runtime_ok, project_completed=project_completed, category="framework",
                new_knowledge_ids=new_k, evidence_refs=ev_refs,
            )
            f_findings.append(cf)
            tech_assessments.append(ta)

        d_findings: List[ClassifiedFinding] = []
        for db in (databases or []):
            cf, ta = self._classify_tech_with_assessment(
                db, runtime_tested=runtime_ok, project_completed=project_completed, category="database",
                new_knowledge_ids=new_k, evidence_refs=ev_refs,
            )
            d_findings.append(cf)
            tech_assessments.append(ta)

        t_findings: List[ClassifiedFinding] = []
        for t in (tools or []):
            cf, ta = self._classify_tech_with_assessment(
                t, runtime_tested=runtime_ok, project_completed=project_completed, category="tool",
                new_knowledge_ids=new_k, evidence_refs=ev_refs,
            )
            t_findings.append(cf)
            tech_assessments.append(ta)
        a_findings = [
            ClassifiedFinding(
                ap,
                "learned_and_stored" if (new_k and project_completed) else ("existing_knowledge_reinforced" if reinforced_k else "previously_known"),
                "Architectural pattern linked to workflow",
            )
            for ap in (architecture_patterns or [])
        ]
        tech_findings = [
            ClassifiedFinding(
                nt,
                "learned_and_stored" if project_completed else "unresolved",
                "Extracted structured engineering technique" if project_completed else "Project incomplete — not verified",
            )
            for nt in (new_techniques or [])
        ]
        failed_findings = [
            ClassifiedFinding(
                str(f.get("item") or "failed_attempt"),
                "failed_or_rejected",
                str(f.get("reason") or f.get("evidence") or "Recorded failure/rejection"),
            )
            for f in (failed_or_rejected or [])
        ]

        unresolved_list = list(gaps or [])
        if not project_completed:
            unresolved_list.append(f"Project status is incomplete ({norm_status}); cannot be classified as verified completion.")
        for ta in tech_assessments:
            if ta.classification in ("unresolved", "analysed", "newly_discovered") and ta.technology_name not in str(unresolved_list):
                unresolved_list.append(f"{ta.technology_name}: {ta.runtime_verification}")

        cat_summary: Dict[str, int] = {k: 0 for k in LEARNING_EVIDENCE_CLASSIFICATIONS}
        for grp in (l_findings, f_findings, d_findings, t_findings, a_findings, tech_findings, failed_findings):
            for f in grp:
                cat_summary[f.classification] = cat_summary.get(f.classification, 0) + 1
        cat_summary["existing_knowledge_reinforced"] = max(cat_summary["existing_knowledge_reinforced"], len(reinforced_k))
        cat_summary["unresolved"] = max(cat_summary["unresolved"], len(unresolved_list))

        has_new_verified = bool(
            project_completed
            and runtime_ok
            and (new_k or tech_findings or any(f.classification == "independently_verified" for f in l_findings + f_findings + d_findings))
        )
        has_new_discovery = bool(
            has_new_verified
            or new_k
            or cands
            or tech_findings
            or any(f.classification == "newly_discovered" for f in l_findings + f_findings + d_findings + t_findings)
        )
        if not has_new_verified:
            cat_summary["no_new_verified_capability"] = 1

        if not project_completed:
            notice = f"Project status is {norm_status} (incomplete). Recorded unresolved/failed items honestly without claiming new verified capabilities."
        elif not has_new_discovery:
            notice = "No new technologies or verified capabilities were added from this project."
        elif not has_new_verified:
            notice = f"Captured {len(new_k)} new item(s) / {len(cands)} candidate(s), with no new independently verified capability promotion."
        else:
            notice = f"Captured {len(new_k)} new knowledge item(s), {len(reinforced_k)} reinforced item(s), and {len(cands)} dataset candidate(s)."

        src_k_ids = sorted(set(reused_k + reinforced_k + new_k))
        rid = f"pplr_{uuid.uuid4().hex[:10]}"
        now_iso = datetime.now(timezone.utc).isoformat()
        report = PostProjectLearningReport(
            report_id=rid,
            project_id=project_id,
            project_name=project_name,
            completion_status=norm_status or completion_status,
            languages_discovered=l_findings,
            frameworks_discovered=f_findings,
            databases_discovered=d_findings,
            tools_discovered=t_findings,
            architecture_patterns=a_findings,
            new_engineering_techniques=tech_findings,
            reused_knowledge_ids=reused_k,
            newly_extracted_knowledge_ids=new_k,
            practical_exercises_completed=list(practical_exercises or []),
            verification_results=ver,
            dataset_candidates_created=cands,
            outstanding_knowledge_gaps=list(gaps or []),
            recommended_next_activities=list(next_activities or (["Run targeted holdout exercises before promoting capabilities."] if not has_new_verified else [])),
            summary_notice=notice,
            created_at=now_iso,
            project_completion_reference=comp_ref,
            source_knowledge_ids=src_k_ids,
            evidence_references=ev_refs,
            evaluation_references=eval_refs,
            registry_changes=list(registry_changes or []),
            unresolved_issues=unresolved_list,
            failed_or_rejected_items=failed_findings,
            reinforced_knowledge_ids=reinforced_k,
            technology_assessments=tech_assessments,
            category_summary=cat_summary,
            no_new_verified_capability=not has_new_verified,
            project_completed=project_completed,
            report_version=next_version,
        )
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT INTO post_project_learning_reports (
                    report_id, project_id, project_name, completion_status, report_json, created_at,
                    completion_ref, completion_fingerprint, report_version, project_completed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    project_id,
                    project_name,
                    report.completion_status,
                    json.dumps(report.to_dict()),
                    now_iso,
                    comp_ref,
                    comp_fp,
                    next_version,
                    1 if project_completed else 0,
                ),
            )
        return report

    def list_reports(self, *, project_id: Optional[str] = None, limit: int = 25) -> List[Dict[str, Any]]:
        if not self.memory.has_table("post_project_learning_reports"):
            return []
        with self.memory.lock:
            if project_id:
                rows = self.memory.connection.execute(
                    "SELECT report_json FROM post_project_learning_reports WHERE project_id = ? ORDER BY created_at DESC LIMIT ?",
                    (project_id, max(1, int(limit))),
                ).fetchall()
            else:
                rows = self.memory.connection.execute(
                    "SELECT report_json FROM post_project_learning_reports ORDER BY created_at DESC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
            return [json.loads(r["report_json"]) for r in rows]
