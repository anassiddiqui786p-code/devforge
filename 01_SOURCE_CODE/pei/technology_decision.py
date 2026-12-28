"""
DEVFORGE PEI-01A — Module E: Core Technology Decision Engine & ADR Generator

Evaluates candidate technologies across Frontend, Backend, Database, Mobile/Desktop,
and Infrastructure using explicit project requirements, constraints, hosting limits,
hardware capabilities, and existing architecture — never defaults blindly and never
fabricates performance benchmarks.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import uuid

from ceicle.experience_memory import ExperienceMemoryStore


@dataclass(frozen=True)
class ProjectConstraints:
    product_type: str = "web_app"  # web_app | interactive_website | backend_api | desktop_app | mobile_app | cli_tool
    scale: str = "small"  # small | medium | large
    complexity: str = "medium"  # low | medium | high
    hosting_environment: str = "unspecified"  # shared_hosting | local_desktop | vps_container | cloud_managed | android_device | unspecified
    hardware_constraints: str = "standard"  # low_ram | standard
    budget_sensitivity: str = "standard"  # low_cost | standard | enterprise
    offline_required: bool = False
    realtime_or_async: bool = False
    concurrent_writes: bool = False
    relational_data: bool = True
    seo_ssr_needed: bool = False
    team_skill_profile: str = "general"  # beginner | php_web | python_dev | js_ts | kotlin_mobile | general
    existing_stack: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class AlternativeAssessment:
    name: str
    score: float
    pros: List[str]
    cons: List[str]
    why_not_selected: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ArchitectureDecisionRecord:
    adr_id: str
    project_context: str
    decision_title: str
    category: str
    selected_technology: str
    requirements_satisfied: List[str]
    alternatives: List[AlternativeAssessment]
    tradeoffs: Dict[str, List[str]]  # {"advantages": [...], "disadvantages": [...]}
    compatibility_concerns: List[str]
    cost_infra_implications: str
    risks: List[str]
    rationale: str
    change_conditions: List[str]
    verification_status: str = "AUDITED"
    created_at: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["alternatives"] = [a.to_dict() for a in self.alternatives]
        return d


@dataclass(frozen=True)
class TechnologyEvaluationResult:
    frontend: ArchitectureDecisionRecord
    backend: Optional[ArchitectureDecisionRecord]
    database: Optional[ArchitectureDecisionRecord]
    mobile_desktop: Optional[ArchitectureDecisionRecord]
    infrastructure: ArchitectureDecisionRecord
    selected_summary: Dict[str, str]

    def all_adrs(self) -> List[ArchitectureDecisionRecord]:
        out: List[ArchitectureDecisionRecord] = [self.frontend]
        if self.backend:
            out.append(self.backend)
        if self.database:
            out.append(self.database)
        if self.mobile_desktop:
            out.append(self.mobile_desktop)
        out.append(self.infrastructure)
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "selected_summary": dict(self.selected_summary),
            "adrs": [a.to_dict() for a in self.all_adrs()],
        }


class TechnologyDecisionEngine:
    """Constraint-driven stack selector generating evidence-honest ADRs."""

    def __init__(self, memory_store: Optional[ExperienceMemoryStore] = None) -> None:
        self.memory = memory_store

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).isoformat()

    def _persist_adr(self, adr: ArchitectureDecisionRecord) -> None:
        if self.memory is not None:
            self.memory.save_adr(adr.to_dict())

    def evaluate(
        self,
        *,
        project_context: str,
        constraints: ProjectConstraints,
        persist_adrs: bool = True,
    ) -> TechnologyEvaluationResult:
        existing_low = {s.strip().lower() for s in constraints.existing_stack if s.strip()}

        frontend_adr = self._decide_frontend(project_context, constraints, existing_low)
        backend_adr = self._decide_backend(project_context, constraints, existing_low)
        db_adr = self._decide_database(project_context, constraints, existing_low)
        mob_desk_adr = self._decide_mobile_desktop(project_context, constraints, existing_low)
        infra_adr = self._decide_infrastructure(project_context, constraints, backend_adr, db_adr)

        res = TechnologyEvaluationResult(
            frontend=frontend_adr,
            backend=backend_adr,
            database=db_adr,
            mobile_desktop=mob_desk_adr,
            infrastructure=infra_adr,
            selected_summary={
                "frontend": frontend_adr.selected_technology,
                "backend": backend_adr.selected_technology if backend_adr else "None (Static/Client)",
                "database": db_adr.selected_technology if db_adr else "None",
                "mobile_desktop": mob_desk_adr.selected_technology if mob_desk_adr else "Web Browser",
                "infrastructure": infra_adr.selected_technology,
            },
        )
        if persist_adrs:
            for adr in res.all_adrs():
                self._persist_adr(adr)
        return res

    def _decide_frontend(
        self,
        ctx: str,
        c: ProjectConstraints,
        existing: set[str],
    ) -> ArchitectureDecisionRecord:
        candidates: List[Dict[str, Any]] = [
            {
                "name": "HTML / CSS / Vanilla JavaScript",
                "pros": ["Zero build step", "Works on every hosting tier including shared hosting", "Lowest RAM/bundle footprint"],
                "cons": ["Manual DOM state management for large stateful SPAs"],
            },
            {
                "name": "React + TypeScript",
                "pros": ["Strong component reuse", "Type-checked UI state", "Large UI ecosystem"],
                "cons": ["Requires Node build pipeline", "Higher complexity for simple content pages"],
            },
            {
                "name": "Next.js",
                "pros": ["Built-in SSR/SSG for SEO", "Unified routing and API routes"],
                "cons": ["Requires Node.js server runtime for dynamic SSR", "Incompatible with basic PHP shared hosting"],
            },
            {
                "name": "Vue",
                "pros": ["Progressive adoption", "Approachable single-file templates"],
                "cons": ["Smaller enterprise tooling footprint than React in some teams", "Build step for SFCs"],
            },
        ]

        def score(name: str) -> float:
            s = 50.0
            if "Vanilla JavaScript" in name:
                if c.hosting_environment == "shared_hosting" or c.budget_sensitivity == "low_cost":
                    s += 30
                if c.complexity in ("low", "medium") and c.scale == "small":
                    s += 18
                if c.product_type in ("interactive_website", "cli_tool", "backend_api"):
                    s += 25
                if c.hardware_constraints == "low_ram":
                    s += 15
            elif "React + TypeScript" in name:
                if "react" in existing or "typescript" in existing or "react" in ctx.lower():
                    s += 35
                if c.complexity == "high" or c.scale == "large":
                    s += 25
                if c.hosting_environment == "shared_hosting":
                    s -= 10
            elif "Next.js" in name:
                if "next" in existing or "next.js" in existing or "next.js" in ctx.lower():
                    s += 40
                if c.seo_ssr_needed and c.hosting_environment in ("vps_container", "cloud_managed"):
                    s += 30
                if c.hosting_environment == "shared_hosting":
                    s -= 35
            elif name == "Vue":
                if "vue" in existing or "vue" in ctx.lower():
                    s += 40
                elif c.complexity == "medium" and c.scale != "small":
                    s += 12
            return s

        ranked = sorted(candidates, key=lambda x: score(x["name"]), reverse=True)
        winner = ranked[0]
        alts = [
            AlternativeAssessment(
                name=cand["name"],
                score=score(cand["name"]),
                pros=cand["pros"],
                cons=cand["cons"],
                why_not_selected=f"Lower fit under constraints (hosting={c.hosting_environment}, complexity={c.complexity}, scale={c.scale}).",
            )
            for cand in ranked[1:]
        ]
        return ArchitectureDecisionRecord(
            adr_id=f"adr_fe_{uuid.uuid4().hex[:10]}",
            project_context=ctx[:240],
            decision_title=f"Frontend Selection: {winner['name']}",
            category="frontend",
            selected_technology=winner["name"],
            requirements_satisfied=["Deliver UI presentation layer compatible with hosting and complexity constraints"],
            alternatives=alts,
            tradeoffs={"advantages": winner["pros"], "disadvantages": winner["cons"]},
            compatibility_concerns=["Ensure asset paths and CORS/CSRF align with chosen backend"],
            cost_infra_implications="No extra server build node required when static HTML/CSS/JS; build pipeline needed for React/Next/Vue.",
            risks=["UI state sprawl if complexity grows without component discipline"] if "Vanilla" in winner["name"] else ["Node build tooling maintenance"],
            rationale=f"Selected {winner['name']} because it aligns best with hosting={c.hosting_environment}, complexity={c.complexity}, and budget={c.budget_sensitivity}.",
            change_conditions=["Migrate to React/TypeScript or Next.js if rich multi-route client state or Node SSR hosting becomes available."],
            created_at=self._now(),
        )

    def _decide_backend(
        self,
        ctx: str,
        c: ProjectConstraints,
        existing: set[str],
    ) -> Optional[ArchitectureDecisionRecord]:
        if c.product_type in ("interactive_website", "cli_tool") and not c.relational_data and not c.concurrent_writes and c.hosting_environment != "shared_hosting":
            # Static site or CLI doesn't always need a backend server unless stateful portal/API
            if "portal" not in ctx.lower() and "auth" not in ctx.lower() and "api" not in ctx.lower():
                return None

        candidates: List[Dict[str, Any]] = [
            {
                "name": "PHP",
                "pros": ["Native shared hosting (Apache/Nginx+PHP) compatibility", "Zero long-running daemon cost", "Simple deployment via file upload"],
                "cons": ["Request-per-process model less suited for persistent WebSockets", "Requires strict discipline (PDO + escaping) to avoid legacy injection pitfalls"],
            },
            {
                "name": "Python (FastAPI)",
                "pros": ["Explicit Pydantic request/response schemas", "OpenAPI docs out-of-the-box", "Strong AI/data ecosystem integration"],
                "cons": ["Requires ASGI process manager (Uvicorn/Gunicorn)", "Poor fit on basic PHP-only shared hosting"],
            },
            {
                "name": "Node.js (Express)",
                "pros": ["Shared JavaScript language with frontend", "Non-blocking event loop for I/O"],
                "cons": ["Minimal built-in architecture without extra conventions", "Requires persistent Node process"],
            },
            {
                "name": "NestJS",
                "pros": ["Structured TypeScript DI architecture", "Good fit for large multi-module teams"],
                "cons": ["Higher boilerplate and learning curve for small apps", "Requires Node runtime & TypeScript build"],
            },
        ]

        def score(name: str) -> float:
            s = 50.0
            if name == "PHP":
                if "php" in existing or "laravel" in existing or "php" in ctx.lower():
                    s += 35
                if c.hosting_environment == "shared_hosting" or c.budget_sensitivity == "low_cost":
                    s += 40
                if c.realtime_or_async:
                    s -= 20
            elif "FastAPI" in name:
                if "python" in existing or "fastapi" in existing or "python" in ctx.lower():
                    s += 35
                if c.product_type == "backend_api" or c.realtime_or_async:
                    s += 25
                if c.hosting_environment == "shared_hosting":
                    s -= 30
            elif "Express" in name:
                if "node" in existing or "express" in existing:
                    s += 35
                if c.hosting_environment == "shared_hosting":
                    s -= 25
            elif name == "NestJS":
                if "nestjs" in existing or "typescript" in existing:
                    s += 30
                if c.scale == "large" and c.complexity == "high":
                    s += 25
                if c.scale == "small" or c.hosting_environment == "shared_hosting":
                    s -= 30
            return s

        ranked = sorted(candidates, key=lambda x: score(x["name"]), reverse=True)
        winner = ranked[0]
        alts = [
            AlternativeAssessment(
                name=cand["name"],
                score=score(cand["name"]),
                pros=cand["pros"],
                cons=cand["cons"],
                why_not_selected=f"Lower hosting/complexity alignment (hosting={c.hosting_environment}, scale={c.scale}).",
            )
            for cand in ranked[1:]
        ]
        return ArchitectureDecisionRecord(
            adr_id=f"adr_be_{uuid.uuid4().hex[:10]}",
            project_context=ctx[:240],
            decision_title=f"Backend Selection: {winner['name']}",
            category="backend",
            selected_technology=winner["name"],
            requirements_satisfied=["Serve backend business logic, auth/validation, and database integration cleanly"],
            alternatives=alts,
            tradeoffs={"advantages": winner["pros"], "disadvantages": winner["cons"]},
            compatibility_concerns=["Enforce parameterized SQL queries, CSRF tokens, and server-side input validation"],
            cost_infra_implications="Runs natively on inexpensive shared hosting." if winner["name"] == "PHP" else "Requires managed container or VPS process host.",
            risks=["Shared-nothing request lifecycle limits background jobs"] if winner["name"] == "PHP" else ["Process supervision required"],
            rationale=f"Selected {winner['name']} given hosting={c.hosting_environment}, scale={c.scale}, existing_stack={sorted(existing)}.",
            change_conditions=["Re-evaluate toward FastAPI or NestJS if persistent WebSockets, background workers, or microservice isolation are added."],
            created_at=self._now(),
        )

    def _decide_database(
        self,
        ctx: str,
        c: ProjectConstraints,
        existing: set[str],
    ) -> Optional[ArchitectureDecisionRecord]:
        if not c.relational_data and c.product_type in ("interactive_website", "cli_tool"):
            return None

        candidates = [
            {
                "name": "MySQL",
                "pros": ["Ubiquitous on shared hosting & VPS", "Predictable relational ACID tables & wide PHP/Python tooling"],
                "cons": ["Separate database server daemon required", "Fewer advanced SQL extensions than PostgreSQL"],
            },
            {
                "name": "PostgreSQL",
                "pros": ["Strong SQL standard compliance, JSONB, partial indexes, and concurrent MVCC", "Ideal for complex analytical/relational APIs"],
                "cons": ["Rarely included on ultra-cheap shared hosting", "Slightly higher memory/admin requirement"],
            },
            {
                "name": "SQLite",
                "pros": ["Zero external server daemon", "WAL mode + FTS5 runs with tiny RAM footprint inside desktop/local apps"],
                "cons": ["Single-writer lock limits high-concurrency multi-instance web writes", "Not shared across horizontal containers"],
            },
        ]

        def score(name: str) -> float:
            s = 50.0
            if name == "SQLite":
                if c.offline_required or c.hosting_environment == "local_desktop" or c.hardware_constraints == "low_ram":
                    s += 45
                if c.concurrent_writes or c.scale == "large":
                    s -= 35
            elif name == "MySQL":
                if "mysql" in existing or "mysql" in ctx.lower():
                    s += 35
                if c.hosting_environment == "shared_hosting":
                    s += 40
            elif name == "PostgreSQL":
                if "postgresql" in existing or "postgres" in existing:
                    s += 40
                if c.concurrent_writes or c.scale in ("medium", "large") or c.complexity == "high":
                    s += 30
                if c.hosting_environment == "shared_hosting" or c.hardware_constraints == "low_ram":
                    s -= 25
            return s

        ranked = sorted(candidates, key=lambda x: score(x["name"]), reverse=True)
        winner = ranked[0]
        alts = [
            AlternativeAssessment(
                name=cand["name"],
                score=score(cand["name"]),
                pros=cand["pros"],
                cons=cand["cons"],
                why_not_selected=f"Less suited for hosting={c.hosting_environment}, offline={c.offline_required}, writes={c.concurrent_writes}.",
            )
            for cand in ranked[1:]
        ]
        return ArchitectureDecisionRecord(
            adr_id=f"adr_db_{uuid.uuid4().hex[:10]}",
            project_context=ctx[:240],
            decision_title=f"Database Selection: {winner['name']}",
            category="database",
            selected_technology=winner["name"],
            requirements_satisfied=["Durable structured persistence aligned with deployment target and concurrency profile"],
            alternatives=alts,
            tradeoffs={"advantages": winner["pros"], "disadvantages": winner["cons"]},
            compatibility_concerns=["Enforce schema migrations with backups and zero SQL string interpolation"],
            cost_infra_implications="Embedded local file storage (no daemon cost)." if winner["name"] == "SQLite" else "Standard managed or bundled hosting DB tier.",
            risks=["Write contention under high concurrent multi-user traffic"] if winner["name"] == "SQLite" else ["Connection pooling / credential rotation management"],
            rationale=f"Selected {winner['name']} to satisfy hosting={c.hosting_environment}, offline={c.offline_required}, low_ram={c.hardware_constraints == 'low_ram'}.",
            change_conditions=["Migrate SQLite -> PostgreSQL if multi-server horizontal scaling or heavy concurrent writes occur."],
            created_at=self._now(),
        )

    def _decide_mobile_desktop(
        self,
        ctx: str,
        c: ProjectConstraints,
        existing: set[str],
    ) -> Optional[ArchitectureDecisionRecord]:
        if c.product_type not in ("desktop_app", "mobile_app") and c.hosting_environment not in ("local_desktop", "android_device"):
            return None
        is_android = c.product_type == "mobile_app" or c.hosting_environment == "android_device" or "kotlin" in existing
        selected = "Kotlin (Android)" if is_android else "Python Desktop (Tkinter)"
        alt_name = "Python Desktop (Tkinter)" if is_android else "Kotlin (Android)"
        return ArchitectureDecisionRecord(
            adr_id=f"adr_client_{uuid.uuid4().hex[:10]}",
            project_context=ctx[:240],
            decision_title=f"Client Platform Selection: {selected}",
            category="mobile_desktop",
            selected_technology=selected,
            requirements_satisfied=["Target native runtime aligned with hardware and OS environment"],
            alternatives=[
                AlternativeAssessment(
                    name=alt_name,
                    score=30.0,
                    pros=["Strong on its native target platform"],
                    cons=["Does not target requested device OS"],
                    why_not_selected="Different target OS family.",
                )
            ],
            tradeoffs={
                "advantages": ["Direct OS runtime access", "Minimal overhead on low-RAM Windows hosts" if not is_android else "Native Android lifecycle & Jetpack support"],
                "disadvantages": ["Single OS family focus"],
            },
            compatibility_concerns=["Avoid bundling multi-hundred-MB runtimes on low-memory hosts"],
            cost_infra_implications="Runs locally on user hardware without continuous cloud fees.",
            risks=["UI responsiveness requires keeping heavy work off main UI thread"],
            rationale=f"Selected {selected} directly from target device/hardware constraints.",
            change_conditions=["Introduce cross-platform web/mobile wrapper only if simultaneous iOS + Web + Desktop distribution is required."],
            created_at=self._now(),
        )

    def _decide_infrastructure(
        self,
        ctx: str,
        c: ProjectConstraints,
        backend: Optional[ArchitectureDecisionRecord],
        db: Optional[ArchitectureDecisionRecord],
    ) -> ArchitectureDecisionRecord:
        if c.hosting_environment == "shared_hosting" or (backend and backend.selected_technology == "PHP"):
            selected = "Shared Hosting (Apache/PHP/MySQL)"
            alt = "Containers (Docker + CI/CD)"
            reason = "Lowest cost and frictionless deployment matching shared hosting constraints."
        elif c.offline_required or c.hosting_environment == "local_desktop" or c.hardware_constraints == "low_ram":
            selected = "Local Hosting (Zero-Daemon Low-RAM)"
            alt = "Containers (Docker + CI/CD)"
            reason = "Preserves offline capability and stays within ~3.8 GB Windows RAM budget."
        else:
            selected = "Containers (Docker) + CI/CD"
            alt = "Shared Hosting (Apache/PHP/MySQL)"
            reason = "Reproducible runtime environments and automated test gates before deployment."

        return ArchitectureDecisionRecord(
            adr_id=f"adr_infra_{uuid.uuid4().hex[:10]}",
            project_context=ctx[:240],
            decision_title=f"Infrastructure Selection: {selected}",
            category="infrastructure",
            selected_technology=selected,
            requirements_satisfied=["Match hosting environment, budget, and maintainability constraints"],
            alternatives=[
                AlternativeAssessment(
                    name=alt,
                    score=45.0,
                    pros=["Standard alternative hosting model"],
                    cons=["Misaligned with current hosting/RAM/budget constraints"],
                    why_not_selected="Higher mismatch with stated environment constraints.",
                )
            ],
            tradeoffs={
                "advantages": ["Minimal operational overhead and predictable cost"],
                "disadvantages": ["Manual scaling ceiling if traffic spikes steeply" if "Shared" in selected else "Requires explicit environment parity"],
            },
            compatibility_concerns=[f"Align runtime with {backend.selected_technology if backend else 'static files'} + {db.selected_technology if db else 'no DB'}"],
            cost_infra_implications="Low fixed hosting footprint.",
            risks=["Configuration drift if deployment steps aren't scripted"],
            rationale=reason,
            change_conditions=["Upgrade to Docker + managed DB + background workers when concurrent traffic or queue workloads increase."],
            created_at=self._now(),
        )
