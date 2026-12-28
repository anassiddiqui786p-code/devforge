"""
DEVFORGE PEI-01A — Module A: Engineering Intent and Task Understanding

Classifies incoming engineering requests across 13 structured categories,
extracts requirements, constraints, risks, deliverables, missing information,
and distinguishes atomic coding tasks from complex engineering projects.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Any, Dict, List, Optional


ENGINEERING_INTENT_CATEGORIES = (
    "New project",
    "Existing project modification",
    "Bug fixing",
    "Architecture design",
    "Feature development",
    "Refactoring",
    "Code review",
    "Testing",
    "Security investigation",
    "Performance optimization",
    "Deployment",
    "Documentation",
    "Research and learning",
)


@dataclass(frozen=True)
class EngineeringIntentResult:
    raw_prompt: str
    primary_category: str
    secondary_categories: List[str]
    scope_complexity: str  # "atomic" | "complex_project"
    direct_to_1_5b_allowed: bool
    user_objective: str
    functional_requirements: List[str]
    non_functional_requirements: List[str]
    constraints: Dict[str, Any]
    existing_technology: List[str]
    detected_languages: List[str]
    detected_frameworks: List[str]
    development_stage: str
    error_signals: List[str]
    missing_information: List[str]
    risk_level: str  # "low" | "medium" | "high"
    expected_deliverables: List[str]
    required_verification: List[str]
    decomposition_required: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class EngineeringIntentAnalyzer:
    """Deterministic engineering intent analyzer preventing raw ambiguous prompts from reaching 1.5B."""

    _KNOWN_LANGUAGES = (
        ("php", "PHP"),
        ("python", "Python"),
        ("typescript", "TypeScript"),
        ("javascript", "JavaScript"),
        ("kotlin", "Kotlin"),
        ("sql", "SQL"),
        ("html", "HTML"),
        ("css", "CSS"),
    )

    _KNOWN_FRAMEWORKS = (
        ("fastapi", "FastAPI"),
        ("django", "Django"),
        ("flask", "Flask"),
        ("laravel", "Laravel"),
        ("symfony", "Symfony"),
        ("next.js", "Next.js"),
        ("nextjs", "Next.js"),
        ("nestjs", "NestJS"),
        ("react", "React"),
        ("vue", "Vue"),
        ("express", "Express"),
        ("mysql", "MySQL"),
        ("postgresql", "PostgreSQL"),
        ("postgres", "PostgreSQL"),
        ("sqlite", "SQLite"),
        ("tailwind", "Tailwind CSS"),
        ("docker", "Docker"),
        ("pytest", "pytest"),
    )

    def analyze(
        self,
        prompt: str,
        *,
        existing_workspace_info: Optional[Dict[str, Any]] = None,
        repo_summary: Optional[Dict[str, Any]] = None,
    ) -> EngineeringIntentResult:
        clean = re.sub(r"\s+", " ", (prompt or "").strip())
        low = clean.lower()
        has_existing_repo = bool(
            (repo_summary and int(repo_summary.get("total_indexed_files", 0) or 0) > 0)
            or (existing_workspace_info and int(existing_workspace_info.get("file_count", 0) or 0) > 0)
        )

        # Existing tech signals from repository/workspace
        existing_tech: List[str] = []
        if repo_summary:
            for item in (repo_summary.get("languages") or []) + (repo_summary.get("frameworks") or []):
                s = str(item).strip()
                if s and s not in existing_tech:
                    existing_tech.append(s)
        if existing_workspace_info:
            for item in existing_workspace_info.get("languages", []) or []:
                s = str(item).strip()
                if s and s not in existing_tech:
                    existing_tech.append(s)

        # Classify primary & secondary categories across all 13 canonical categories
        scores: Dict[str, int] = {cat: 0 for cat in ENGINEERING_INTENT_CATEGORIES}
        rules = [
            ("Bug fixing", ("bug", "fix ", "error", "http 500", "500", "exception", "traceback", "crash", "broken", "failing", "debug", "PDOException", "TypeError", "SyntaxError")),
            ("Security investigation", ("security", "auth", "authentication", "password", "csrf", "xss", "sql injection", "sqli", "vulnerability", "permission", "authorization", "session hijack")),
            ("Architecture design", ("architect", "architecture", "system design", "schema", "database design", "adr", "trade-off", "choose tech", "which stack", "tech stack")),
            ("Testing", ("unit test", "integration test", "pytest", "regression test", "test suite", "verify", "qa ", "coverage")),
            ("Refactoring", ("refactor", "clean up", "restructure", "extract helper", "decouple", "simplify module")),
            ("Code review", ("code review", "review this", "audit code", "inspect code", "diff review")),
            ("Performance optimization", ("optimize", "performance", "slow query", "latency", "memory leak", "rss", "bottleneck", "cache")),
            ("Deployment", ("deploy", "shared hosting", "docker", "ci/cd", "container", "production setup", "nginx", "apache")),
            ("Documentation", ("document", "readme", "user guide", "docs", "api docs", "changelog")),
            ("Research and learning", ("research", "compare", "investigate", "how does", "why does", "best practice", "explain")),
            ("New project", ("create a", "build a", "build me", "new app", "new website", "from scratch", "start project", "web application", "student portal", "school website")),
            ("Feature development", ("add feature", "implement feature", "add login", "add search", "add endpoint", "support ", "migration")),
            ("Existing project modification", ("modify existing", "update existing", "extend existing", "in our codebase", "in this repo")),
        ]
        for cat, kws in rules:
            for kw in kws:
                if kw.lower() in low:
                    scores[cat] += 2

        if has_existing_repo:
            if any(k in low for k in ("update", "modify", "change", "extend", "patch", "existing")):
                scores["Existing project modification"] += 3
            elif scores["New project"] == 0 and any(k in low for k in ("add ", "create ", "implement ")):
                scores["Feature development"] += 2
        else:
            if any(k in low for k in ("build ", "create ", "make ", "develop ", "website", "app", "portal", "platform", "api")):
                scores["New project"] += 2

        ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
        primary = ranked[0][0] if ranked[0][1] > 0 else ("Feature development" if has_existing_repo else "New project")
        secondary = [cat for cat, sc in ranked[1:4] if sc > 0]

        # Languages & frameworks explicitly mentioned
        langs = [canon for tok, canon in self._KNOWN_LANGUAGES if re.search(rf"\b{re.escape(tok)}\b", low)]
        fws = [canon for tok, canon in self._KNOWN_FRAMEWORKS if tok in low]
        if not langs and existing_workspace_info:
            langs = [str(x) for x in (existing_workspace_info.get("languages") or [])][:3]

        # Error signals extraction
        error_signals: List[str] = []
        for pat in (r"HTTP\s*\d{3}", r"[A-Za-z]+Error", r"[A-Za-z]+Exception", r"fatal[: ][^\.,;]+"):
            for m in re.findall(pat, clean, flags=re.IGNORECASE):
                val = m.strip()
                if val not in error_signals:
                    error_signals.append(val)

        # Development stage
        if primary == "Bug fixing" or error_signals:
            stage = "debugging"
        elif primary == "Architecture design" or "which stack" in low or "choose" in low:
            stage = "architecture"
        elif "migration" in low or "schema" in low:
            stage = "database_migration"
        elif any(k in low for k in ("auth", "login", "signup", "session", "password")):
            stage = "authentication"
        elif primary == "Testing":
            stage = "testing"
        elif primary == "Deployment":
            stage = "deployment"
        elif primary == "Security investigation":
            stage = "security"
        else:
            stage = "implementation"

        # Constraints extraction
        constraints: Dict[str, Any] = {
            "offline_only": any(k in low for k in ("offline", "local only", "no internet", "airgapped")),
            "hosting_environment": (
                "shared_hosting"
                if any(k in low for k in ("shared hosting", "cpanel", "low budget hosting", "apache php"))
                else "local_desktop"
                if any(k in low for k in ("desktop", "windows", "low ram", "3.8 gb", "4gb ram"))
                else "vps_container"
                if any(k in low for k in ("docker", "container", "kubernetes", "vps"))
                else "android_device"
                if any(k in low for k in ("android", "mobile app", "kotlin"))
                else "unspecified"
            ),
            "budget_sensitivity": "low_cost" if any(k in low for k in ("low budget", "cheap", "free tier", "shared hosting", "low ram")) else "standard",
            "low_ram": any(k in low for k in ("low ram", "low-memory", "low memory", "4gb", "3.8 gb")),
        }

        # Functional & Non-functional requirements
        func_reqs = [seg.strip() for seg in re.split(r"[.;\n]+", clean) if len(seg.strip()) >= 8][:6]
        nfr: List[str] = []
        if constraints["low_ram"]:
            nfr.append("Low memory footprint (< 150 MB desktop / minimal runtime overhead)")
        if constraints["hosting_environment"] == "shared_hosting":
            nfr.append("Compatible with constrained shared hosting without custom background daemons")
        if any(k in low for k in ("auth", "login", "password", "user", "admin", "payment", "student")):
            nfr.append("Strict input validation, parameterized queries, and secure credential handling")
        if any(k in low for k in ("responsive", "mobile", "website", "ui")):
            nfr.append("Responsive accessible UI layout with clear error feedback")
        if not nfr:
            nfr.append("Maintainable modular structure and reproducible automated verification")

        # Scope distinction: atomic vs complex_project
        multi_domain_markers = sum(
            1
            for kw in (
                "project", "website", "application", "portal", "system", "database", "auth",
                "frontend", "backend", "api", "dashboard", "deploy", "multiple", "migration",
            )
            if kw in low
        )
        single_fn_markers = any(k in low for k in ("write a function", "single function", "one function", "helper function", "fix typo"))
        is_complex = (
            primary in ("New project", "Architecture design", "Deployment")
            or multi_domain_markers >= 2
            or len(clean) > 180
        ) and not single_fn_markers
        scope_complexity = "complex_project" if is_complex else "atomic"
        direct_1_5b = (
            scope_complexity == "atomic"
            and primary in ("Bug fixing", "Feature development", "Refactoring", "Testing")
            and len(langs) >= 1
            and not constraints["hosting_environment"] == "shared_hosting"
        )

        # Missing info detection
        missing: List[str] = []
        if primary in ("New project", "Architecture design") and not langs and not fws:
            missing.append("Target tech stack not explicitly fixed (TechnologyDecisionEngine required).")
        if primary == "Bug fixing" and not error_signals:
            missing.append("Exact error message, traceback, or reproduction input not yet supplied.")
        if primary == "Deployment" and constraints["hosting_environment"] == "unspecified":
            missing.append("Target hosting environment or runtime limits not specified.")

        # Risk assessment
        if any(k in low for k in ("migration", "delete", "drop ", "auth", "login", "admin", "password", "signup", "payment", "production", "security", "http 500")):
            risk = "high"
        elif is_complex:
            risk = "medium"
        else:
            risk = "low"

        deliverables = ["Architecture Decision Record (ADR)"] if is_complex or primary == "Architecture design" else []
        if primary == "Bug fixing":
            deliverables.extend(["Confirmed root cause diagnosis", "Targeted minimal code fix", "Regression test verifying bug resolution"])
        elif is_complex:
            deliverables.extend(["12-stage implementation plan", "Modular source files", "Automated verification suite"])
        else:
            deliverables.extend(["Focused implementation unit", "Unit test assertions"])

        required_ver = ["Syntax & static security checks"]
        if primary == "Bug fixing":
            required_ver.append("Reproduce-before-fix & pass-after-fix regression execution")
        elif is_complex:
            required_ver.extend(["Unit tests", "Integration smoke verification", "Artifact & requirement checklist"])
        else:
            required_ver.append("Executed unit assertions")

        return EngineeringIntentResult(
            raw_prompt=clean,
            primary_category=primary,
            secondary_categories=secondary,
            scope_complexity=scope_complexity,
            direct_to_1_5b_allowed=direct_1_5b,
            user_objective=clean[:280],
            functional_requirements=func_reqs or [clean],
            non_functional_requirements=nfr,
            constraints=constraints,
            existing_technology=existing_tech,
            detected_languages=langs,
            detected_frameworks=fws,
            development_stage=stage,
            error_signals=error_signals,
            missing_information=missing,
            risk_level=risk,
            expected_deliverables=deliverables,
            required_verification=required_ver,
            decomposition_required=is_complex or primary in ("New project", "Feature development", "Bug fixing"),
        )
