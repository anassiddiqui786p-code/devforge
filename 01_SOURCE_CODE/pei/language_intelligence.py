"""
DEVFORGE PEI-LR-02 — Multi-Language & Stack Intelligence Engine

Safe, lazy-loaded static analysis supporting:
  Python, JavaScript, TypeScript, Java, Kotlin, PHP, HTML,
  SQL (SQLite / MySQL / PostgreSQL dialects), and Config (JSON / YAML / TOML).

Never executes parsed code; keeps startup overhead zero via lazy stdlib imports.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

from ceicle.experience_memory import ExperienceMemoryStore

try:
    from .historical_ingestion import HistoricalRedactor
except ImportError:
    from redactor import EventRedactor as _EventRedactor

    class HistoricalRedactor:  # type: ignore[no-redef]
        @classmethod
        def sanitize(cls, text: str) -> str:
            scrubbed, _ = _EventRedactor.redact_text(text or "")
            return scrubbed


@dataclass
class LanguageArtifactIntelligence:
    relpath: str
    language: str
    sql_dialect: Optional[str]
    frameworks: List[str]
    functions: List[str]
    classes: List[str]
    imports: List[str]
    db_patterns: List[str]
    auth_security_patterns: List[str]
    error_patterns: List[str]
    test_patterns: List[str]
    antipatterns: List[str]
    config_dependencies: List[str]
    syntax_valid: Optional[bool]
    scope_classification: str  # "universal" | "language_specific" | "framework_specific" | "database_specific" | "config"
    quality_classification: str  # Good | Acceptable | Defective | Project-specific

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MultiLanguageIntelligenceEngine:
    """Syntax-aware static parser & stack intelligence classifier."""

    EXT_TO_LANGUAGE: Dict[str, str] = {
        ".py": "Python",
        ".js": "JavaScript",
        ".mjs": "JavaScript",
        ".cjs": "JavaScript",
        ".jsx": "JavaScript",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".java": "Java",
        ".kt": "Kotlin",
        ".kts": "Kotlin",
        ".php": "PHP",
        ".html": "HTML",
        ".htm": "HTML",
        ".sql": "SQL",
        ".json": "JSON",
        ".yaml": "YAML",
        ".yml": "YAML",
        ".toml": "TOML",
    }

    @staticmethod
    def detect_language(path: Path) -> str:
        return MultiLanguageIntelligenceEngine.EXT_TO_LANGUAGE.get(path.suffix.lower(), "Unknown")

    def parse_source(self, *, relpath: str, text: str, language: Optional[str] = None) -> LanguageArtifactIntelligence:
        p = Path(relpath)
        lang = language or self.detect_language(p)
        safe = HistoricalRedactor.sanitize(text)

        if lang == "Python":
            return self._parse_python(relpath, safe)
        if lang in ("JavaScript", "TypeScript"):
            return self._parse_js_ts(relpath, lang, safe)
        if lang == "Java":
            return self._parse_java(relpath, safe)
        if lang == "Kotlin":
            return self._parse_kotlin(relpath, safe)
        if lang == "PHP":
            return self._parse_php(relpath, safe)
        if lang == "HTML":
            return self._parse_html(relpath, safe)
        if lang == "SQL":
            return self._parse_sql(relpath, safe)
        if lang in ("JSON", "YAML", "TOML"):
            return self._parse_config(relpath, lang, safe)

        return LanguageArtifactIntelligence(
            relpath=relpath,
            language=lang,
            sql_dialect=None,
            frameworks=[],
            functions=[],
            classes=[],
            imports=[],
            db_patterns=[],
            auth_security_patterns=[],
            error_patterns=[],
            test_patterns=[],
            antipatterns=[],
            config_dependencies=[],
            syntax_valid=None,
            scope_classification="language_specific",
            quality_classification="Project-specific",
        )

    def _parse_python(self, relpath: str, text: str) -> LanguageArtifactIntelligence:
        import ast

        funcs: List[str] = []
        classes: List[str] = []
        imports: List[str] = []
        tests: List[str] = []
        fws: List[str] = []
        db_pats: List[str] = []
        auth_pats: List[str] = []
        err_pats: List[str] = []
        antis: List[str] = []

        try:
            tree = ast.parse(text)
            syntax_ok = True
        except SyntaxError:
            tree = None
            syntax_ok = False

        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    funcs.append(node.name)
                    if node.name.startswith("test_"):
                        tests.append(node.name)
                elif isinstance(node, ast.ClassDef):
                    classes.append(node.name)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    if node.module:
                        imports.append(node.module)
                elif isinstance(node, ast.ExceptHandler) and node.type is None:
                    antis.append("bare_except")
                elif isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                        antis.append(f"unsafe_{node.func.id}")

        low = text.lower()
        for tok, fw in (("fastapi", "FastAPI"), ("sqlalchemy", "SQLAlchemy"), ("flask", "Flask"), ("django", "Django"), ("pytest", "pytest"), ("pydantic", "Pydantic")):
            if tok in low or any(tok in imp.lower() for imp in imports):
                fws.append(fw)
        if "sqlite3" in low or "sqlalchemy" in low or "cursor.execute" in low:
            db_pats.append("sqlite_or_orm")
        if re.search(r"execute\s*\(\s*f['\"]", text):
            antis.append("fstring_sql_injection_risk")
        if any(k in low for k in ("password_hash", "bcrypt", "pbkdf2", "hmac", "oauth2", "jwt")):
            auth_pats.append("password_or_token_auth")
        if "httpexception" in low or "raise " in low or "try:" in low:
            err_pats.append("explicit_exception_handling")

        qual = "Defective" if antis else ("Good" if (syntax_ok and (fws or auth_pats or tests)) else "Acceptable")
        return LanguageArtifactIntelligence(
            relpath=relpath,
            language="Python",
            sql_dialect=None,
            frameworks=sorted(set(fws)),
            functions=funcs[:30],
            classes=classes[:20],
            imports=sorted(set(imports))[:30],
            db_patterns=db_pats,
            auth_security_patterns=auth_pats,
            error_patterns=err_pats,
            test_patterns=tests[:20],
            antipatterns=sorted(set(antis)),
            config_dependencies=[],
            syntax_valid=syntax_ok,
            scope_classification="framework_specific" if fws else "language_specific",
            quality_classification=qual,
        )

    def _parse_js_ts(self, relpath: str, lang: str, text: str) -> LanguageArtifactIntelligence:
        imports = re.findall(r"(?:import\s+.*?from\s+['\"]([^'\"]+)['\"]|require\s*\(\s*['\"]([^'\"]+)['\"]\s*\))", text)
        imp_list = sorted({a or b for a, b in imports if (a or b)})
        funcs = re.findall(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", text)
        funcs += re.findall(r"\b(?:const|let)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_][A-Za-z0-9_]*)\s*=>", text)
        classes = re.findall(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)", text)
        if lang == "TypeScript":
            classes += re.findall(r"\b(?:interface|type)\s+([A-Za-z_][A-Za-z0-9_]*)", text)

        low = text.lower()
        fws: List[str] = []
        for tok, fw in (("react", "React"), ("express", "Express"), ("next", "Next.js"), ("nestjs", "NestJS"), ("vite", "Vite"), ("vitest", "Vitest"), ("jest", "Jest")):
            if tok in low or any(tok in i.lower() for i in imp_list):
                fws.append(fw)
        if lang == "TypeScript":
            fws.append("TypeScript")
        if any(i in ("fs", "http", "path", "express") for i in imp_list) or "module.exports" in text:
            if "Node.js" not in fws:
                fws.append("Node.js")

        db_pats = ["orm_or_sql_client"] if any(k in low for k in ("pg", "mysql", "prisma", "drizzle", "sqlite", "knex")) else []
        auth_pats = ["jwt_or_session"] if any(k in low for k in ("jwt", "bearer", "bcrypt", "csrf", "session")) else []
        err_pats = ["try_catch_or_middleware"] if ("try {" in low or "catch (" in low or "next(err)" in low) else []
        tests = re.findall(r"\b(?:it|test|describe)\s*\(\s*['\"]([^'\"]+)['\"]", text)[:20]
        antis: List[str] = []
        if "eval(" in low:
            antis.append("unsafe_eval")
        if ".innerhtml =" in low or ".innerhtml=" in low:
            antis.append("innerhtml_xss_risk")

        qual = "Defective" if antis else ("Good" if (fws and err_pats) else "Acceptable")
        return LanguageArtifactIntelligence(
            relpath=relpath,
            language=lang,
            sql_dialect=None,
            frameworks=sorted(set(fws)),
            functions=list(dict.fromkeys(funcs))[:30],
            classes=list(dict.fromkeys(classes))[:20],
            imports=imp_list[:30],
            db_patterns=db_pats,
            auth_security_patterns=auth_pats,
            error_patterns=err_pats,
            test_patterns=tests,
            antipatterns=antis,
            config_dependencies=[],
            syntax_valid=None,
            scope_classification="framework_specific" if fws else "language_specific",
            quality_classification=qual,
        )

    def _parse_java(self, relpath: str, text: str) -> LanguageArtifactIntelligence:
        imports = re.findall(r"(?m)^\s*import\s+([A-Za-z0-9_.*]+)\s*;", text)
        classes = re.findall(r"\b(?:class|interface|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", text)
        funcs = re.findall(r"(?:public|private|protected)\s+(?:static\s+)?[A-Za-z0-9_<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", text)
        low = text.lower()
        fws = ["Spring Boot"] if ("springframework" in low or "@restcontroller" in low or "@springbootapplication" in low) else []
        db_pats = []
        if "jparepository" in low or "@entity" in low or "preparedstatement" in low:
            db_pats.append("jpa_or_prepared_statement")
        antis = []
        if re.search(r"createStatement\s*\(\)|executeQuery\s*\([^)]*\+", text):
            antis.append("jdbc_string_concat_sqli")
        auth_pats = ["spring_security_or_bcrypt"] if any(k in low for k in ("@preauthorize", "bcrypt", "securityfilterchain", "userdetails")) else []
        err_pats = ["exception_handler"] if ("@exceptionhandler" in low or "try {" in low) else []
        tests = ["JUnit"] if ("@test" in low or "org.junit" in low) else []
        qual = "Defective" if antis else ("Good" if (fws or auth_pats or db_pats) else "Acceptable")
        return LanguageArtifactIntelligence(
            relpath=relpath,
            language="Java",
            sql_dialect=None,
            frameworks=fws,
            functions=list(dict.fromkeys(funcs))[:30],
            classes=list(dict.fromkeys(classes))[:20],
            imports=imports[:30],
            db_patterns=db_pats,
            auth_security_patterns=auth_pats,
            error_patterns=err_pats,
            test_patterns=tests,
            antipatterns=antis,
            config_dependencies=[],
            syntax_valid=None,
            scope_classification="framework_specific" if fws else "language_specific",
            quality_classification=qual,
        )

    def _parse_kotlin(self, relpath: str, text: str) -> LanguageArtifactIntelligence:
        imports = re.findall(r"(?m)^\s*import\s+([A-Za-z0-9_.*]+)", text)
        classes = re.findall(r"\b(?:data\s+)?(?:class|object|interface)\s+([A-Za-z_][A-Za-z0-9_]*)", text)
        funcs = re.findall(r"(?:suspend\s+)?fun\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", text)
        low = text.lower()
        fws: List[str] = []
        if any(k in low for k in ("androidx.", "viewmodel", "composable", "android.app")):
            fws.append("Android")
        if "ktor" in low:
            fws.append("Ktor")
        if "kotlinx.coroutines" in low or "suspend fun" in low:
            fws.append("Coroutines")
        db_pats = ["room_or_sqlite"] if any(k in low for k in ("@dao", "@entity", "roomdatabase", "sqliteopenhelper")) else []
        auth_pats = ["encrypted_prefs_or_biometric"] if any(k in low for k in ("encryptedsharedpreferences", "keystore", "biometric")) else []
        err_pats = ["result_or_try_catch"] if ("runCatching" in text or "try {" in text) else []
        tests = ["@Test"] if ("@test" in low or "org.junit" in low or "kotlin.test" in low) else []
        return LanguageArtifactIntelligence(
            relpath=relpath,
            language="Kotlin",
            sql_dialect=None,
            frameworks=fws,
            functions=list(dict.fromkeys(funcs))[:30],
            classes=list(dict.fromkeys(classes))[:20],
            imports=imports[:30],
            db_patterns=db_pats,
            auth_security_patterns=auth_pats,
            error_patterns=err_pats,
            test_patterns=tests,
            antipatterns=[],
            config_dependencies=[],
            syntax_valid=None,
            scope_classification="framework_specific" if fws else "language_specific",
            quality_classification="Good" if (fws or err_pats) else "Acceptable",
        )

    def _parse_php(self, relpath: str, text: str) -> LanguageArtifactIntelligence:
        funcs = re.findall(r"(?m)^\s*(?:public|private|protected)?\s*function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", text)
        classes = re.findall(r"(?m)^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)", text)
        incs = re.findall(r"(?:require|include)(?:_once)?\s*\(?\s*['\"]([^'\"]+)['\"]", text)
        low = text.lower()
        antis: List[str] = []
        if re.search(r"->query\s*\([^)]*\$|mysqli_query\s*\([^)]*\$", text):
            antis.append("php_raw_sql_concat")
        if re.search(r"echo\s+\$_(?:get|post|request)", low):
            antis.append("php_unescaped_xss")
        auth_pats = []
        if "password_verify" in low or "password_hash" in low:
            auth_pats.append("password_hash")
        if "hash_equals" in low and "csrf" in low:
            auth_pats.append("csrf_hash_equals")
        if "session_regenerate_id" in low:
            auth_pats.append("session_regenerate_id")
        db_pats = ["pdo_prepared"] if ("->prepare(" in low or "pdo" in low) else []
        return LanguageArtifactIntelligence(
            relpath=relpath,
            language="PHP",
            sql_dialect=None,
            frameworks=["PHP"],
            functions=funcs[:30],
            classes=classes[:20],
            imports=incs[:20],
            db_patterns=db_pats,
            auth_security_patterns=auth_pats,
            error_patterns=["try_catch"] if "catch (" in low else [],
            test_patterns=[],
            antipatterns=antis,
            config_dependencies=[],
            syntax_valid=None,
            scope_classification="language_specific",
            quality_classification="Defective" if antis else ("Good" if (db_pats and auth_pats) else "Acceptable"),
        )

    def _parse_html(self, relpath: str, text: str) -> LanguageArtifactIntelligence:
        low = text.lower()
        antis = ["inline_script_event_handler"] if re.search(r"\bon(?:click|load|error)\s*=", low) else []
        fws = ["HTML5"]
        has_csrf = "csrf_token" in low
        return LanguageArtifactIntelligence(
            relpath=relpath,
            language="HTML",
            sql_dialect=None,
            frameworks=fws,
            functions=[],
            classes=[],
            imports=re.findall(r"(?:href|src)=['\"]([^'\"]+)['\"]", text)[:20],
            db_patterns=[],
            auth_security_patterns=["csrf_form_field"] if has_csrf else [],
            error_patterns=[],
            test_patterns=[],
            antipatterns=antis,
            config_dependencies=[],
            syntax_valid=("<html" in low or "<div" in low or "<form" in low),
            scope_classification="language_specific",
            quality_classification="Good" if ("<!doctype" in low and not antis) else "Acceptable",
        )

    def _parse_sql(self, relpath: str, text: str) -> LanguageArtifactIntelligence:
        low = text.lower()
        if "autoincrement" in low or "using fts5" in low or "pragma " in low:
            dialect = "SQLite"
        elif "serial" in low or "jsonb" in low or "returning " in low:
            dialect = "PostgreSQL"
        elif "auto_increment" in low or "engine=innodb" in low or "utf8mb4" in low or "information_schema.columns" in low:
            dialect = "MySQL"
        else:
            dialect = "ANSI_SQL"

        tables = sorted(set(re.findall(r"(?i)\b(?:CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?|ALTER\s+TABLE)\s+`?([A-Za-z_][A-Za-z0-9_]*)`?", text)))
        antis = ["destructive_drop_table"] if re.search(r"(?i)\bdrop\s+table\b", text) else []
        db_pats = [dialect.lower()]
        if "foreign key" in low:
            db_pats.append("foreign_keys")
        if "if not exists" in low:
            db_pats.append("idempotent_ddl")
        return LanguageArtifactIntelligence(
            relpath=relpath,
            language="SQL",
            sql_dialect=dialect,
            frameworks=[dialect],
            functions=[],
            classes=tables,
            imports=[],
            db_patterns=db_pats,
            auth_security_patterns=[],
            error_patterns=[],
            test_patterns=[],
            antipatterns=antis,
            config_dependencies=[],
            syntax_valid=len(tables) > 0 or "select " in low or "insert " in low or "update " in low,
            scope_classification="database_specific",
            quality_classification="Defective" if antis else ("Good" if "idempotent_ddl" in db_pats else "Acceptable"),
        )

    def _parse_config(self, relpath: str, lang: str, text: str) -> LanguageArtifactIntelligence:
        deps: List[str] = []
        fws: List[str] = []
        syntax_ok: Optional[bool] = None
        if lang == "JSON":
            import json
            try:
                obj = json.loads(text)
                syntax_ok = True
                if isinstance(obj, dict):
                    for k in ("dependencies", "devDependencies"):
                        if isinstance(obj.get(k), dict):
                            deps.extend(list(obj[k].keys()))
            except Exception:
                syntax_ok = False
        elif lang == "TOML":
            import tomllib
            try:
                obj = tomllib.loads(text)
                syntax_ok = True
                proj = obj.get("project", {}) if isinstance(obj, dict) else {}
                if isinstance(proj.get("dependencies"), list):
                    deps.extend(str(d).split(">=")[0].split("==")[0].strip() for d in proj["dependencies"])
            except Exception:
                syntax_ok = False
        elif lang == "YAML":
            try:
                import yaml
                obj = yaml.safe_load(text)
                syntax_ok = obj is not None or text.strip() == ""
            except Exception:
                syntax_ok = False

        low_deps = " ".join(deps).lower() + " " + text.lower()
        for tok, fw in (("fastapi", "FastAPI"), ("sqlalchemy", "SQLAlchemy"), ("react", "React"), ("spring", "Spring Boot"), ("pytest", "pytest")):
            if tok in low_deps:
                fws.append(fw)
        return LanguageArtifactIntelligence(
            relpath=relpath,
            language=lang,
            sql_dialect=None,
            frameworks=sorted(set(fws)),
            functions=[],
            classes=[],
            imports=[],
            db_patterns=[],
            auth_security_patterns=[],
            error_patterns=[],
            test_patterns=[],
            antipatterns=[],
            config_dependencies=sorted(set(deps))[:30],
            syntax_valid=syntax_ok,
            scope_classification="config",
            quality_classification="Good" if syntax_ok else "Defective",
        )

    @staticmethod
    def classify_project_architecture(artifacts: List[LanguageArtifactIntelligence]) -> str:
        langs = {a.language for a in artifacts}
        fws = {fw for a in artifacts for fw in a.frameworks}
        has_api = any(fw in fws for fw in ("FastAPI", "Flask", "Django", "Express", "Spring Boot", "NestJS"))
        has_fe = any(fw in fws for fw in ("React", "Next.js", "HTML5")) or "TypeScript" in langs or "JavaScript" in langs
        if "Kotlin" in langs and "Android" in fws:
            return "mobile_android_app"
        if has_api and ("React" in fws or "TypeScript" in langs):
            return "frontend_backend_separated"
        if has_api:
            return "layered_api"
        if "PHP" in langs and "SQL" in langs:
            return "web_monolith"
        if len(artifacts) >= 6:
            return "multi_module_monolith"
        return "library_or_script"

    def store_language_knowledge(
        self,
        memory_store: ExperienceMemoryStore,
        *,
        project_id: str,
        artifact: LanguageArtifactIntelligence,
        evidence_type: str = "",
        verification_details: str = "",
    ) -> str:
        """Store language/framework pattern into PEI memory WITHOUT unsupported VERIFIED promotion."""
        eid = f"exp_lang_{project_id}_{abs(hash(artifact.relpath)) % 1000000:06d}"
        fw = artifact.frameworks[0] if artifact.frameworks else (artifact.sql_dialect or "")
        if artifact.antipatterns:
            kcat = "failed_approach"
            is_fail = True
            summary = f"AVOID antipatterns {artifact.antipatterns} observed in {artifact.relpath}"
        else:
            kcat = "framework_knowledge" if fw else "programming_knowledge"
            is_fail = False
            summary = (
                f"{artifact.language} ({fw or 'stdlib'}) module {artifact.relpath}: "
                f"funcs={len(artifact.functions)}, classes={len(artifact.classes)}, db={artifact.db_patterns}, auth={artifact.auth_security_patterns}"
            )
        rec = memory_store.upsert_experience(
            experience_id=eid,
            root_task_id=f"lang_{project_id}",
            experience_type="language_intelligence",
            title=f"{artifact.language}{('/' + fw) if fw else ''} pattern: {artifact.relpath}",
            problem_description=f"Extracted {artifact.language} ({artifact.scope_classification}) intelligence from {artifact.relpath}",
            solution_summary=summary[:280],
            language=artifact.language if artifact.scope_classification != "universal" else "",
            framework=fw,
            knowledge_category=kcat,
            prerequisites=[x for x in (artifact.language, fw) if x],
            knowledge_content=summary,
            version_context=artifact.sql_dialect or fw or artifact.language,
            verification_status="AUDITED" if artifact.syntax_valid else "OBSERVED",
            is_failed_approach=is_fail,
            source_type="multi_language_parser",
            source_reference=f"{project_id}:{artifact.relpath}",
            project_id=project_id,
            tags=[project_id, artifact.language.lower(), *(f.lower().replace(" ", "_") for f in artifact.frameworks)],
        )
        if evidence_type and verification_details and not is_fail:
            memory_store.verify_experience(
                rec.experience_id,
                evidence_type=evidence_type,
                artifact_reference=f"{project_id}:{artifact.relpath}",
                verification_details=verification_details,
                quality_score=0.88,
            )
        return rec.experience_id
