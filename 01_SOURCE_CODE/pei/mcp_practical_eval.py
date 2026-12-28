"""
DEVFORGE MCP-04 / MCP-04-CV — Independent Practical Evaluation Engine (Levels 1-6)

Executes isolated synthetic practical evaluations inside temporary directories using
independently authored test oracles to test whether engineering knowledge works before
any technology or experience status is promoted to EVALUATED or VERIFIED.

CV-03 & CV-04 Security & Oracle Boundaries (Honest Disclosure):
  - Windows desktop host does NOT provide OS container/AppContainer kernel sandboxing;
    subprocess execution runs under `sandbox_isolation_level = "NOT_SANDBOXED"`.
  - Therefore, automatic execution of arbitrary/untrusted extracted code is DISABLED
    by default (`allow_untrusted_runtime=False`, requiring `trusted_fixture=True`).
  - Independent test oracles (`oracle_source != candidate_source`) must provide pre-eval
    `acceptance_criteria`, zero file overlap with candidate code, and matching pre/post
    SHA-256 oracle digests before runtime verification can pass.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ceicle.experience_memory import ExperienceMemoryStore

from .dataset_candidates import LanguageDatasetCandidateManager
from .db_compatibility import DatabaseDialectAdapter
from .verification_evaluator import EvidenceArtifact, UnresolvedDefect, VerificationEvaluator
from .win_sandbox import build_minimal_child_env, run_subprocess_with_win32_job


PRACTICAL_EVAL_LEVELS: Dict[int, str] = {
    1: "L1_RECOGNITION",
    2: "L2_UNDERSTANDING",
    3: "L3_GUIDED_IMPLEMENTATION",
    4: "L4_INDEPENDENT_IMPLEMENTATION",
    5: "L5_TRANSFER_EVALUATION",
    6: "L6_VERIFICATION",
}

COMPETENCE_LEVEL_DESCRIPTIONS: Dict[int, str] = {
    0: "L0: Unknown",
    1: "L1: Recognition demonstrated",
    2: "L2: Conceptual understanding demonstrated",
    3: "L3: Guided implementation demonstrated",
    4: "L4: Independent implementation demonstrated",
    5: "L5: Transfer demonstrated",
    6: "L6: Independent verification demonstrated",
}

SANDBOX_ISOLATION_LEVEL = "NOT_SANDBOXED"

_UNTRUSTED_SOURCES = frozenset({"", "untrusted", "untrusted_session", "extracted_session", "self_generated"})


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _stable_id(prefix: str, seed: str) -> str:
    return f"{prefix}_{hashlib.sha256(seed.encode('utf-8')).hexdigest()[:12]}"


def _compute_oracle_digest(tests: Dict[str, str]) -> str:
    canon = json.dumps(sorted((k.replace("\\", "/"), v) for k, v in tests.items()), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PracticalEvalTask:
    """Isolated synthetic evaluation task specification across Levels 1-6."""

    task_id: str
    title: str
    technology: str
    language: str
    level: int
    knowledge_id: str = ""
    session_id: str = ""
    category: str = ""
    applicable_scope: str = "UNIVERSAL"
    target_version: str = ""
    candidate_files: Dict[str, str] = field(default_factory=dict)
    verification_tests: Dict[str, str] = field(default_factory=dict)
    expected_concepts: List[str] = field(default_factory=list)
    pitfall_checks: List[str] = field(default_factory=list)
    requires_runtime: bool = True
    # CV-03 / CV-04 trust & independent oracle provenance
    trusted_fixture: bool = False
    oracle_id: str = ""
    oracle_source: str = "independent_curator"
    candidate_source: str = "candidate_generator"
    acceptance_criteria: List[str] = field(default_factory=list)
    expected_oracle_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PracticalEvalOutcome:
    """Structured result from an isolated practical evaluation run."""

    eval_id: str
    task_id: str
    knowledge_id: str
    session_id: str
    technology: str
    language: str
    level: int
    level_name: str
    passed: bool
    runtime_verified: bool
    runtime_status: str  # "VERIFIED_LOCAL" | "UNAVAILABLE_RUNTIME" | "FAILED_TESTS" | "SECURITY_REJECTED" | "STATIC_ONLY" | "BLOCKED_UNTRUSTED_NOT_SANDBOXED" | "ORACLE_NOT_INDEPENDENT" | "ORACLE_TAMPERED"
    security_passed: bool
    version_compatible: bool
    tests_run: int
    tests_passed: int
    tests_failed: int
    failure_reasons: List[str]
    evidence_artifacts: List[Dict[str, str]]
    stdout_summary: str
    verification_state: str
    evaluated_at: str
    sandbox_isolation_level: str = SANDBOX_ISOLATION_LEVEL
    oracle_independent: bool = False
    oracle_sha256: str = ""
    trusted_fixture: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class IndependentPracticalEvaluator:
    """Runs isolated synthetic verification checks using independent test oracles."""

    def __init__(
        self,
        memory_store: Optional[ExperienceMemoryStore] = None,
        *,
        subprocess_timeout_s: int = 20,
        allow_untrusted_runtime: bool = False,
    ) -> None:
        self.memory = memory_store
        self.subprocess_timeout_s = max(5, int(subprocess_timeout_s))
        # Disabled by default per CV-03 because Windows host lacks OS container sandboxing
        self.allow_untrusted_runtime = bool(allow_untrusted_runtime)
        self.verifier = VerificationEvaluator()

    @staticmethod
    def get_security_boundary_matrix() -> List[Dict[str, str]]:
        """Honest classification of CV-03 / MCP-05C controls under Windows host Python execution."""
        return [
            {
                "threat": "Untrusted code auto-execution from session captures",
                "classification": "BLOCKED",
                "control": "Default allow_untrusted_runtime=False + trusted_fixture=True gate blocks runtime execution",
            },
            {
                "threat": "Reading files outside eval dir / user home / production DB / models",
                "classification": "NOT_PROTECTED_AT_OS_LAYER",
                "control": "Path traversal in candidate relpaths blocked on write; OS read ACLs not isolated without AppContainer/VM (mitigated by fail-closed untrusted gate)",
            },
            {
                "threat": "Reading host environment secrets",
                "classification": "MITIGATED",
                "control": "Child env stripped to minimal OS variables (PATH, SYSTEMROOT, TEMP, TMP, PATHEXT) via build_minimal_child_env before spawn",
            },
            {
                "threat": "Outbound network access in child process",
                "classification": "DETECTED_STATIC_NOT_BLOCKED_AT_OS",
                "control": "Static AST scan flags socket/urllib/http/requests/httpx/ctypes imports; no host WFP/firewall rule restricts child sockets",
            },
            {
                "threat": "Subprocess / OS command spawning",
                "classification": "DETECTED_AND_CAPPED_OS_JOB_OBJECT",
                "control": "Static AST scan detects subprocess/importlib/os.system/ctypes/eval/exec; Win32 Job Object ActiveProcessLimit=2 blocks fork proliferation",
            },
            {
                "threat": "Symbolic-link, junction, and ../ path traversal in file maps",
                "classification": "BLOCKED",
                "control": "Path.resolve() + parent containment + symlink/reparse check rejects escaping or symlinked writes",
            },
            {
                "threat": "Infinite loops",
                "classification": "MITIGATED_OS_JOB_OBJECT",
                "control": "Timeout + Win32 TerminateJobObject + JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE kills entire child process tree",
            },
            {
                "threat": "Memory / UI / handle exhaustion",
                "classification": "MITIGATED_OS_JOB_OBJECT",
                "control": "Win32 Job Object 256 MB Process/JobMemoryLimit + JOB_OBJECT_UILIMIT_ALL enforced on child process",
            },
            {
                "threat": "File deletion outside sandbox",
                "classification": "DETECTED_STATIC_NOT_BLOCKED_AT_OS",
                "control": "Static AST flags shutil.rmtree/os.remove/os.unlink; host file ACLs identical to user account if trusted_fixture bypasses static scan",
            },
        ]

    @staticmethod
    def probe_runtime_capability(technology: str, language: str = "") -> Dict[str, Any]:
        """Non-destructively inspect whether target execution runtime exists locally."""
        key = f"{technology} {language}".strip().lower()
        if any(tok in key for tok in ("mysql", "mariadb")):
            mysql_probe = DatabaseDialectAdapter.probe_mysql_environment()
            return {
                "runtime": "mysql",
                "available": mysql_probe.integration_status == "MYSQL_INTEGRATION_VERIFIED",
                "reason": mysql_probe.blocker_reason or f"MySQL status={mysql_probe.integration_status}; unverified live integration",
                "version": "",
            }
        if any(tok in key for tok in ("postgres", "postgresql", "pg-boss", "drizzle", "better auth")):
            psql_path = shutil.which("psql")
            return {
                "runtime": "postgresql",
                "available": False,
                "reason": "PostgreSQL server runtime unavailable locally" if not psql_path else "psql binary present; local PG daemon verification not established",
                "version": "",
            }
        if any(tok in key for tok in ("kotlin", "android")):
            kotlinc = shutil.which("kotlinc")
            return {
                "runtime": "kotlin",
                "available": bool(kotlinc),
                "reason": "kotlinc compiler not available on host" if not kotlinc else f"kotlinc at {kotlinc}",
                "version": "",
            }
        if any(tok in key for tok in ("typescript", "nextjs", "next.js", "nestjs", "tailwind")):
            tsc = shutil.which("tsc")
            return {
                "runtime": "typescript",
                "available": False,
                "reason": "TypeScript tsc / full JS framework build runtime unavailable locally" if not tsc else f"tsc found at {tsc} (framework E2E unverified)",
                "version": "",
            }
        if "php" in key:
            php_bin = shutil.which("php")
            return {
                "runtime": "php",
                "available": bool(php_bin),
                "reason": f"php CLI at {php_bin}" if php_bin else "php CLI not found on host",
                "version": "",
            }
        if "sqlite" in key:
            return {
                "runtime": "sqlite",
                "available": True,
                "reason": f"Built-in Python sqlite3 {sqlite3.sqlite_version}",
                "version": sqlite3.sqlite_version,
            }
        if "python" in key or "fastapi" in key or "pytest" in key or not key:
            py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
            return {
                "runtime": "python",
                "available": True,
                "reason": f"Local Python interpreter {py_ver}",
                "version": py_ver,
            }
        return {
            "runtime": key,
            "available": False,
            "reason": f"No verified local execution runtime configured for {technology or language}",
            "version": "",
        }

    @staticmethod
    def _security_scan_files(files: Dict[str, str], default_language: str) -> List[str]:
        issues: List[str] = []
        risky_modules = frozenset({
            "socket", "urllib", "http", "requests", "httpx",
            "subprocess", "multiprocessing", "ctypes", "shutil", "winreg",
            "importlib", "pty", "fcntl", "mmap", "msvcrt",
        })
        risky_calls = frozenset({"eval", "exec", "compile", "__import__", "system", "popen", "remove", "unlink", "rmdir", "rmtree", "_getframe"})
        for relpath, content in files.items():
            norm_rel = relpath.replace("\\", "/")
            if norm_rel.startswith(("/", "~")) or ".." in Path(norm_rel).parts or (len(norm_rel) > 1 and norm_rel[1] == ":"):
                issues.append(f"{relpath}: unsafe path traversal or absolute path disallowed")
            if LanguageDatasetCandidateManager._has_secret_or_pii(content):
                issues.append(f"{relpath}: contains secret/credential/PII literal")
            lang = default_language
            if relpath.endswith(".py"):
                lang = "Python"
            elif relpath.endswith(".php"):
                lang = "PHP"
            elif relpath.endswith((".ts", ".tsx", ".js", ".jsx")):
                lang = "TypeScript"
            insecure = LanguageDatasetCandidateManager._is_insecure_code(content, lang)
            if insecure:
                issues.append(f"{relpath}: {insecure}")
            if "shell=True" in content:
                issues.append(f"{relpath}: subprocess shell=True disallowed")
            if relpath.endswith(".py"):
                try:
                    tree = ast.parse(content, filename=relpath)
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                top = alias.name.split(".")[0]
                                if top in risky_modules:
                                    issues.append(f"{relpath}: restricted host/network import '{alias.name}' detected")
                        elif isinstance(node, ast.ImportFrom) and node.module:
                            top = node.module.split(".")[0]
                            if top in risky_modules:
                                issues.append(f"{relpath}: restricted host/network import '{node.module}' detected")
                        elif isinstance(node, ast.Call):
                            if isinstance(node.func, ast.Name) and node.func.id in risky_calls:
                                issues.append(f"{relpath}: restricted dynamic/host call {node.func.id}() detected")
                            elif isinstance(node.func, ast.Attribute) and node.func.attr in risky_calls:
                                issues.append(f"{relpath}: restricted host attribute call .{node.func.attr}() detected")
                except SyntaxError as exc:
                    issues.append(f"{relpath}: Python SyntaxError: {exc}")
        return issues

    @staticmethod
    def _validate_independent_oracle(task: PracticalEvalTask) -> Tuple[bool, List[str], str]:
        """Verify CV-04 test-oracle independence prior to any runtime claim."""
        reasons: List[str] = []
        oracle_sha = _compute_oracle_digest(task.verification_tests) if task.verification_tests else ""
        o_src = (task.oracle_source or "").strip().lower()
        c_src = (task.candidate_source or "").strip().lower()
        if not o_src or o_src in _UNTRUSTED_SOURCES:
            reasons.append(f"Oracle source {task.oracle_source!r} is untrusted or missing")
        if o_src and c_src and o_src == c_src:
            reasons.append(f"Oracle source {task.oracle_source!r} matches candidate_source (not independent)")
        if not task.acceptance_criteria:
            reasons.append("Missing pre-registered independent acceptance_criteria")
        if task.expected_oracle_sha256 and oracle_sha and task.expected_oracle_sha256 != oracle_sha:
            reasons.append("Pre-registered expected_oracle_sha256 does not match supplied verification_tests")

        cand_paths = {p.replace("\\", "/").lstrip("./").lower() for p in task.candidate_files}
        test_paths = {p.replace("\\", "/").lstrip("./").lower() for p in task.verification_tests}
        overlap = cand_paths & test_paths
        if overlap:
            reasons.append(f"Candidate files overlap verification oracle paths: {sorted(overlap)}")

        if task.requires_runtime and not task.verification_tests:
            reasons.append("Missing independent verification_tests for runtime level")
        return (len(reasons) == 0), reasons, oracle_sha

    @staticmethod
    def _check_version_compatibility(target_version: str, runtime_probe: Dict[str, Any]) -> bool:
        if not target_version or not runtime_probe.get("version"):
            return True
        ver = str(target_version).strip()
        actual = str(runtime_probe["version"]).strip()
        if ver.startswith(">="):
            req_parts = [int(p) for p in ver[2:].split(".")[:2] if p.isdigit()]
            act_parts = [int(p) for p in actual.split(".")[:2] if p.isdigit()]
            if req_parts and act_parts:
                return tuple(act_parts) >= tuple(req_parts)
            return True
        req_prefix = ver.split("+")[0].strip()
        if req_prefix and actual.startswith(req_prefix):
            return True
        req_major = req_prefix.split(".")[0]
        act_major = actual.split(".")[0]
        return (not req_major.isdigit()) or (req_major == act_major)

    def _run_python_subprocess(self, workspace: Path, test_files: Sequence[Path]) -> Dict[str, Any]:
        """Run py_compile + independent test oracle inside a minimal-env Win32 Job Object child."""
        # Deliberately omit USERPROFILE/HOME/APPDATA to limit passive env discovery;
        # Win32 Job Object caps RAM & active process tree, but host file-read ACLs remain NOT_SANDBOXED.
        env = build_minimal_child_env(workspace)

        py_files = [str(p) for p in workspace.rglob("*.py")]
        for fpath in py_files:
            comp = run_subprocess_with_win32_job(
                [sys.executable, "-m", "py_compile", fpath],
                cwd=workspace,
                env=env,
                timeout_s=self.subprocess_timeout_s,
                memory_limit_mb=256,
                max_active_processes=2,
            )
            if comp.returncode != 0:
                return {
                    "ok": False,
                    "tests_run": 1,
                    "tests_passed": 0,
                    "tests_failed": 1,
                    "job_object_attached": comp.job_object_attached,
                    "summary": (comp.stderr or comp.stdout or "py_compile failed").strip(),
                }

        if not test_files:
            return {
                "ok": False,
                "tests_run": 0,
                "tests_passed": 0,
                "tests_failed": 1,
                "job_object_attached": False,
                "summary": "No independent verification test files supplied for runtime evaluation.",
            }

        tests_run = 0
        tests_passed = 0
        tests_failed = 0
        any_job_attached = False
        outputs: List[str] = []
        for tf in test_files:
            proc = run_subprocess_with_win32_job(
                [sys.executable, str(tf)],
                cwd=workspace,
                env=env,
                timeout_s=self.subprocess_timeout_s,
                memory_limit_mb=256,
                max_active_processes=2,
            )
            any_job_attached = any_job_attached or proc.job_object_attached
            tests_run += 1
            if proc.timed_out:
                tests_failed += 1
                outputs.append(f"[{tf.name}] TIMEOUT after {self.subprocess_timeout_s}s")
                continue
            if proc.returncode == 0:
                tests_passed += 1
            else:
                tests_failed += 1
            out = (proc.stdout + "\n" + proc.stderr).strip()
            if out:
                outputs.append(f"[{tf.name}] rc={proc.returncode}: {out[:300]}")
        return {
            "ok": tests_failed == 0 and tests_passed > 0,
            "tests_run": tests_run,
            "tests_passed": tests_passed,
            "tests_failed": tests_failed,
            "job_object_attached": any_job_attached,
            "summary": " | ".join(outputs) if outputs else f"Executed {tests_run} Python test script(s): {tests_passed} passed",
        }

    def evaluate(self, task: PracticalEvalTask) -> PracticalEvalOutcome:
        """Execute a complete Levels 1-6 practical evaluation with oracle & security gates."""
        level = max(1, min(6, int(task.level)))
        level_name = PRACTICAL_EVAL_LEVELS.get(level, "L1_RECOGNITION")
        eval_id = _stable_id("mcpeval", f"{task.task_id}|{task.knowledge_id}|L{level}|{_utc_now()}")
        runtime_probe = self.probe_runtime_capability(task.technology, task.language)

        failure_reasons: List[str] = []
        artifacts: List[Dict[str, str]] = []
        evidence_objs: List[EvidenceArtifact] = []
        defects: List[UnresolvedDefect] = []

        # 1. Static security & anti-pattern scan runs BEFORE execution
        security_issues = self._security_scan_files(task.candidate_files, task.language)
        security_passed = len(security_issues) == 0
        if not security_passed:
            failure_reasons.extend(security_issues)
            for idx, issue in enumerate(security_issues):
                defects.append(UnresolvedDefect(defect_id=f"sec_{idx}", severity="high", description=issue))

        # 2. Independent test-oracle verification (CV-04)
        oracle_ok, oracle_reasons, oracle_sha = self._validate_independent_oracle(task)
        if level >= 3 and task.requires_runtime and not oracle_ok:
            failure_reasons.extend(oracle_reasons)
            for idx, r in enumerate(oracle_reasons):
                defects.append(UnresolvedDefect(defect_id=f"oracle_{idx}", severity="high", description=r))

        # 3. Version compatibility check
        version_ok = self._check_version_compatibility(task.target_version, runtime_probe)
        if not version_ok:
            msg = (
                f"Version mismatch for {task.technology}: requested {task.target_version}, "
                f"host has {runtime_probe.get('version')}"
            )
            failure_reasons.append(msg)
            defects.append(UnresolvedDefect(defect_id="version_mismatch", severity="medium", description=msg))

        # 4. Level 1 & 2 conceptual/recognition checks
        combined_text = "\n".join(task.candidate_files.values()).lower()
        for idx, concept in enumerate(task.expected_concepts):
            if concept.strip().lower() not in combined_text:
                msg = f"Missing expected concept/pattern {concept!r} for {level_name}"
                failure_reasons.append(msg)
                defects.append(UnresolvedDefect(defect_id=f"concept_{idx}", severity="medium", description=msg))
        for idx, forbidden in enumerate(task.pitfall_checks):
            if forbidden.strip().lower() in combined_text:
                msg = f"Failed pitfall check: forbidden anti-pattern {forbidden!r} detected"
                failure_reasons.append(msg)
                defects.append(UnresolvedDefect(defect_id=f"pitfall_{idx}", severity="high", description=msg))

        # 5. Controlled runtime execution (Levels 3-6)
        tests_run = 0
        tests_passed = 0
        tests_failed = 0
        stdout_summary = ""
        runtime_verified = False
        runtime_status = "STATIC_ONLY"
        syntax_ok = security_passed and bool(task.candidate_files)
        is_rt_mode = level >= 3 and task.requires_runtime

        if not security_passed:
            runtime_status = "SECURITY_REJECTED"
            syntax_ok = False
        elif is_rt_mode:
            if not task.trusted_fixture and not self.allow_untrusted_runtime:
                runtime_status = "BLOCKED_UNTRUSTED_NOT_SANDBOXED"
                reason = (
                    "Automatic execution of untrusted candidate code is disabled (NOT_SANDBOXED on Windows host); "
                    "requires an explicitly trusted independent evaluation fixture."
                )
                failure_reasons.append(reason)
                defects.append(UnresolvedDefect(defect_id="not_sandboxed", severity="high", description=reason))
                stdout_summary = reason
            elif not oracle_ok:
                runtime_status = "ORACLE_NOT_INDEPENDENT"
                stdout_summary = "; ".join(oracle_reasons)
            elif not runtime_probe.get("available", False):
                runtime_status = "UNAVAILABLE_RUNTIME"
                reason = str(runtime_probe.get("reason") or "Runtime unavailable")
                failure_reasons.append(reason)
                defects.append(UnresolvedDefect(defect_id="runtime_unavail", severity="medium", description=reason))
                stdout_summary = reason
            elif runtime_probe.get("runtime") in ("python", "sqlite"):
                with tempfile.TemporaryDirectory(prefix="devforge_mcp04_eval_") as tmpdir:
                    ws = Path(tmpdir).resolve()
                    for relpath, code in task.candidate_files.items():
                        dest = (ws / relpath).resolve()
                        if ws not in dest.parents:
                            failure_reasons.append(f"Unsafe candidate path escaped temp workspace: {relpath}")
                            continue
                        if dest.exists() and dest.is_symlink():
                            failure_reasons.append(f"Symlink candidate path disallowed: {relpath}")
                            continue
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        raw_bytes = code.encode("utf-8")
                        dest.write_bytes(raw_bytes)
                        digest = hashlib.sha256(raw_bytes).hexdigest()
                        artifacts.append({"relpath": relpath, "sha256": digest, "kind": "candidate_file"})
                        evidence_objs.append(
                            EvidenceArtifact(check_name=f"candidate:{relpath}", passed=True, details=f"sha256:{digest[:16]}")
                        )

                    test_paths: List[Tuple[Path, str]] = []
                    for relpath, tcode in task.verification_tests.items():
                        tdest = (ws / relpath).resolve()
                        if ws not in tdest.parents:
                            failure_reasons.append(f"Unsafe test path escaped temp workspace: {relpath}")
                            continue
                        tdest.parent.mkdir(parents=True, exist_ok=True)
                        t_bytes = tcode.encode("utf-8")
                        tdest.write_bytes(t_bytes)
                        tdigest = hashlib.sha256(t_bytes).hexdigest()
                        artifacts.append({"relpath": relpath, "sha256": tdigest, "kind": "independent_oracle_test"})
                        test_paths.append((tdest, tdigest))

                    sub_res = self._run_python_subprocess(ws, [p for p, _ in test_paths])
                    tests_run = int(sub_res["tests_run"])
                    tests_passed = int(sub_res["tests_passed"])
                    tests_failed = int(sub_res["tests_failed"])
                    stdout_summary = str(sub_res["summary"])
                    job_tag = "win32_job=ACTIVE" if sub_res.get("job_object_attached") else "win32_job=UNATTACHED"

                    # Post-execution oracle tamper verification
                    tampered = False
                    for tdest, pre_digest in test_paths:
                        post_digest = hashlib.sha256(tdest.read_bytes()).hexdigest() if tdest.exists() else ""
                        if post_digest != pre_digest:
                            tampered = True
                            failure_reasons.append(f"Oracle test tampered during execution: {tdest.name}")
                    if tampered:
                        runtime_status = "ORACLE_TAMPERED"
                        defects.append(UnresolvedDefect(defect_id="oracle_tamper", severity="critical", description="Test oracle modified during execution"))
                    elif sub_res["ok"]:
                        runtime_verified = True
                        runtime_status = "VERIFIED_LOCAL"
                        evidence_objs.append(
                            EvidenceArtifact(
                                check_name="independent_oracle_subprocess",
                                passed=True,
                                details=f"oracle={oracle_sha[:12]} | {job_tag} | {stdout_summary[:160]}",
                            )
                        )
                    else:
                        runtime_status = "FAILED_TESTS"
                        failure_reasons.append(stdout_summary)
                        defects.append(UnresolvedDefect(defect_id="subproc_fail", severity="high", description=stdout_summary[:240]))
            else:
                runtime_status = "STATIC_ONLY"
                failure_reasons.append(
                    f"Full local integration harness for {task.technology} ({runtime_probe.get('runtime')}) is not verified."
                )
                defects.append(UnresolvedDefect(defect_id="harness_unverified", severity="medium", description=failure_reasons[-1]))
        else:
            for relpath, code in task.candidate_files.items():
                digest = hashlib.sha256(code.encode("utf-8")).hexdigest()
                artifacts.append({"relpath": relpath, "sha256": digest, "kind": "static_sample"})
                evidence_objs.append(EvidenceArtifact(check_name=f"static:{relpath}", passed=True, details=f"sha256:{digest[:16]}"))
            tests_run = 1
            if not failure_reasons:
                tests_passed = 1
                runtime_status = "STATIC_ONLY"
                stdout_summary = f"{level_name} static checks passed"
            else:
                tests_failed = 1
                runtime_status = "FAILED_TESTS"
                stdout_summary = "; ".join(failure_reasons)

        # 6. Independent verification verdict via VerificationEvaluator
        unit_ok = runtime_verified if is_rt_mode else (len(failure_reasons) == 0)
        assessment = self.verifier.evaluate(
            code_generated=bool(task.candidate_files),
            files_written=bool(artifacts),
            syntax_passed=syntax_ok,
            security_passed=security_passed,
            integrated=(not is_rt_mode or runtime_verified),
            unit_tests_passed=unit_ok,
            integration_or_regression_passed=(runtime_verified if is_rt_mode else (len(failure_reasons) == 0)),
            requirements_checked=(len(failure_reasons) == 0 and version_ok and (not is_rt_mode or oracle_ok)),
            evidence_notes=evidence_objs,
            defects=defects,
        )
        passed = (
            len(failure_reasons) == 0
            and security_passed
            and version_ok
            and (not is_rt_mode or (oracle_ok and runtime_verified and tests_failed == 0 and tests_passed > 0))
            and assessment.ready_for_learning_promotion
        )

        outcome = PracticalEvalOutcome(
            eval_id=eval_id,
            task_id=task.task_id,
            knowledge_id=task.knowledge_id,
            session_id=task.session_id,
            technology=task.technology,
            language=task.language,
            level=level,
            level_name=level_name,
            passed=passed,
            runtime_verified=runtime_verified,
            runtime_status=runtime_status,
            security_passed=security_passed,
            version_compatible=version_ok,
            tests_run=tests_run,
            tests_passed=tests_passed,
            tests_failed=tests_failed,
            failure_reasons=failure_reasons,
            evidence_artifacts=artifacts,
            stdout_summary=stdout_summary,
            verification_state=assessment.highest_state_reached,
            evaluated_at=_utc_now(),
            sandbox_isolation_level=SANDBOX_ISOLATION_LEVEL,
            oracle_independent=(oracle_ok if is_rt_mode else True),
            oracle_sha256=oracle_sha,
            trusted_fixture=bool(task.trusted_fixture),
        )
        self._persist_outcome(outcome)
        return outcome

    def _persist_outcome(self, outcome: PracticalEvalOutcome) -> None:
        if self.memory is None or getattr(self.memory, "read_only", False):
            return
        if not self.memory.has_table("mcp_practical_evaluations"):
            return
        with self.memory.lock, self.memory.connection:
            self.memory.connection.execute(
                """
                INSERT OR REPLACE INTO mcp_practical_evaluations (
                    eval_id, task_id, knowledge_id, session_id, technology, language,
                    level, level_name, passed, runtime_verified, runtime_status,
                    security_passed, version_compatible, tests_run, tests_passed,
                    tests_failed, failure_reasons_json, evidence_artifacts_json,
                    stdout_summary, verification_state, evaluated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    outcome.eval_id,
                    outcome.task_id,
                    outcome.knowledge_id,
                    outcome.session_id,
                    outcome.technology,
                    outcome.language,
                    outcome.level,
                    outcome.level_name,
                    1 if outcome.passed else 0,
                    1 if outcome.runtime_verified else 0,
                    outcome.runtime_status,
                    1 if outcome.security_passed else 0,
                    1 if outcome.version_compatible else 0,
                    outcome.tests_run,
                    outcome.tests_passed,
                    outcome.tests_failed,
                    json.dumps(outcome.failure_reasons),
                    json.dumps(outcome.evidence_artifacts),
                    outcome.stdout_summary[:1000],
                    outcome.verification_state,
                    outcome.evaluated_at,
                ),
            )
