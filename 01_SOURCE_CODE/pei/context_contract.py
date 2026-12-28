"""
DEVFORGE MCP-05 — Unified Engineering Context Contract

Structured engineering context carried across Intent Analysis, Technology Registry,
Knowledge Retrieval, System Architecture Audit, File/Project Implementation Prompts,
Debugging & Repair Loops, Independent Verification, and Post-Project Learning Reports.

Rule: Unknown technology versions remain explicitly "UNKNOWN" — never guessed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


UNKNOWN_VERSION = "UNKNOWN"


@dataclass(frozen=True)
class UnifiedEngineeringContext:
    """Authoritative structured engineering context passed across workflow boundaries."""

    task_id: str
    project_id: str
    isolation_scope: str  # UNIVERSAL | LANGUAGE_SCOPED | FRAMEWORK_SCOPED | DATABASE_SCOPED | PROJECT_ISOLATED | BUSINESS_DOMAIN_ISOLATED
    user_requirement: str
    intent_category: str = "feature_development"
    scope_complexity: str = "unknown"
    language: str = ""
    language_version: str = UNKNOWN_VERSION
    framework: str = ""
    framework_version: str = UNKNOWN_VERSION
    database: str = ""
    database_version: str = UNKNOWN_VERSION
    runtime_os_constraints: Dict[str, str] = field(default_factory=lambda: {"os": "Windows", "ram_profile": "4gb_strict"})
    technology_competence_level: Dict[str, int] = field(default_factory=dict)
    relevant_verified_knowledge: List[str] = field(default_factory=list)
    relevant_cautions_and_failures: List[str] = field(default_factory=list)
    architecture_constraints: List[str] = field(default_factory=list)
    acceptance_criteria: List[str] = field(default_factory=list)
    error_signals: List[str] = field(default_factory=list)
    debugging_context: str = ""
    execution_permission: str = "local_restricted"  # local_restricted | remote_kaggle | read_only
    safety_profile: str = "NOT_SANDBOXED_ALLOW_UNTRUSTED_FALSE"

    def normalized_versions(self) -> Dict[str, str]:
        versions: Dict[str, str] = {}
        if self.language and self.language_version and self.language_version != UNKNOWN_VERSION:
            versions[self.language] = self.language_version
        if self.framework and self.framework_version and self.framework_version != UNKNOWN_VERSION:
            versions[self.framework] = self.framework_version
        if self.database and self.database_version and self.database_version != UNKNOWN_VERSION:
            versions[self.database] = self.database_version
        return versions

    def render_prompt_header(self) -> str:
        """Render a concise deterministic header preserving structured stack/version bounds."""
        lang_disp = f"{self.language or 'Auto'} ({self.language_version})"
        fw_disp = f"{self.framework or 'Auto'} ({self.framework_version})" if self.framework else "None"
        db_disp = f"{self.database or 'Auto'} ({self.database_version})" if self.database else "None"
        comp_txt = ", ".join(f"{k}=L{v}" for k, v in sorted(self.technology_competence_level.items())) or "unrated"
        lines = [
            f"[UnifiedEngineeringContext task={self.task_id} project={self.project_id} scope={self.isolation_scope}]",
            f"Stack: Language={lang_disp} | Framework={fw_disp} | Database={db_disp}",
            f"Competence: {comp_txt} | Execution={self.execution_permission} | Safety={self.safety_profile}",
        ]
        if self.architecture_constraints:
            lines.append("Architecture Constraints: " + "; ".join(self.architecture_constraints[:4]))
        if self.acceptance_criteria:
            lines.append("Acceptance Criteria: " + "; ".join(self.acceptance_criteria[:4]))
        if self.error_signals:
            lines.append("Active Error Signals: " + "; ".join(self.error_signals[:4]))
        return "\n".join(lines)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
