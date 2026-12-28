"""
DEVFORGE PEI-01A — Module H: Engineering Verification & Self-Evaluation

Strictly differentiates:
  Generated -> Implemented -> Integrated -> Tested -> Verified -> Accepted

Refuses to claim Verified or Accepted from build success or an HTTP 200 alone
when functional, security, integration, or business-requirement checks are missing.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


VERIFICATION_STATES = (
    "Generated",
    "Implemented",
    "Integrated",
    "Tested",
    "Verified",
    "Accepted",
)


@dataclass(frozen=True)
class EvidenceArtifact:
    check_name: str  # e.g. "syntax", "security", "unit_tests", "integration", "e2e", "regression", "human_acceptance"
    passed: bool
    details: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class UnresolvedDefect:
    defect_id: str
    severity: str  # "critical" | "high" | "medium" | "low"
    description: str
    blocking_acceptance: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class VerificationAssessment:
    highest_state_reached: str
    evidence_records: List[EvidenceArtifact]
    unresolved_defects: List[UnresolvedDefect]
    checks_summary: Dict[str, bool]
    honest_verdict_summary: str
    ready_for_learning_promotion: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "highest_state_reached": self.highest_state_reached,
            "evidence_records": [e.to_dict() for e in self.evidence_records],
            "unresolved_defects": [d.to_dict() for d in self.unresolved_defects],
            "checks_summary": dict(self.checks_summary),
            "honest_verdict_summary": self.honest_verdict_summary,
            "ready_for_learning_promotion": self.ready_for_learning_promotion,
        }


class VerificationEvaluator:
    """Evidence-driven self-evaluation classifier preventing optimistic false passes."""

    def evaluate(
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
        evidence = list(evidence_notes or [])
        unresolved = list(defects or [])
        has_blocking_defect = any(d.blocking_acceptance for d in unresolved)

        if not evidence:
            evidence.extend([
                EvidenceArtifact("generation", code_generated, "Source artifact synthesized"),
                EvidenceArtifact("implementation_files", files_written, "Written/applied to target workspace"),
                EvidenceArtifact("syntax", syntax_passed, "Static syntax parse valid"),
                EvidenceArtifact("security", security_passed, "Static security scan clean"),
                EvidenceArtifact("integration", integrated, "Integrated with modules/routes/config"),
                EvidenceArtifact("unit_tests", unit_tests_passed, "Automated unit assertions"),
                EvidenceArtifact("regression_or_e2e", integration_or_regression_passed, "End-to-end/regression verification"),
            ])

        state = "Generated" if code_generated else "Generated"
        if code_generated and files_written and syntax_passed:
            state = "Implemented"
        if state == "Implemented" and integrated:
            state = "Integrated"
        if state in ("Implemented", "Integrated") and unit_tests_passed and security_passed:
            state = "Tested"
        if (
            state == "Tested"
            and integrated
            and integration_or_regression_passed
            and requirements_checked
            and not has_blocking_defect
        ):
            state = "Verified"
        if state == "Verified" and human_accepted and not has_blocking_defect:
            state = "Accepted"

        checks_summary = {
            "code_generated": code_generated,
            "files_written": files_written,
            "syntax_passed": syntax_passed,
            "security_passed": security_passed,
            "integrated": integrated,
            "unit_tests_passed": unit_tests_passed,
            "integration_or_regression_passed": integration_or_regression_passed,
            "requirements_checked": requirements_checked,
            "human_accepted": human_accepted,
        }

        missing_for_verified: List[str] = []
        if not security_passed:
            missing_for_verified.append("security check")
        if not unit_tests_passed:
            missing_for_verified.append("unit tests")
        if not integrated:
            missing_for_verified.append("module integration")
        if not integration_or_regression_passed:
            missing_for_verified.append("integration/regression proof")
        if not requirements_checked:
            missing_for_verified.append("requirements check")
        if has_blocking_defect:
            missing_for_verified.append(f"{sum(1 for d in unresolved if d.blocking_acceptance)} blocking defect(s)")

        if state in ("Verified", "Accepted"):
            summary = f"Evidence-backed state={state}; all required functional, security, and integration checks passed."
        else:
            gaps = ", ".join(missing_for_verified) if missing_for_verified else "human acceptance"
            summary = f"Current state={state} (NOT Verified/Accepted). Remaining gaps: {gaps}."

        return VerificationAssessment(
            highest_state_reached=state,
            evidence_records=evidence,
            unresolved_defects=unresolved,
            checks_summary=checks_summary,
            honest_verdict_summary=summary,
            ready_for_learning_promotion=(state in ("Verified", "Accepted")),
        )
