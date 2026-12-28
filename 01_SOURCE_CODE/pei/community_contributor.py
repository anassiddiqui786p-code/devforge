"""
DEVFORGE MCP-06 Track I (T1-7) — Independent, Disabled-by-Default Community Contribution Exporter

Completely decoupled from core Official Layer-A distribution, retrieval, and MCP tools.
Disabled by default (`enabled=False`), never auto-uploads or self-promotes, runs strict
EventRedactor + secret/home-path gates, and requires explicit user confirmation.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

from ceicle.experience_memory import ExperienceMemoryStore
from redactor import EventRedactor


_LEAK_GUARD_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA|EC|DSA|OPENSSH|PGP|PRIVATE) KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{10,}")),
    ("api_key", re.compile(r"\b(?:AIza[0-9A-Za-z\-_]{12,}|sk-[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{12,}|gho_[A-Za-z0-9]{12,}|KGAT_[A-Za-z0-9]{10,})")),
    ("windows_user_path", re.compile(r"(?i)[A-Za-z]:\\{1,2}Users\\{1,2}[^\\/\s\"']+")),
    ("posix_home_path", re.compile(r"(?:/home/|/Users/)[A-Za-z0-9._\-]+")),
    ("email_address", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
)


class ContributionDisabledError(PermissionError):
    """Raised when community contribution export is attempted while disabled (default)."""


class ContributionSecurityError(ValueError):
    """Raised when unredactable credentials, private keys, or user paths remain in candidate."""


class ContributionConfirmationRequiredError(PermissionError):
    """Raised if export is attempted without explicit user confirmation of the redacted preview."""


def _redact_and_verify(raw: Any, *, field_name: str, warnings: List[str]) -> str:
    txt = "" if raw is None else str(raw)
    if not txt:
        return ""
    scrubbed, changed = EventRedactor.redact_text(txt)
    if changed:
        warnings.append(f"Redacted pattern(s) in {field_name}")
    # Also scrub common Windows/POSIX user home prefixes explicitly
    scrubbed2 = re.sub(r"(?i)[A-Za-z]:\\{1,2}Users\\{1,2}[^\\/\s\"']+", "<USER_HOME>", scrubbed)
    scrubbed2 = re.sub(r"(?:/home/|/Users/)[A-Za-z0-9._\-]+", "<USER_HOME>", scrubbed2)
    scrubbed2 = re.sub(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", "<REDACTED_EMAIL>", scrubbed2)
    if scrubbed2 != scrubbed:
        warnings.append(f"Anonymized path/email in {field_name}")
    for pat_name, pat in _LEAK_GUARD_PATTERNS:
        if pat.search(scrubbed2):
            raise ContributionSecurityError(
                f"Blocked contribution candidate: residual sensitive pattern {pat_name!r} detected in {field_name}."
            )
    return scrubbed2


class CommunityContributionExporter:
    """Opt-in local exporter creating redacted `COMMUNITY_CANDIDATE` JSON bundles for owner review."""

    def __init__(self, *, enabled_by_policy: bool = False) -> None:
        self.enabled_by_policy = bool(enabled_by_policy)

    def _require_enabled(self, enabled_override: Optional[bool]) -> None:
        is_enabled = self.enabled_by_policy if enabled_override is None else bool(enabled_override)
        if not is_enabled:
            raise ContributionDisabledError(
                "Community contribution export is disabled by default; enable opt-in setting first."
            )

    def prepare_candidate_preview(
        self,
        memory_store: ExperienceMemoryStore,
        experience_id: str,
        *,
        contributor_alias: str = "anonymous",
        enabled: Optional[bool] = None,
    ) -> Dict[str, Any]:
        self._require_enabled(enabled)
        exp = memory_store.get_experience(experience_id)
        if exp is None:
            raise KeyError(f"Experience not found: {experience_id!r}")
        if str(exp.verification_status).upper() not in ("VERIFIED", "AUDITED"):
            raise ValueError(
                f"Only locally VERIFIED/AUDITED records may be prepared as contributions (got {exp.verification_status!r})."
            )

        warnings: List[str] = []
        steps_raw = memory_store.get_steps(experience_id)
        evd_raw = memory_store.get_evidence(experience_id)
        tags_raw = memory_store.get_tags(experience_id)

        candidate_payload = {
            "schema_version": 1,
            "submission_status": "COMMUNITY_CANDIDATE",
            "auto_uploaded": False,
            "requires_owner_review": True,
            "contributor_alias": _redact_and_verify(contributor_alias or "anonymous", field_name="contributor_alias", warnings=warnings),
            "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
            "title": _redact_and_verify(exp.title, field_name="title", warnings=warnings),
            "knowledge_category": exp.knowledge_category,
            "language": exp.language,
            "framework": exp.framework,
            "problem_description": _redact_and_verify(exp.problem_description, field_name="problem_description", warnings=warnings),
            "solution_summary": _redact_and_verify(exp.solution_summary, field_name="solution_summary", warnings=warnings),
            "knowledge_content": _redact_and_verify(exp.knowledge_content, field_name="knowledge_content", warnings=warnings),
            "prerequisites": [_redact_and_verify(p, field_name="prerequisites", warnings=warnings) for p in exp.prerequisites],
            "tags": [_redact_and_verify(t, field_name="tags", warnings=warnings) for t in tags_raw],
            "steps": [
                {
                    "sequence_number": int(s.sequence_number),
                    "action_type": s.action_type,
                    "action_description": _redact_and_verify(s.action_description, field_name="step.action_description", warnings=warnings),
                    "verification_result": s.verification_result,
                }
                for s in steps_raw
            ],
            "evidence_summaries": [
                {
                    "evidence_type": e.evidence_type,
                    "artifact_reference": _redact_and_verify(e.artifact_reference, field_name="evidence.artifact_reference", warnings=warnings),
                    "verification_details": _redact_and_verify(e.verification_details, field_name="evidence.verification_details", warnings=warnings),
                }
                for e in evd_raw
            ],
            "redaction_warnings": warnings,
        }
        canonical = json.dumps(candidate_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        candidate_payload["candidate_sha256"] = hashlib.sha256(canonical).hexdigest()
        return candidate_payload

    def export_sanitized_candidate(
        self,
        preview: Dict[str, Any],
        *,
        out_path: Path,
        user_confirmed: bool,
        enabled: Optional[bool] = None,
    ) -> Dict[str, Any]:
        self._require_enabled(enabled)
        if not user_confirmed:
            raise ContributionConfirmationRequiredError(
                "Explicit user confirmation of the redacted preview is required before writing candidate file."
            )
        if preview.get("submission_status") != "COMMUNITY_CANDIDATE":
            raise ContributionSecurityError("Invalid candidate submission_status; self-promotion is forbidden.")
        # Re-check entire serialized payload before writing disk
        _redact_and_verify(json.dumps(preview, sort_keys=True), field_name="serialized_candidate", warnings=[])

        target = Path(out_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(f"{target.suffix}.tmp.{os.getpid()}")
        tmp.write_text(json.dumps(preview, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, target)
        return {
            "exported": True,
            "path": str(target),
            "submission_status": "COMMUNITY_CANDIDATE",
            "auto_uploaded": False,
            "requires_owner_review": True,
            "candidate_sha256": preview.get("candidate_sha256", ""),
        }


def inspect_submission_file(candidate_path: Path) -> Dict[str, Any]:
    """Read-only owner review helper checking hash, status, and zero residual secrets in a submission."""
    p = Path(candidate_path)
    if not p.is_file():
        raise FileNotFoundError(f"Contribution file not found: {p}")
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("submission_status") != "COMMUNITY_CANDIDATE":
        raise ContributionSecurityError(
            f"Candidate status must be 'COMMUNITY_CANDIDATE', got {doc.get('submission_status')!r}."
        )
    expected_sha = str(doc.get("candidate_sha256") or "")
    check_copy = dict(doc)
    check_copy.pop("candidate_sha256", None)
    actual_sha = hashlib.sha256(
        json.dumps(check_copy, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    ).hexdigest()
    if expected_sha and actual_sha != expected_sha:
        raise ContributionSecurityError("Candidate SHA-256 integrity mismatch.")
    _redact_and_verify(json.dumps(check_copy, sort_keys=True), field_name="submission_review", warnings=[])
    return {
        "valid_candidate": True,
        "title": doc.get("title", ""),
        "submission_status": doc.get("submission_status"),
        "requires_owner_review": True,
        "candidate_sha256": actual_sha,
    }
