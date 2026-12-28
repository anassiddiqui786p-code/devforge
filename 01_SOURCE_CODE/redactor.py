"""
DEVFORGE Lightweight Credential & Path Redactor

Extracted cleanly so lightweight subsystems (CEICLE memory, research store,
and MCP read-only server) can scrub secrets and user home paths without
importing `desktop/__init__.py` (Tkinter / HYDRA / Kaggle runtime).
"""

from __future__ import annotations

import re
from typing import Any, Dict, Tuple

_DEFAULT_SECRET_PATTERNS: Tuple[Tuple[str, str], ...] = (
    (r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]", "Hardcoded API key or token"),
    (r"(?i)(?<!errors\.)(?<!error\.)(?<!err\.)(?<!message\.)\b(?:user_?password|admin_?password|db_?password|passwd|secret_?password)\s*=\s*['\"][^'\"]{6,}['\"]", "Hardcoded plaintext password"),
    (r"-----BEGIN (RSA|EC|DSA|OPENSSH) PRIVATE KEY-----", "Hardcoded Private Key"),
    (r"AKIA[0-9A-Z]{16}", "Hardcoded AWS Access Key ID"),
    (r"(?i)os\.environ(?:\.get)?\(['\"][A-Za-z0-9_]+['\"]\)", "Environment variable credential access"),
)

try:
    from security_validator import SecurityValidator as _SecurityValidator

    _SECRET_PATTERNS = tuple(_SecurityValidator.SECRET_PATTERNS)
except ImportError:
    _SECRET_PATTERNS = _DEFAULT_SECRET_PATTERNS


class EventRedactor:
    """Scrubs sensitive credentials and local user home paths prior to persistence or output."""

    HOME_PATH_RE = re.compile(r"(?i)(?:[A-Za-z]:\\Users\\[^\\/\s]+|/home/[^/\s]+|/Users/[^/\s]+)")
    KEY_ASSIGN_RE = re.compile(
        r"(?i)\b((?:api_key|apikey|secret|token|password|passwd|auth_token|bearer)\s*[:=]\s*['\"]?)([^'\"\s,;}{]+)"
    )
    PREFIX_TOKEN_RE = re.compile(
        r"\b(sk-[A-Za-z0-9_\-]{12,}|AIza[0-9A-Za-z_\-]{16,}|ghp_[A-Za-z0-9]{16,}|KGAT_[A-Za-z0-9_\-]{12,})\b"
    )
    EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")

    @classmethod
    def redact_text(cls, text: str) -> tuple[str, bool]:
        """Return (scrubbed_text, modified_flag)."""
        if not text:
            return text, False
        original = text
        scrubbed = cls.HOME_PATH_RE.sub("<USER_HOME>", text)
        scrubbed = cls.KEY_ASSIGN_RE.sub(r"\1<REDACTED>", scrubbed)
        scrubbed = cls.PREFIX_TOKEN_RE.sub("<REDACTED_TOKEN>", scrubbed)
        for pat, _ in _SECRET_PATTERNS:
            scrubbed = re.sub(pat, "<REDACTED_SECRET>", scrubbed)
        return scrubbed, (scrubbed != original)

    @classmethod
    def redact_payload(cls, data: Any) -> tuple[Any, bool]:
        if isinstance(data, str):
            return cls.redact_text(data)
        if isinstance(data, dict):
            changed = False
            out: Dict[str, Any] = {}
            for k, v in data.items():
                rv, c = cls.redact_payload(v)
                out[k] = rv
                changed = changed or c
            return out, changed
        if isinstance(data, list):
            changed = False
            out_list = []
            for item in data:
                ri, c = cls.redact_payload(item)
                out_list.append(ri)
                changed = changed or c
            return out_list, changed
        return data, False
