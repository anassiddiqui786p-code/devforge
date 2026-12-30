"""
DEVFORGE Unified Three-Channel Update System — Shared Models, Version & Validation Primitives.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse


CHANNEL_DESKTOP = "desktop"
CHANNEL_MCP = "mcp_server"
CHANNEL_INTELLIGENCE = "engineering_intelligence"
ALL_CHANNELS = (CHANNEL_DESKTOP, CHANNEL_MCP, CHANNEL_INTELLIGENCE)

CHANNEL_DISPLAY_NAMES = {
    CHANNEL_DESKTOP: "Desktop Application",
    CHANNEL_MCP: "MCP Server",
    CHANNEL_INTELLIGENCE: "Engineering Intelligence",
}

STATUS_UP_TO_DATE = "up_to_date"
STATUS_UPDATE_AVAILABLE = "update_available"
STATUS_DOWNLOADING = "downloading"
STATUS_VERIFYING = "verifying"
STATUS_INSTALLING = "installing"
STATUS_RESTART_REQUIRED = "restart_required"
STATUS_FAILED = "failed"
STATUS_RECOVERY_AVAILABLE = "recovery_available"

STATUS_DISPLAY_LABELS = {
    STATUS_UP_TO_DATE: "Up to date",
    STATUS_UPDATE_AVAILABLE: "Update available",
    STATUS_DOWNLOADING: "Downloading",
    STATUS_VERIFYING: "Verifying",
    STATUS_INSTALLING: "Installing",
    STATUS_RESTART_REQUIRED: "Restart required",
    STATUS_FAILED: "Failed",
    STATUS_RECOVERY_AVAILABLE: "Recovery available",
}

GLOBAL_ALL_UP_TO_DATE = "All up to date"
GLOBAL_UPDATES_AVAILABLE = "Updates available"
GLOBAL_UPDATE_IN_PROGRESS = "Update in progress"
GLOBAL_ACTION_REQUIRED = "Action required"

_PRE_RE = re.compile(
    r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:[-_.]?(a|alpha|b|beta|rc|post|dev)[-_.]?(\d*))?$",
    re.IGNORECASE,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def is_prerelease_version(version: str) -> bool:
    raw = str(version or "").strip().lstrip("vV")
    m = _PRE_RE.match(raw)
    if m and m.group(4):
        return m.group(4).lower() != "post"
    low = raw.lower()
    return any(tok in low for tok in ("alpha", "beta", "rc", "-dev", ".dev"))


def parse_version_tuple(version: str) -> Tuple[int, int, int, int, int]:
    """
    Parse SemVer / PEP 440 version into a sortable 5-tuple:
    `(major, minor, patch, stage_rank, pre_num)` where `post=5 > stable=4 > rc=3 > beta=2 > alpha=1 > dev=0`.
    """
    raw = str(version or "").strip()
    if raw.lower().startswith(("kb-v", "desktop-v")):
        raw = raw.split("-v", 1)[1]
    raw = raw.lstrip("vV")
    if not raw:
        return (0, 0, 0, 0, 0)
    m = _PRE_RE.match(raw)
    if m:
        maj = int(m.group(1) or 0)
        min_v = int(m.group(2) or 0)
        pat = int(m.group(3) or 0)
        tag = (m.group(4) or "").lower()
        pre_n = int(m.group(5) or 0)
        stage_map = {"post": 5, "": 4, "rc": 3, "b": 2, "beta": 2, "a": 1, "alpha": 1, "dev": 0}
        return (maj, min_v, pat, stage_map.get(tag, 0), pre_n)

    nums: List[int] = []
    for part in raw.split(".")[:3]:
        digits = ""
        for ch in part:
            if ch.isdigit():
                digits += ch
            else:
                break
        nums.append(int(digits or 0))
    while len(nums) < 3:
        nums.append(0)
    stage_rank = 0 if (".dev" in raw.lower() or "-dev" in raw.lower()) else (2 if is_prerelease_version(raw) else 4)
    return (nums[0], nums[1], nums[2], stage_rank, 0)


def compare_versions(a: str, b: str) -> int:
    ta, tb = parse_version_tuple(a), parse_version_tuple(b)
    return -1 if ta < tb else (1 if ta > tb else 0)


def validate_https_url(url: str, *, allow_loopback_http: bool = False) -> str:
    """Enforce HTTPS for remote release artifacts and metadata; loopback HTTP permitted only when explicitly flagged."""
    clean = str(url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return clean
    if scheme == "http" and allow_loopback_http and host in ("127.0.0.1", "localhost", "::1"):
        return clean
    raise ValueError(f"Blocked insecure or invalid update URL: {clean!r}")


def validate_single_filename(filename: str) -> str:
    fn = str(filename or "").strip()
    if not fn or "/" in fn or "\\" in fn or ".." in fn or ":" in fn or Path(fn).name != fn:
        raise ValueError(f"Unsafe single-segment artifact filename: {filename!r}")
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$", fn):
        raise ValueError(f"Artifact filename contains disallowed characters: {filename!r}")
    return fn


@dataclass
class CompatibilityDependency:
    min_desktop_version: str = "0.6.0"
    max_desktop_version: str = ""
    min_mcp_version: str = "0.6.0"
    max_mcp_version: str = ""
    min_kb_format_version: int = 1
    max_kb_format_version: int = 1
    min_retrieval_engine_version: str = "1.0.0"
    supported_platforms: List[str] = field(default_factory=lambda: ["win32", "linux", "darwin"])
    supported_arches: List[str] = field(default_factory=lambda: ["amd64", "x86_64", "arm64", "any"])
    supported_mcp_protocols: List[str] = field(default_factory=lambda: ["2024-11-05", "2025-03-26"])
    breaking_changes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "CompatibilityDependency":
        d = data or {}
        return cls(
            min_desktop_version=str(d.get("min_desktop_version") or "0.6.0"),
            max_desktop_version=str(d.get("max_desktop_version") or ""),
            min_mcp_version=str(d.get("min_mcp_version") or "0.6.0"),
            max_mcp_version=str(d.get("max_mcp_version") or ""),
            min_kb_format_version=int(d.get("min_kb_format_version") or 1),
            max_kb_format_version=int(d.get("max_kb_format_version") or 1),
            min_retrieval_engine_version=str(d.get("min_retrieval_engine_version") or "1.0.0"),
            supported_platforms=list(d.get("supported_platforms") or ["win32", "linux", "darwin"]),
            supported_arches=list(d.get("supported_arches") or ["amd64", "x86_64", "arm64", "any"]),
            supported_mcp_protocols=list(d.get("supported_mcp_protocols") or ["2024-11-05", "2025-03-26"]),
            breaking_changes=list(d.get("breaking_changes") or []),
        )


@dataclass
class ChannelUpdateRecord:
    channel_id: str
    display_name: str
    installed_version: str = ""
    available_version: str = ""
    release_id: str = ""
    release_date_utc: str = ""
    release_notes: str = ""
    platform: str = ""
    arch: str = ""
    stability_channel: str = "stable"
    security_critical: bool = False
    compatibility: Dict[str, Any] = field(default_factory=dict)
    compatibility_status: str = "compatible"  # "compatible" | "warning" | "incompatible"
    compatibility_message: str = ""
    artifact_location: str = ""
    artifact_sha256: str = ""
    signature_info: Dict[str, Any] = field(default_factory=dict)
    status: str = STATUS_UP_TO_DATE
    install_status: str = "idle"
    progress_pct: int = 0
    status_detail: str = ""
    last_successful_check_utc: str = ""
    error_details: str = ""
    recovery_available: bool = False
    restart_required: bool = False
    install_context: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ChannelUpdateRecord":
        raw_sig = data.get("signature_info")
        if raw_sig is None:
            sig_obj: Dict[str, Any] = {}
        elif isinstance(raw_sig, dict):
            sig_obj = dict(raw_sig)
        else:
            sig_obj = {"_malformed": True}

        raw_extra = data.get("extra")
        if raw_extra is None:
            extra_obj: Dict[str, Any] = {}
        elif isinstance(raw_extra, dict):
            extra_obj = dict(raw_extra)
        else:
            extra_obj = {"_malformed": True}

        raw_compat = data.get("compatibility")
        compat_obj = dict(raw_compat) if isinstance(raw_compat, dict) else {}

        return cls(
            channel_id=str(data.get("channel_id") or ""),
            display_name=str(data.get("display_name") or ""),
            installed_version=str(data.get("installed_version") or ""),
            available_version=str(data.get("available_version") or ""),
            release_id=str(data.get("release_id") or ""),
            release_date_utc=str(data.get("release_date_utc") or ""),
            release_notes=str(data.get("release_notes") or ""),
            platform=str(data.get("platform") or ""),
            arch=str(data.get("arch") or ""),
            stability_channel=str(data.get("stability_channel") or "stable"),
            security_critical=bool(data.get("security_critical", False)),
            compatibility=compat_obj,
            compatibility_status=str(data.get("compatibility_status") or "compatible"),
            compatibility_message=str(data.get("compatibility_message") or ""),
            artifact_location=str(data.get("artifact_location") or ""),
            artifact_sha256=str(data.get("artifact_sha256") or ""),
            signature_info=sig_obj,
            status=str(data.get("status") or STATUS_UP_TO_DATE),
            install_status=str(data.get("install_status") or "idle"),
            progress_pct=int(data.get("progress_pct") or 0),
            status_detail=str(data.get("status_detail") or ""),
            last_successful_check_utc=str(data.get("last_successful_check_utc") or ""),
            error_details=str(data.get("error_details") or ""),
            recovery_available=bool(data.get("recovery_available", False)),
            restart_required=bool(data.get("restart_required", False)),
            install_context=str(data.get("install_context") or ""),
            extra=extra_obj,
        )


@dataclass
class UpdateNotification:
    notification_id: str
    channel_id: str
    release_key: str
    category: str  # "update_available" | "security_critical" | "restart_required" | "update_failed" | "update_installed"
    title: str
    message: str
    created_at_utc: str
    acknowledged: bool = False
    target_view: str = "updates"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class UpdatePreferences:
    auto_check_enabled: bool = True
    auto_install_enabled: bool = False
    background_check_interval_seconds: int = 21600
    stability_channel: str = "stable"  # "stable" | "beta"
    notify_desktop: bool = True
    notify_mcp: bool = True
    notify_intelligence: bool = True
    notify_security_critical: bool = True
    allow_background_checks: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "UpdatePreferences":
        d = data or {}
        stab = str(d.get("stability_channel") or "stable").lower()
        if stab not in ("stable", "beta"):
            stab = "stable"
        return cls(
            auto_check_enabled=bool(d.get("auto_check_enabled", True)),
            auto_install_enabled=False,  # Safe default: never silently auto-install without user consent
            background_check_interval_seconds=max(60, int(d.get("background_check_interval_seconds", 21600))),
            stability_channel=stab,
            notify_desktop=bool(d.get("notify_desktop", True)),
            notify_mcp=bool(d.get("notify_mcp", True)),
            notify_intelligence=bool(d.get("notify_intelligence", True)),
            notify_security_critical=bool(d.get("notify_security_critical", True)),
            allow_background_checks=bool(d.get("allow_background_checks", True)),
        )
