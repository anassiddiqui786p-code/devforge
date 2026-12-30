"""
DEVFORGE Unified Update System — Cross-Channel & Protocol Compatibility Resolver.
"""

from __future__ import annotations

import platform
import sys
from typing import Any, Dict, List, Optional, Tuple

from .models import (
    CHANNEL_DESKTOP,
    CHANNEL_INTELLIGENCE,
    CHANNEL_MCP,
    CompatibilityDependency,
    compare_versions,
)


def current_platform_arch() -> tuple[str, str]:
    plat = sys.platform.lower()
    if plat.startswith("win"):
        plat_norm = "win32"
    elif plat.startswith("linux"):
        plat_norm = "linux"
    elif plat == "darwin":
        plat_norm = "darwin"
    else:
        plat_norm = plat
    mach = (platform.machine() or "amd64").lower()
    if mach in ("x86_64", "amd64"):
        arch_norm = "amd64"
    elif mach in ("aarch64", "arm64"):
        arch_norm = "arm64"
    else:
        arch_norm = mach
    return plat_norm, arch_norm


class CompatibilityResolver:
    """
    Explicitly validates cross-channel dependencies (`Desktop <-> MCP <-> Intelligence`),
    OS/architecture compatibility, and MCP tool/resource/prompt interface diffs.
    """

    @staticmethod
    def evaluate_channel_release(
        channel_id: str,
        dep: CompatibilityDependency,
        *,
        installed_desktop_version: str,
        installed_mcp_version: str,
        supported_kb_format_version: int = 1,
        retrieval_engine_version: str = "1.0.0",
        target_kb_format_version: int = 1,
        host_platform: Optional[str] = None,
        host_arch: Optional[str] = None,
    ) -> Dict[str, Any]:
        plat_now, arch_now = current_platform_arch()
        plat = (host_platform or plat_now).lower()
        arch = (host_arch or arch_now).lower()
        errors: List[str] = []
        warnings: List[str] = []

        # 1. OS & architecture check for Desktop / platform-scoped bundles
        allowed_plats = [p.lower() for p in (dep.supported_platforms or [])]
        if allowed_plats and "any" not in allowed_plats and plat not in allowed_plats:
            errors.append(f"Unsupported operating system {plat!r}; release supports {allowed_plats}.")

        allowed_arches = [a.lower() for a in (dep.supported_arches or [])]
        arch_aliases = {arch, "x86_64" if arch == "amd64" else ("amd64" if arch == "x86_64" else arch)}
        if allowed_arches and "any" not in allowed_arches and not (arch_aliases & set(allowed_arches)):
            errors.append(f"Unsupported CPU architecture {arch!r}; release supports {allowed_arches}.")

        # 2. Cross-channel version dependencies
        if channel_id == CHANNEL_DESKTOP:
            if installed_mcp_version and dep.min_mcp_version and compare_versions(installed_mcp_version, dep.min_mcp_version) < 0:
                warnings.append(
                    f"Desktop update recommends updating MCP Server >= {dep.min_mcp_version} (current {installed_mcp_version})."
                )
            if dep.max_kb_format_version and supported_kb_format_version > dep.max_kb_format_version:
                warnings.append("Desktop KB schema format check differs from incoming release metadata.")

        elif channel_id == CHANNEL_MCP:
            if dep.min_desktop_version and installed_desktop_version and compare_versions(installed_desktop_version, dep.min_desktop_version) < 0:
                warnings.append(
                    f"MCP Server requires Desktop >= {dep.min_desktop_version} for tightest desktop integration (current {installed_desktop_version})."
                )
            if dep.max_desktop_version and installed_desktop_version and compare_versions(installed_desktop_version, dep.max_desktop_version) > 0:
                warnings.append(
                    f"MCP Server targets Desktop <= {dep.max_desktop_version}; verify tool parity."
                )

        elif channel_id == CHANNEL_INTELLIGENCE:
            if int(target_kb_format_version) > int(supported_kb_format_version):
                errors.append(
                    f"APP_UPGRADE_REQUIRED: knowledge format v{target_kb_format_version} > supported v{supported_kb_format_version}."
                )
            if dep.min_desktop_version and installed_desktop_version and compare_versions(installed_desktop_version, dep.min_desktop_version) < 0:
                errors.append(
                    f"APP_UPGRADE_REQUIRED: knowledge release requires DevForge >= {dep.min_desktop_version} (current {installed_desktop_version})."
                )
            if dep.max_desktop_version and installed_desktop_version and compare_versions(installed_desktop_version, dep.max_desktop_version) > 0:
                errors.append(
                    f"BUNDLE_INCOMPATIBLE: knowledge release supports DevForge <= {dep.max_desktop_version}."
                )
            if dep.min_retrieval_engine_version and compare_versions(retrieval_engine_version, dep.min_retrieval_engine_version) < 0:
                errors.append(
                    f"Retrieval engine >= {dep.min_retrieval_engine_version} required."
                )

        if dep.breaking_changes:
            warnings.extend([f"Compatibility note: {item}" for item in dep.breaking_changes])

        if errors:
            return {
                "status": "incompatible",
                "compatible": False,
                "errors": errors,
                "warnings": warnings,
                "summary": "; ".join(errors),
            }
        if warnings:
            return {
                "status": "warning",
                "compatible": True,
                "errors": [],
                "warnings": warnings,
                "summary": "; ".join(warnings),
            }
        return {
            "status": "compatible",
            "compatible": True,
            "errors": [],
            "warnings": [],
            "summary": "Compatible with current DevForge environment.",
        }

    @staticmethod
    def diff_mcp_contracts(
        baseline: Optional[Dict[str, Any]],
        candidate: Dict[str, Any],
    ) -> Dict[str, Any]:
        """
        Compare expected vs newly observed MCP tools, resources, and prompts to catch
        breaking interface removals without breaking Antigravity STDIO clients.
        """
        base = baseline or {}
        base_tools = set(base.get("tools") or [])
        cand_tools = set(candidate.get("tools") or [])
        base_res = set(base.get("resources") or [])
        cand_res = set(candidate.get("resources") or [])
        base_prompts = set(base.get("prompts") or [])
        cand_prompts = set(candidate.get("prompts") or [])

        removed_tools = sorted(base_tools - cand_tools) if base_tools else []
        added_tools = sorted(cand_tools - base_tools) if base_tools else []
        removed_resources = sorted(base_res - cand_res) if base_res else []
        removed_prompts = sorted(base_prompts - cand_prompts) if base_prompts else []

        breaking = bool(removed_tools or removed_resources or removed_prompts)
        notes: List[str] = []
        if removed_tools:
            notes.append(f"Removed MCP tools: {', '.join(removed_tools)}")
        if removed_resources:
            notes.append(f"Removed MCP resources: {', '.join(removed_resources)}")
        if removed_prompts:
            notes.append(f"Removed MCP prompts: {', '.join(removed_prompts)}")
        if added_tools:
            notes.append(f"Added MCP tools: {', '.join(added_tools)}")

        return {
            "compatible": not breaking,
            "breaking_changes_detected": breaking,
            "removed_tools": removed_tools,
            "added_tools": added_tools,
            "removed_resources": removed_resources,
            "removed_prompts": removed_prompts,
            "summary": "; ".join(notes) if notes else "All core MCP interfaces preserved.",
        }


class CrossChannelCompatibilityMatrix:
    """
    Stage 25 Global Cross-Channel Compatibility Matrix & Dependency Order Resolver.
    Validates combined Desktop + MCP + Engineering Intelligence + Swarm runtime versions
    before coordinated multi-channel execution starts.
    """

    DEFAULT_EXECUTION_ORDER: Tuple[str, ...] = (
        CHANNEL_DESKTOP,
        CHANNEL_MCP,
        CHANNEL_INTELLIGENCE,
    )

    @classmethod
    def resolve_update_order(cls, selected_channels: List[str]) -> List[str]:
        selected_set = set(selected_channels)
        ordered = [ch for ch in cls.DEFAULT_EXECUTION_ORDER if ch in selected_set]
        for ch in selected_channels:
            if ch not in ordered:
                ordered.append(ch)
        return ordered

    @classmethod
    def evaluate_coordinated_matrix(
        cls,
        records: Dict[str, Any],
        selected_channels: List[str],
        *,
        supported_kb_format_version: int = 1,
        swarm_schema_version: str = "1.0.0",
    ) -> Dict[str, Any]:
        errors: List[str] = []
        warnings: List[str] = []

        def _target_ver(ch: str) -> str:
            rec = records.get(ch)
            if rec is None:
                return ""
            if ch in selected_channels and getattr(rec, "available_version", ""):
                return str(rec.available_version)
            return str(getattr(rec, "installed_version", "") or "")

        target_desktop = _target_ver(CHANNEL_DESKTOP)
        target_mcp = _target_ver(CHANNEL_MCP)
        target_intel = _target_ver(CHANNEL_INTELLIGENCE)

        for ch in selected_channels:
            rec = records.get(ch)
            if rec is None:
                errors.append(f"Channel {ch!r} is missing from update snapshot.")
                continue
            if getattr(rec, "compatibility_status", "") == "incompatible":
                errors.append(
                    f"{ch}: {getattr(rec, 'compatibility_message', '') or 'Release marked incompatible.'}"
                )
            dep = CompatibilityDependency.from_dict(getattr(rec, "compatibility", {}) or {})
            extra = getattr(rec, "extra", {}) or {}
            res = CompatibilityResolver.evaluate_channel_release(
                ch,
                dep,
                installed_desktop_version=target_desktop,
                installed_mcp_version=target_mcp,
                supported_kb_format_version=supported_kb_format_version,
                target_kb_format_version=int(extra.get("kb_format_version", 1) or 1),
            )
            if not res["compatible"]:
                errors.extend(f"{ch}: {err}" for err in res["errors"])
            warnings.extend(f"{ch}: {w}" for w in res["warnings"])
            min_swarm = str(extra.get("min_swarm_schema_version") or "")
            if min_swarm and compare_versions(swarm_schema_version, min_swarm) < 0:
                errors.append(f"{ch}: requires Swarm schema >= {min_swarm} (current {swarm_schema_version}).")

        return {
            "compatible": not errors,
            "errors": errors,
            "warnings": warnings,
            "target_versions": {
                CHANNEL_DESKTOP: target_desktop,
                CHANNEL_MCP: target_mcp,
                CHANNEL_INTELLIGENCE: target_intel,
                "swarm_schema": swarm_schema_version,
            },
            "execution_order": cls.resolve_update_order(selected_channels),
        }
