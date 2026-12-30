"""
DEVFORGE Unified Update System — Workstream C: Engineering Intelligence & Official Knowledge Adapter.

Reuses `OfficialKnowledgeUpdateManager`, `OfficialKnowledgeHolder`, and existing distribution
channels cleanly while exposing unified status, user-friendly release summaries, and strict
evidence-backed Technology Registry readouts.
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import threading
from typing import Any, Callable, Dict, Optional

from pei.official_distribution import (
    GitHubReleasesDistributionChannel,
    HttpManifestDistributionChannel,
    LocalDirectoryDistributionChannel,
)
from pei.official_trust_roots import TrustRootRing, get_embedded_trust_ring
from pei.official_update_manager import (
    OfficialKnowledgeHolder,
    OfficialKnowledgeUpdateManager,
    record_official_sync_state,
)

from .compatibility import CompatibilityResolver, current_platform_arch
from .models import (
    CHANNEL_DISPLAY_NAMES,
    CHANNEL_INTELLIGENCE,
    STATUS_DOWNLOADING,
    STATUS_FAILED,
    STATUS_INSTALLING,
    STATUS_RECOVERY_AVAILABLE,
    STATUS_UP_TO_DATE,
    STATUS_UPDATE_AVAILABLE,
    STATUS_VERIFYING,
    ChannelUpdateRecord,
    CompatibilityDependency,
    utc_now_iso,
)


class IntelligenceUpdateError(RuntimeError):
    """Raised when Official Engineering Intelligence discovery, install, or rollback fails."""


class IntelligenceUpdateAdapter:
    """Workstream C adapter over the existing signed Official Knowledge release engine."""

    def __init__(
        self,
        *,
        official_root: Optional[Path] = None,
        update_manager: Optional[OfficialKnowledgeUpdateManager] = None,
        holder: Optional[OfficialKnowledgeHolder] = None,
        trust_ring: Optional[TrustRootRing] = None,
        github_repo: str = "anassiddiqui786p-code/devforge",
        api_base: str = "https://api.github.com",
        index_url: Optional[str] = None,
        mirror_dir: Optional[Path] = None,
        allow_loopback_http: bool = False,
        app_version: str = "0.6.0",
        experience_memory: Optional[Any] = None,
        technology_registry: Optional[Any] = None,
    ) -> None:
        self.trust_ring = trust_ring
        self.app_version = str(app_version or "0.6.0")
        self.update_manager = update_manager or OfficialKnowledgeUpdateManager(
            official_root=official_root,
            trust_ring=trust_ring,
            app_version=self.app_version,
        )
        self.holder = holder or OfficialKnowledgeHolder(
            official_root=self.update_manager.official_root,
            trust_ring=trust_ring,
        )
        self.github_repo = str(github_repo or "anassiddiqui786p-code/devforge").strip()
        self.api_base = str(api_base or "https://api.github.com").rstrip("/")
        self.index_url = str(index_url).strip() if index_url else None
        self.mirror_dir = Path(mirror_dir) if mirror_dir else None
        self.allow_loopback_http = bool(allow_loopback_http)
        self.experience_memory = experience_memory
        self.technology_registry = technology_registry
        self._lock = threading.RLock()

    def _build_channel(self) -> Any:
        if self.mirror_dir is not None:
            return LocalDirectoryDistributionChannel(
                self.mirror_dir,
                trust_ring=self.trust_ring,
                app_version=self.app_version,
                supported_kb_format_version=self.update_manager.supported_kb_format_version,
            )
        if self.index_url:
            return HttpManifestDistributionChannel(
                self.index_url,
                allow_loopback_http=self.allow_loopback_http,
            )
        if not isinstance(self.github_repo, str) or "/" not in self.github_repo:
            raise IntelligenceUpdateError(f"Invalid GitHub repository slug: {self.github_repo!r}")
        owner, repo = self.github_repo.split("/", 1)
        return GitHubReleasesDistributionChannel(
            owner,
            repo,
            api_base=self.api_base,
            allow_loopback_http=self.allow_loopback_http,
        )

    def get_registry_capability_summary(self) -> Dict[str, Any]:
        """Return strictly evidence-based Technology Registry tier counts without promoting mentions."""
        if self.technology_registry is None:
            return {"available": False, "tier_counts": {}, "selectable_verified": []}
        try:
            profiles = self.technology_registry.get_all_capability_profiles()
            tier_counts: Dict[str, int] = {}
            selectable_verified: list[str] = []
            for p in profiles:
                tier = str(p.get("capability_tier") or "UNKNOWN")
                tier_counts[tier] = tier_counts.get(tier, 0) + 1
                if tier in ("FULL_VERIFIED", "PRACTICAL_EVALUATED") or p.get("selectable"):
                    selectable_verified.append(str(p.get("name") or p.get("tech_id") or ""))
            return {
                "available": True,
                "total": len(profiles),
                "tier_counts": tier_counts,
                "selectable_verified": selectable_verified,
            }
        except Exception as exc:
            return {"available": False, "error": str(exc), "tier_counts": {}, "selectable_verified": []}

    def check_for_updates(self) -> ChannelUpdateRecord:
        plat, arch = current_platform_arch()
        self.holder.refresh_if_needed()
        snap = self.holder.get_status_snapshot()
        installed_ver = str(snap.get("kb_release_version") or "not installed")
        installed_rev = int(snap.get("monotonic_revision") or 0) if snap.get("installed") else 0
        recovery_avail = bool(snap.get("previous_release_id"))
        reg_summary = self.get_registry_capability_summary()

        if snap.get("trust_error"):
            return ChannelUpdateRecord(
                channel_id=CHANNEL_INTELLIGENCE,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_INTELLIGENCE],
                installed_version=installed_ver,
                platform=plat,
                arch=arch,
                status=STATUS_RECOVERY_AVAILABLE if recovery_avail else STATUS_FAILED,
                install_status="trust_blocked",
                status_detail=f"Active trust verification failed: {snap['trust_error']}",
                error_details=str(snap["trust_error"]),
                recovery_available=recovery_avail,
                install_context="Signed Layer-A Knowledge Store (Personal PEI Separate)",
                extra={"registry_summary": reg_summary},
            )

        ch = self._build_channel()
        res = self.update_manager.check_for_updates(ch)
        raw_status = str(res.get("status") or "")
        if raw_status == "CHECK_FAILED":
            err_msg = str(res.get("error") or "")
            is_incompat_err = any(tok in err_msg for tok in ("Incompatible", "APP_UPGRADE_REQUIRED", "BUNDLE_INCOMPATIBLE"))
            return ChannelUpdateRecord(
                channel_id=CHANNEL_INTELLIGENCE,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_INTELLIGENCE],
                installed_version=installed_ver,
                platform=plat,
                arch=arch,
                compatibility_status="incompatible" if is_incompat_err else "compatible",
                compatibility_message=err_msg if is_incompat_err else "",
                status=STATUS_FAILED,
                install_status="incompatible" if is_incompat_err else "check_failed",
                status_detail=(
                    f"Incompatible Official KB release: {err_msg}"
                    if is_incompat_err
                    else "Knowledge channel unreachable right now; installed intelligence remains active."
                ),
                error_details=err_msg,
                recovery_available=recovery_avail,
                install_context="Signed Layer-A Knowledge Store (Personal PEI Separate)",
                extra={"registry_summary": reg_summary, "installed_revision": installed_rev},
            )

        if raw_status == "NO_RELEASE_AVAILABLE":
            return ChannelUpdateRecord(
                channel_id=CHANNEL_INTELLIGENCE,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_INTELLIGENCE],
                installed_version=installed_ver,
                available_version=installed_ver,
                platform=plat,
                arch=arch,
                status=STATUS_UP_TO_DATE,
                install_status="up_to_date",
                progress_pct=100,
                status_detail="No signed Official Knowledge releases found on channel.",
                last_successful_check_utc=utc_now_iso(),
                recovery_available=recovery_avail,
                install_context="Signed Layer-A Knowledge Store (Personal PEI Separate)",
                extra={"registry_summary": reg_summary, "installed_revision": installed_rev},
            )

        rel_info = res.get("release_info") or {}
        avail_ver = str(res.get("available_version") or installed_ver)
        avail_rev = int(res.get("available_revision") or 0)
        kb_fmt = int(rel_info.get("kb_format_version") or 1)
        dep = CompatibilityDependency(
            min_desktop_version=str(rel_info.get("min_devforge_version") or "0.6.0"),
            max_desktop_version=str(rel_info.get("max_devforge_version") or ""),
            min_kb_format_version=1,
            max_kb_format_version=kb_fmt,
            supported_platforms=["any"],
            supported_arches=["any"],
        )
        compat = CompatibilityResolver.evaluate_channel_release(
            CHANNEL_INTELLIGENCE,
            dep,
            installed_desktop_version=self.app_version,
            installed_mcp_version=self.app_version,
            supported_kb_format_version=self.update_manager.supported_kb_format_version,
            target_kb_format_version=kb_fmt,
        )

        is_upd = raw_status == "UPDATE_AVAILABLE"
        is_incompat = raw_status.startswith("INCOMPATIBLE") or not compat["compatible"]
        if is_incompat:
            compat_status = "incompatible"
            compat_msg = str(res.get("compatibility_error") or compat["summary"])
            status = STATUS_FAILED
            detail = f"Incompatible Official KB v{avail_ver}: {compat_msg}"
        else:
            compat_status = compat["status"]
            compat_msg = compat["summary"]
            status = STATUS_UPDATE_AVAILABLE if is_upd else STATUS_UP_TO_DATE
            detail = (
                f"Official KB v{avail_ver} (r{avail_rev}) ready — personal PEI remains untouched."
                if is_upd
                else f"Official KB v{installed_ver} (r{installed_rev}) is up to date."
            )

        notes = str(res.get("release_notes") or rel_info.get("release_notes") or "Signed curated engineering knowledge.")
        sig_info: Dict[str, Any] = {
            "signature_algorithm": "Ed25519",
            "key_id": str(res.get("key_id") or ""),
        }
        man_url = str(rel_info.get("manifest_url") or "")
        sig_url = str(rel_info.get("signature_url") or "")
        try:
            if man_url and sig_url and Path(man_url).is_file() and Path(sig_url).is_file():
                sig_info["manifest"] = json.loads(Path(man_url).read_text(encoding="utf-8"))
                sig_info["signature_b64"] = Path(sig_url).read_text(encoding="utf-8").strip()
            elif hasattr(ch, "download_manifest_and_sig") and hasattr(ch, "fetch_latest_release"):
                from pei.official_distribution import DistributionReleaseInfo

                info_obj = DistributionReleaseInfo(**rel_info)
                with tempfile.TemporaryDirectory(prefix="devforge_kb_chk_") as td:
                    dl_dir = Path(ch.download_manifest_and_sig(info_obj, Path(td)))
                    mp = dl_dir / "manifest.json"
                    if not mp.is_file() and (dl_dir / "release_manifest.json").is_file():
                        mp = dl_dir / "release_manifest.json"
                    sp = dl_dir / "manifest.json.sig"
                    if mp.is_file() and sp.is_file():
                        sig_info["manifest"] = json.loads(mp.read_text(encoding="utf-8"))
                        sig_info["signature_b64"] = sp.read_text(encoding="utf-8").strip()
        except Exception as exc:
            sig_info["manifest_fetch_error"] = str(exc)[:200]

        return ChannelUpdateRecord(
            channel_id=CHANNEL_INTELLIGENCE,
            display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_INTELLIGENCE],
            installed_version=installed_ver,
            available_version=avail_ver,
            release_id=str(rel_info.get("tag_name") or f"kb-v{avail_ver}"),
            release_date_utc=str(rel_info.get("published_at_utc") or ""),
            release_notes=notes,
            platform="any",
            arch="any",
            stability_channel="stable",
            security_critical=bool(rel_info.get("security_critical", False)),
            compatibility=dep.to_dict(),
            compatibility_status=compat_status,
            compatibility_message=compat_msg,
            artifact_location=str(rel_info.get("bundle_url") or ""),
            artifact_sha256=str(rel_info.get("bundle_sha256") or ""),
            signature_info=sig_info,
            status=status,
            install_status="available" if is_upd else "installed",
            progress_pct=0 if is_upd else 100,
            status_detail=detail,
            last_successful_check_utc=utc_now_iso(),
            recovery_available=recovery_avail,
            restart_required=False,  # OfficialKnowledgeHolder supports atomic hot-reload
            install_context="Signed Layer-A Knowledge Store (Personal PEI Separate)",
            extra={
                "installed_revision": installed_rev,
                "available_revision": avail_rev,
                "registry_summary": reg_summary,
                "channel_name": getattr(ch, "channel_name", "unknown"),
            },
        )

    def download_and_install(
        self,
        *,
        progress_cb: Optional[Callable[[str, int, str], None]] = None,
    ) -> Dict[str, Any]:
        def _emit(st: str, pct: int, msg: str) -> None:
            if progress_cb is not None:
                progress_cb(st, pct, msg)

        with self._lock:
            ch = self._build_channel()
            _emit(STATUS_DOWNLOADING, 25, "Downloading signed Official Knowledge bundle...")
            try:
                res = self.update_manager.download_and_install_update(ch)
                _emit(STATUS_VERIFYING, 70, "Verifying Ed25519 signature, SHA-256 & SQLite integrity...")
                self.holder.refresh_if_needed()
                snap = self.holder.get_status_snapshot()
                if self.experience_memory is not None:
                    record_official_sync_state(
                        self.experience_memory.connection,
                        snap,
                        source_mode=getattr(ch, "channel_name", "github_releases"),
                    )
                _emit(
                    STATUS_UP_TO_DATE,
                    100,
                    f"Official KB v{snap.get('kb_release_version')} (r{snap.get('monotonic_revision')}) active.",
                )
                return {**res, "official_status": snap, "registry_summary": self.get_registry_capability_summary()}
            except Exception as exc:
                raise IntelligenceUpdateError(str(exc)) from exc

    def rollback(self, *, target_release_id: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            try:
                res = self.update_manager.rollback_to_previous(target_release_id=target_release_id)
                self.holder.refresh_if_needed()
                snap = self.holder.get_status_snapshot()
                if self.experience_memory is not None:
                    record_official_sync_state(
                        self.experience_memory.connection,
                        snap,
                        source_mode="offline_rollback",
                    )
                return {**res, "official_status": snap}
            except Exception as exc:
                raise IntelligenceUpdateError(str(exc)) from exc
