"""
DEVFORGE Unified Update System — Workstream A: Desktop Application Update Adapter.

Manages Desktop application discovery, Ed25519 signature & SHA-256 verification,
OS/arch compatibility checks, zip-slip-safe extraction into immutable release directories,
atomic pointer switching, user-data preservation, restart gating, and rollback recovery.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import threading
from typing import Any, Callable, Dict, List, Optional
import urllib.parse
import uuid
import zipfile

import httpx

from pei.official_trust_roots import TrustRootRing, get_embedded_trust_ring, verify_manifest_signature
from pei.official_update_manager import CrossProcessFileLock, _atomic_write_json

from .compatibility import CompatibilityResolver, current_platform_arch
from .models import (
    CHANNEL_DESKTOP,
    CHANNEL_DISPLAY_NAMES,
    STATUS_DOWNLOADING,
    STATUS_FAILED,
    STATUS_INSTALLING,
    STATUS_RECOVERY_AVAILABLE,
    STATUS_RESTART_REQUIRED,
    STATUS_UP_TO_DATE,
    STATUS_UPDATE_AVAILABLE,
    STATUS_VERIFYING,
    ChannelUpdateRecord,
    CompatibilityDependency,
    compare_versions,
    is_prerelease_version,
    parse_version_tuple,
    utc_now_iso,
    validate_https_url,
    validate_single_filename,
)


DEFAULT_DESKTOP_MAX_BYTES = 128 * 1024 * 1024  # 128 MiB cap
_MAX_JSON_BYTES = 4 * 1024 * 1024
_MAX_ZIP_FILES = 4000
_MAX_ZIP_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
_GITHUB_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class DesktopUpdateError(RuntimeError):
    """Raised when Desktop release discovery, verification, or atomic install fails."""


def resolve_active_desktop_source_dir(
    app_root: Path,
    *,
    desktop_root: Optional[Path] = None,
    trust_ring: Optional[TrustRootRing] = None,
) -> Optional[Path]:
    """
    When running outside a live developer `.git` checkout, verify `active_desktop_release.json`
    and its Ed25519 signature, returning the active release's `01_SOURCE_CODE` directory if valid.
    """
    if (Path(app_root) / ".git").exists():
        return None
    d_root = Path(desktop_root) if desktop_root is not None else (Path.home() / ".devforge" / "desktop_runtime")
    ptr_path = d_root / "active_desktop_release.json"
    if not ptr_path.is_file():
        return None
    try:
        ptr = json.loads(ptr_path.read_text(encoding="utf-8"))
        rel_id = validate_single_filename(str(ptr.get("active_release_id") or ""))
        releases_root = (d_root / "releases").resolve()
        rel_dir = (releases_root / rel_id).resolve()
        if rel_dir.parent != releases_root or not rel_dir.is_dir():
            return None
        man = json.loads((rel_dir / "desktop_manifest.json").read_text(encoding="utf-8"))
        sig = (rel_dir / "desktop_manifest.json.sig").read_text(encoding="utf-8").strip()
        if str(man.get("channel_id") or "") != CHANNEL_DESKTOP:
            return None
        ring = trust_ring if trust_ring is not None else get_embedded_trust_ring()
        verify_manifest_signature(man, sig, trust_ring=ring)
        src_dir = rel_dir / "01_SOURCE_CODE"
        return src_dir if src_dir.is_dir() else rel_dir
    except Exception:
        return None


def _safe_extract_zip(zip_path: Path, dest_dir: Path) -> List[str]:
    """Safely unpack a verified Desktop archive blocking zip-slip, absolute paths, and symlinks."""
    dest_resolved = dest_dir.resolve()
    dest_resolved.mkdir(parents=True, exist_ok=True)
    extracted: List[str] = []
    total_uncompressed = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > _MAX_ZIP_FILES:
            raise DesktopUpdateError(f"Desktop archive exceeds max entry limit ({len(infos)} > {_MAX_ZIP_FILES}).")
        for info in infos:
            # Block POSIX symlinks stored in external_attr upper mode bits
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise DesktopUpdateError(f"Blocked symlink entry inside Desktop archive: {info.filename!r}")
            raw_name = str(info.filename or "").replace("\\", "/")
            if not raw_name or raw_name.startswith("/") or ":" in raw_name:
                raise DesktopUpdateError(f"Unsafe absolute or drive path in Desktop archive: {info.filename!r}")
            parts = [p for p in raw_name.split("/") if p]
            if any(p in (".", "..") for p in parts):
                raise DesktopUpdateError(f"Path traversal rejected in Desktop archive: {info.filename!r}")
            if not parts:
                continue
            target = (dest_resolved / Path(*parts)).resolve()
            if not str(target).startswith(str(dest_resolved) + os.sep) and target != dest_resolved:
                raise DesktopUpdateError(f"Extraction escaped target directory: {info.filename!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    total_uncompressed += len(chunk)
                    if total_uncompressed > _MAX_ZIP_UNCOMPRESSED_BYTES:
                        raise DesktopUpdateError("Desktop archive uncompressed payload exceeds 256 MiB limit.")
                    out.write(chunk)
            extracted.append("/".join(parts))
    return extracted


def _http_get_json_validated(
    url: str,
    *,
    allow_loopback_http: bool = False,
    timeout_s: float = 15.0,
    headers: Optional[Dict[str, str]] = None,
) -> Optional[Any]:
    cur = validate_https_url(url, allow_loopback_http=allow_loopback_http)
    with httpx.Client(timeout=timeout_s, headers=headers or {"User-Agent": "DevForge-Desktop-Updater/1.0"}) as client:
        for _ in range(4):
            resp = client.get(cur, follow_redirects=False)
            if resp.status_code == 404:
                return None
            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("location") or ""
                cur = validate_https_url(urllib.parse.urljoin(cur, loc), allow_loopback_http=allow_loopback_http)
                continue
            resp.raise_for_status()
            raw_bytes = resp.content
            if len(raw_bytes) > _MAX_JSON_BYTES:
                raise DesktopUpdateError(f"Release JSON response exceeds {_MAX_JSON_BYTES} bytes limit.")
            return json.loads(raw_bytes.decode("utf-8"))
    raise DesktopUpdateError(f"Too many redirects fetching {url!r}")


def _http_download_bounded(
    url: str,
    dest_path: Path,
    *,
    allow_loopback_http: bool = False,
    timeout_s: float = 30.0,
    max_bytes: int = DEFAULT_DESKTOP_MAX_BYTES,
) -> Path:
    cur = validate_https_url(url, allow_loopback_http=allow_loopback_http)
    part = dest_path.with_name(f"{dest_path.name}.part")
    if part.exists():
        part.unlink()
    total = 0
    try:
        with httpx.Client(timeout=timeout_s, headers={"User-Agent": "DevForge-Desktop-Updater/1.0"}) as client:
            for _ in range(4):
                with client.stream("GET", cur, follow_redirects=False) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location") or ""
                        cur = validate_https_url(
                            urllib.parse.urljoin(cur, loc), allow_loopback_http=allow_loopback_http
                        )
                        continue
                    resp.raise_for_status()
                    with open(part, "wb") as fh:
                        for chunk in resp.iter_bytes(chunk_size=65536):
                            total += len(chunk)
                            if total > max_bytes:
                                raise DesktopUpdateError(f"Desktop download exceeded {max_bytes} bytes limit.")
                            fh.write(chunk)
                        fh.flush()
                    part.replace(dest_path)
                    return dest_path
            raise DesktopUpdateError(f"Exceeded max redirects downloading {url!r}")
    except Exception:
        if part.exists():
            try:
                part.unlink()
            except OSError:
                pass
        raise


@dataclass(frozen=True)
class DesktopReleaseCandidate:
    release_id: str
    desktop_version: str
    monotonic_revision: int
    stability_channel: str
    security_critical: bool
    release_notes: str
    published_at_utc: str
    key_id: str
    bundle_filename: str
    bundle_sha256: str
    bundle_url: str
    manifest_url: str
    signature_url: str
    manifest_dict: Dict[str, Any]
    signature_b64: str
    compatibility: CompatibilityDependency
    source_kind: str  # "github_releases" | "http_manifest" | "local_directory"
    source_dir: Optional[Path] = None


class DesktopUpdateAdapter:
    """
    Complete Workstream A Desktop update lifecycle manager:
    discovery -> signature & hash verification -> compatibility check -> staged unpacking ->
    startup validation -> atomic immutable pointer switch -> restart flag & rollback.
    """

    def __init__(
        self,
        *,
        desktop_root: Optional[Path] = None,
        app_root: Optional[Path] = None,
        current_version: Optional[str] = None,
        trust_ring: Optional[TrustRootRing] = None,
        github_repo: str = "anassiddiqui786p-code/devforge",
        api_base: str = "https://api.github.com",
        index_url: Optional[str] = None,
        mirror_dir: Optional[Path] = None,
        allow_loopback_http: bool = False,
        startup_validator: Optional[Callable[[Path, Dict[str, Any]], None]] = None,
    ) -> None:
        try:
            from desktop.version import DESKTOP_APP_VERSION
        except ImportError:
            DESKTOP_APP_VERSION = "0.6.0"

        self.desktop_root = Path(desktop_root) if desktop_root is not None else (Path.home() / ".devforge" / "desktop_runtime")
        self.releases_dir = self.desktop_root / "releases"
        self.staging_dir = self.desktop_root / "staging"
        self.pointer_path = self.desktop_root / "active_desktop_release.json"
        self.app_root = Path(app_root) if app_root is not None else Path(__file__).resolve().parents[2]
        self.base_version = str(current_version or DESKTOP_APP_VERSION)
        self.trust_ring = trust_ring
        self.github_repo = str(github_repo or "anassiddiqui786p-code/devforge").strip()
        self.api_base = str(api_base or "https://api.github.com").rstrip("/")
        self.index_url = str(index_url).strip() if index_url else None
        self.mirror_dir = Path(mirror_dir) if mirror_dir else None
        self.allow_loopback_http = bool(allow_loopback_http)
        self.startup_validator = startup_validator
        self._lock = threading.RLock()
        self._os_lock_path = self.desktop_root / ".desktop_update.lock"

    def _effective_trust_ring(self) -> TrustRootRing:
        return self.trust_ring if self.trust_ring is not None else get_embedded_trust_ring()

    def read_active_pointer(self) -> Optional[Dict[str, Any]]:
        if not self.pointer_path.is_file():
            return None
        try:
            raw = json.loads(self.pointer_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else None
        except Exception:
            return None

    def get_installed_version(self) -> str:
        ptr = self.read_active_pointer()
        if ptr and ptr.get("desktop_version"):
            return str(ptr["desktop_version"])
        return self.base_version

    def get_installed_revision(self) -> int:
        ptr = self.read_active_pointer()
        if ptr and ptr.get("monotonic_revision") is not None:
            return int(ptr["monotonic_revision"])
        return 0

    def is_source_git_checkout(self) -> bool:
        return (self.app_root / ".git").exists()

    def _validate_manifest_and_sig(
        self,
        manifest: Dict[str, Any],
        sig_b64: str,
    ) -> None:
        if not isinstance(manifest, dict):
            raise DesktopUpdateError("Desktop manifest must be a JSON object.")
        if str(manifest.get("channel_id") or "") != CHANNEL_DESKTOP:
            raise DesktopUpdateError(f"Manifest channel_id mismatch: {manifest.get('channel_id')!r}")
        for req in ("desktop_version", "monotonic_revision", "bundle_filename", "bundle_sha256", "key_id"):
            if not manifest.get(req) and manifest.get(req) != 0:
                raise DesktopUpdateError(f"Desktop manifest missing required field {req!r}.")
        validate_single_filename(str(manifest["bundle_filename"]))
        validate_single_filename(str(manifest.get("release_id") or f"desktop_v{manifest['desktop_version']}_r{manifest['monotonic_revision']}"))
        verify_manifest_signature(manifest, sig_b64, trust_ring=self._effective_trust_ring())

    def _candidate_from_manifest(
        self,
        manifest: Dict[str, Any],
        sig_b64: str,
        *,
        bundle_url: str,
        manifest_url: str,
        signature_url: str,
        source_kind: str,
        source_dir: Optional[Path] = None,
    ) -> DesktopReleaseCandidate:
        self._validate_manifest_and_sig(manifest, sig_b64)
        ver = validate_single_filename(str(manifest["desktop_version"]))
        rev = int(manifest["monotonic_revision"])
        rel_id = validate_single_filename(str(manifest.get("release_id") or f"desktop_v{ver}_r{rev}"))
        stab = str(manifest.get("stability_channel") or ("beta" if is_prerelease_version(ver) else "stable")).lower()
        compat = CompatibilityDependency.from_dict(manifest.get("compatibility"))
        if manifest.get("supported_platforms") and not manifest.get("compatibility"):
            compat.supported_platforms = list(manifest["supported_platforms"])
        if manifest.get("supported_arches") and not manifest.get("compatibility"):
            compat.supported_arches = list(manifest["supported_arches"])
        return DesktopReleaseCandidate(
            release_id=rel_id,
            desktop_version=ver,
            monotonic_revision=rev,
            stability_channel=stab,
            security_critical=bool(manifest.get("security_critical", False)),
            release_notes=str(manifest.get("release_notes") or manifest.get("changelog_summary") or ""),
            published_at_utc=str(manifest.get("created_at_utc") or utc_now_iso()),
            key_id=str(manifest.get("key_id") or ""),
            bundle_filename=validate_single_filename(str(manifest["bundle_filename"])),
            bundle_sha256=str(manifest["bundle_sha256"]).lower(),
            bundle_url=bundle_url,
            manifest_url=manifest_url,
            signature_url=signature_url,
            manifest_dict=manifest,
            signature_b64=sig_b64.strip(),
            compatibility=compat,
            source_kind=source_kind,
            source_dir=source_dir,
        )

    def discover_latest(self, *, stability: str = "stable") -> Optional[DesktopReleaseCandidate]:
        want_beta = str(stability or "stable").lower() == "beta"

        if self.mirror_dir is not None:
            if not self.mirror_dir.is_dir():
                return None
            dirs = [self.mirror_dir] + sorted((d for d in self.mirror_dir.iterdir() if d.is_dir()), key=lambda p: p.name)
            candidates: List[DesktopReleaseCandidate] = []
            last_err: Optional[Exception] = None
            saw_manifest = False
            for d in dirs:
                mp = d / "desktop_manifest.json"
                sp = d / "desktop_manifest.json.sig"
                if not mp.is_file() or not sp.is_file():
                    continue
                saw_manifest = True
                try:
                    man = json.loads(mp.read_text(encoding="utf-8"))
                    sig = sp.read_text(encoding="utf-8").strip()
                    cand = self._candidate_from_manifest(
                        man,
                        sig,
                        bundle_url=str((d / str(man["bundle_filename"])).resolve()),
                        manifest_url=str(mp.resolve()),
                        signature_url=str(sp.resolve()),
                        source_kind="local_directory",
                        source_dir=d,
                    )
                    if not want_beta and cand.stability_channel != "stable":
                        continue
                    candidates.append(cand)
                except Exception as exc:
                    last_err = exc
                    continue
            if not candidates:
                if saw_manifest and last_err is not None:
                    raise last_err
                return None
            return max(candidates, key=lambda c: (c.monotonic_revision, parse_version_tuple(c.desktop_version)))

        if self.index_url:
            doc = _http_get_json_validated(self.index_url, allow_loopback_http=self.allow_loopback_http)
            if not doc or not isinstance(doc, dict):
                return None
            man_url = validate_https_url(str(doc["manifest_url"]), allow_loopback_http=self.allow_loopback_http)
            sig_url = validate_https_url(str(doc["signature_url"]), allow_loopback_http=self.allow_loopback_http)
            bun_url = validate_https_url(str(doc["bundle_url"]), allow_loopback_http=self.allow_loopback_http)
            man = _http_get_json_validated(man_url, allow_loopback_http=self.allow_loopback_http)
            with tempfile.TemporaryDirectory() as td:
                sig_p = Path(td) / "desktop_manifest.json.sig"
                _http_download_bounded(sig_url, sig_p, allow_loopback_http=self.allow_loopback_http, max_bytes=4096)
                sig = sig_p.read_text(encoding="utf-8").strip()
            cand = self._candidate_from_manifest(
                man,
                sig,
                bundle_url=bun_url,
                manifest_url=man_url,
                signature_url=sig_url,
                source_kind="http_manifest",
            )
            if not want_beta and cand.stability_channel != "stable":
                return None
            return cand

        # GitHub Releases API discovery: look for desktop-v* or desktop_manifest.json releases
        if not _GITHUB_SLUG_RE.match(self.github_repo):
            return None
        owner, repo = self.github_repo.split("/", 1)
        rel_list = _http_get_json_validated(
            f"{self.api_base}/repos/{owner}/{repo}/releases?per_page=15",
            allow_loopback_http=self.allow_loopback_http,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "DevForge-Desktop-Updater/1.0"},
        )
        if not isinstance(rel_list, list):
            return None
        candidates = []
        for rel in rel_list:
            if not isinstance(rel, dict) or rel.get("draft"):
                continue
            if rel.get("prerelease") and not want_beta:
                continue
            assets = {str(a.get("name") or ""): a for a in (rel.get("assets") or [])}
            man_a = assets.get("desktop_manifest.json")
            sig_a = assets.get("desktop_manifest.json.sig")
            if not man_a or not sig_a:
                continue
            man_url = str(man_a["browser_download_url"])
            sig_url = str(sig_a["browser_download_url"])
            man = _http_get_json_validated(man_url, allow_loopback_http=self.allow_loopback_http)
            if not isinstance(man, dict):
                continue
            bun_name = str(man.get("bundle_filename") or "")
            bun_a = assets.get(bun_name)
            if not bun_a:
                continue
            with tempfile.TemporaryDirectory() as td:
                sig_p = Path(td) / "desktop_manifest.json.sig"
                _http_download_bounded(sig_url, sig_p, allow_loopback_http=self.allow_loopback_http, max_bytes=4096)
                sig = sig_p.read_text(encoding="utf-8").strip()
            cand = self._candidate_from_manifest(
                man,
                sig,
                bundle_url=str(bun_a["browser_download_url"]),
                manifest_url=man_url,
                signature_url=sig_url,
                source_kind="github_releases",
            )
            if not want_beta and cand.stability_channel != "stable":
                continue
            candidates.append(cand)
        if not candidates:
            return None
        return max(candidates, key=lambda c: c.monotonic_revision)

    def check_for_updates(
        self,
        *,
        stability: str = "stable",
        installed_mcp_version: str = "0.6.0",
    ) -> ChannelUpdateRecord:
        plat, arch = current_platform_arch()
        installed_ver = self.get_installed_version()
        ptr = self.read_active_pointer()
        recovery_avail = bool(ptr and ptr.get("previous_release_id"))
        install_ctx = "Managed Desktop Runtime" if ptr else ("Developer Workspace" if self.is_source_git_checkout() else "Standalone Desktop")
        try:
            cand = self.discover_latest(stability=stability)
        except Exception as exc:
            return ChannelUpdateRecord(
                channel_id=CHANNEL_DESKTOP,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_DESKTOP],
                installed_version=installed_ver,
                platform=plat,
                arch=arch,
                stability_channel=stability,
                status=STATUS_FAILED,
                install_status="check_failed",
                status_detail="Unable to check Desktop updates right now (working offline).",
                last_successful_check_utc="",
                error_details=str(exc),
                recovery_available=recovery_avail,
                install_context=install_ctx,
            )

        now_ts = utc_now_iso()
        if cand is None:
            return ChannelUpdateRecord(
                channel_id=CHANNEL_DESKTOP,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_DESKTOP],
                installed_version=installed_ver,
                available_version=installed_ver,
                platform=plat,
                arch=arch,
                stability_channel=stability,
                status=STATUS_UP_TO_DATE,
                install_status="up_to_date",
                progress_pct=100,
                status_detail="No newer Desktop release published on channel.",
                last_successful_check_utc=now_ts,
                recovery_available=recovery_avail,
                install_context=install_ctx,
            )

        compat = CompatibilityResolver.evaluate_channel_release(
            CHANNEL_DESKTOP,
            cand.compatibility,
            installed_desktop_version=installed_ver,
            installed_mcp_version=installed_mcp_version,
            host_platform=plat,
            host_arch=arch,
        )
        installed_rev = self.get_installed_revision()
        is_newer = (compare_versions(cand.desktop_version, installed_ver) > 0) or (
            cand.monotonic_revision > installed_rev and compare_versions(cand.desktop_version, installed_ver) >= 0
        )
        pending_restart = bool(ptr and ptr.get("pending_restart", False))
        status = STATUS_RESTART_REQUIRED if pending_restart else (STATUS_UPDATE_AVAILABLE if is_newer else STATUS_UP_TO_DATE)
        detail = (
            f"Restart DevForge Desktop to finish activating v{installed_ver}."
            if pending_restart
            else (
                f"Version {cand.desktop_version} ready to download & verify."
                if is_newer
                else f"Desktop v{installed_ver} is up to date."
            )
        )
        return ChannelUpdateRecord(
            channel_id=CHANNEL_DESKTOP,
            display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_DESKTOP],
            installed_version=installed_ver,
            available_version=cand.desktop_version,
            release_id=cand.release_id,
            release_date_utc=cand.published_at_utc,
            release_notes=cand.release_notes,
            platform=plat,
            arch=arch,
            stability_channel=cand.stability_channel,
            security_critical=cand.security_critical,
            compatibility=cand.compatibility.to_dict(),
            compatibility_status=compat["status"],
            compatibility_message=compat["summary"],
            artifact_location=cand.bundle_url,
            artifact_sha256=cand.bundle_sha256,
            signature_info={
                "verified": True,
                "signature_algorithm": "Ed25519",
                "key_id": cand.key_id,
                "manifest": cand.manifest_dict,
                "signature_b64": cand.signature_b64,
            },
            status=status,
            install_status="pending_restart" if pending_restart else ("available" if is_newer else "installed"),
            progress_pct=0 if is_newer else 100,
            status_detail=detail,
            last_successful_check_utc=now_ts,
            recovery_available=recovery_avail,
            restart_required=pending_restart,
            install_context=install_ctx,
            extra={"monotonic_revision": cand.monotonic_revision, "source_kind": cand.source_kind},
        )

    def _validate_staged_desktop(self, stage_dir: Path, cand: DesktopReleaseCandidate) -> None:
        meta_p = stage_dir / "desktop_release_metadata.json"
        if meta_p.is_file():
            meta = json.loads(meta_p.read_text(encoding="utf-8"))
            if str(meta.get("desktop_version") or "") != cand.desktop_version:
                raise DesktopUpdateError("Staged desktop_release_metadata.json version mismatch.")
        entry_candidates = [
            stage_dir / "devforge_desktop.py",
            stage_dir / "01_SOURCE_CODE" / "desktop" / "ui_app.py",
            stage_dir / "desktop_app_stub.py",
        ]
        if not any(p.is_file() for p in entry_candidates):
            raise DesktopUpdateError("Staged Desktop release missing valid application entrypoint files.")
        if self.startup_validator is not None:
            try:
                self.startup_validator(stage_dir, cand.manifest_dict)
            except DesktopUpdateError:
                raise
            except Exception as exc:
                raise DesktopUpdateError(f"Staged Desktop startup validation failed: {exc}") from exc

    def download_and_install(
        self,
        *,
        stability: str = "stable",
        installed_mcp_version: str = "0.6.0",
        progress_cb: Optional[Callable[[str, int, str], None]] = None,
    ) -> Dict[str, Any]:
        """Execute full verified Desktop update pipeline into immutable staged runtime."""
        def _emit(st: str, pct: int, msg: str) -> None:
            if progress_cb is not None:
                progress_cb(st, pct, msg)

        with self._lock, CrossProcessFileLock(self._os_lock_path):
            _emit(STATUS_VERIFYING, 10, "Checking release metadata and Ed25519 signature...")
            cand = self.discover_latest(stability=stability)
            if cand is None:
                raise DesktopUpdateError("No compatible Desktop release available.")

            installed_ver = self.get_installed_version()
            installed_rev = self.get_installed_revision()
            if compare_versions(cand.desktop_version, installed_ver) < 0 or (
                installed_rev > 0 and cand.monotonic_revision <= installed_rev
            ):
                raise DesktopUpdateError(
                    f"Downgrade or duplicate release rejected ({cand.desktop_version} r{cand.monotonic_revision} <= {installed_ver} r{installed_rev})."
                )

            plat, arch = current_platform_arch()
            compat = CompatibilityResolver.evaluate_channel_release(
                CHANNEL_DESKTOP,
                cand.compatibility,
                installed_desktop_version=installed_ver,
                installed_mcp_version=installed_mcp_version,
                host_platform=plat,
                host_arch=arch,
            )
            if not compat["compatible"]:
                raise DesktopUpdateError(f"Desktop compatibility check failed: {compat['summary']}")

            self.desktop_root.mkdir(parents=True, exist_ok=True)
            self.staging_dir.mkdir(parents=True, exist_ok=True)
            tx_dir = self.staging_dir / f"tx_{uuid.uuid4().hex[:12]}"
            tx_dir.mkdir(parents=True, exist_ok=True)
            try:
                _emit(STATUS_DOWNLOADING, 30, f"Downloading {cand.bundle_filename}...")
                dl_archive = tx_dir / cand.bundle_filename
                if cand.source_kind == "local_directory":
                    shutil.copy2(Path(cand.bundle_url), dl_archive)
                else:
                    _http_download_bounded(
                        cand.bundle_url,
                        dl_archive,
                        allow_loopback_http=self.allow_loopback_http,
                    )

                _emit(STATUS_VERIFYING, 55, "Verifying bundle SHA-256 checksum & Ed25519 trust...")
                actual_sha = hashlib.sha256(dl_archive.read_bytes()).hexdigest().lower()
                if actual_sha != cand.bundle_sha256:
                    raise DesktopUpdateError(
                        f"CHECKSUM_MISMATCH on {cand.bundle_filename}: expected {cand.bundle_sha256}, got {actual_sha}"
                    )

                _emit(STATUS_INSTALLING, 75, "Unpacking verified Desktop release immutably...")
                app_stage = tx_dir / "app"
                extracted_files = _safe_extract_zip(dl_archive, app_stage)
                (app_stage / "desktop_manifest.json").write_text(
                    json.dumps(cand.manifest_dict, indent=2, sort_keys=True), encoding="utf-8"
                )
                (app_stage / "desktop_manifest.json.sig").write_text(cand.signature_b64 + "\n", encoding="utf-8")

                self._validate_staged_desktop(app_stage, cand)

                self.releases_dir.mkdir(parents=True, exist_ok=True)
                safe_rel_id = validate_single_filename(cand.release_id)
                releases_resolved = self.releases_dir.resolve()
                dest_dir = (releases_resolved / safe_rel_id).resolve()
                if dest_dir.parent != releases_resolved:
                    raise DesktopUpdateError(f"Release directory path escape rejected: {cand.release_id!r}")
                prev = self.read_active_pointer()
                active_id = str(prev.get("active_release_id") or "") if prev else ""
                if dest_dir.exists():
                    if safe_rel_id == active_id:
                        safe_rel_id = validate_single_filename(f"{safe_rel_id}_{uuid.uuid4().hex[:6]}")
                        dest_dir = (releases_resolved / safe_rel_id).resolve()
                    else:
                        shutil.rmtree(dest_dir, ignore_errors=True)
                        if dest_dir.exists():
                            safe_rel_id = validate_single_filename(f"{safe_rel_id}_{uuid.uuid4().hex[:6]}")
                            dest_dir = (releases_resolved / safe_rel_id).resolve()
                os.replace(str(app_stage), str(dest_dir))

                prev_id = prev.get("active_release_id") if prev else None
                rb_hist = list(prev.get("rollback_history") or []) if prev else []
                if prev_id and prev_id not in rb_hist:
                    rb_hist.append(prev_id)

                ptr_doc = {
                    "schema_version": 1,
                    "active_release_id": safe_rel_id,
                    "desktop_version": cand.desktop_version,
                    "monotonic_revision": cand.monotonic_revision,
                    "key_id": cand.key_id,
                    "release_dir": str(dest_dir),
                    "previous_release_id": prev_id,
                    "rollback_history": rb_hist[-5:],
                    "pending_restart": True,
                    "installed_at_utc": utc_now_iso(),
                    "file_count": len(extracted_files),
                }
                _atomic_write_json(self.pointer_path, ptr_doc)
                _emit(STATUS_RESTART_REQUIRED, 100, f"Desktop v{cand.desktop_version} installed; restart required.")
                return {
                    "installed": True,
                    "release_id": cand.release_id,
                    "desktop_version": cand.desktop_version,
                    "monotonic_revision": cand.monotonic_revision,
                    "previous_release_id": prev_id,
                    "restart_required": True,
                    "recovery_available": bool(prev_id),
                    "release_dir": str(dest_dir),
                    "compatibility": compat,
                }
            finally:
                if tx_dir.exists():
                    shutil.rmtree(tx_dir, ignore_errors=True)

    def clear_restart_flag(self) -> None:
        with self._lock, CrossProcessFileLock(self._os_lock_path):
            ptr = self.read_active_pointer()
            if ptr and ptr.get("pending_restart"):
                ptr["pending_restart"] = False
                _atomic_write_json(self.pointer_path, ptr)

    def rollback(self, *, target_release_id: Optional[str] = None) -> Dict[str, Any]:
        """Atomically restore the previous immutable Desktop release without touching personal user data."""
        with self._lock, CrossProcessFileLock(self._os_lock_path):
            cur = self.read_active_pointer()
            if not cur:
                raise DesktopUpdateError("No active Desktop release pointer available for rollback.")
            target_id = target_release_id or cur.get("previous_release_id")
            if not target_id:
                raise DesktopUpdateError("No previous Desktop release retained for rollback.")
            safe_target_id = validate_single_filename(str(target_id))
            releases_resolved = self.releases_dir.resolve()
            rel_dir = (releases_resolved / safe_target_id).resolve()
            if rel_dir.parent != releases_resolved:
                raise DesktopUpdateError(f"Rollback path escape rejected: {target_id!r}")
            mp = rel_dir / "desktop_manifest.json"
            sp = rel_dir / "desktop_manifest.json.sig"
            if not rel_dir.is_dir() or not mp.is_file() or not sp.is_file():
                raise DesktopUpdateError(f"Previous Desktop release integrity files missing in {rel_dir}")
            man = json.loads(mp.read_text(encoding="utf-8"))
            sig = sp.read_text(encoding="utf-8").strip()
            self._validate_manifest_and_sig(man, sig)

            new_hist = [h for h in (cur.get("rollback_history") or []) if h != target_id]
            ptr_doc = {
                "schema_version": 1,
                "active_release_id": str(target_id),
                "desktop_version": str(man["desktop_version"]),
                "monotonic_revision": int(man["monotonic_revision"]),
                "key_id": str(man["key_id"]),
                "release_dir": str(rel_dir),
                "previous_release_id": cur.get("active_release_id"),
                "rollback_history": new_hist[-5:],
                "pending_restart": True,
                "installed_at_utc": utc_now_iso(),
            }
            _atomic_write_json(self.pointer_path, ptr_doc)
            return {
                "rolled_back": True,
                "active_release_id": str(target_id),
                "desktop_version": str(man["desktop_version"]),
                "monotonic_revision": int(man["monotonic_revision"]),
                "restored_from": cur.get("active_release_id"),
                "restart_required": True,
            }
