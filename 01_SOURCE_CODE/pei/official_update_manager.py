"""
DEVFORGE MCP-06 Track I (T1-4) — Windows-Safe Atomic Official Knowledge Update Manager

Implements:
  - Immutable release directories (`~/.devforge/official/releases/v<ver>_r<rev>/`)
  - Staging verification (Ed25519 signature, SHA-256, schema compatibility, `?mode=ro` PRAGMA integrity_check, FTS5 smoke read)
  - Monotonic anti-downgrade guard
  - Windows-safe atomic pointer switch (`active_release.json` via flush + fsync + `os.replace`)
  - Crash recovery cleanup for abandoned `staging/` and `.tmp` pointer files
  - Concurrent-reader safe best-effort GC (survives Windows `WinError 32` open locks)
  - Verified rollback to previous signed immutable release
  - Hot-reloadable `OfficialKnowledgeHolder` respecting trust-root revocations
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import threading
import time
import uuid
import zipfile
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if os.name == "nt":
    import msvcrt
else:
    import fcntl

if TYPE_CHECKING:
    from .official_distribution import DistributionChannel

from .official_trust_roots import (
    TrustRootError,
    TrustRootRing,
    get_embedded_trust_ring,
    verify_manifest_signature,
)

SUPPORTED_KB_FORMAT_VERSION = 1
DEFAULT_DEVFORGE_APP_VERSION = "0.6.1"

_FORBIDDEN_LAYER_A_FALLBACK = frozenset(
    {
        "mcp_capture_sessions",
        "mcp_session_events",
        "mcp_audit_log",
        "k7_training_jobs",
        "historical_episodes",
    }
)


class OfficialUpdateError(Exception):
    """Base error for Official Knowledge Update Manager failures."""


class DowngradeRejectedError(OfficialUpdateError):
    """Raised when an update attempts a silent downgrade (`new_rev <= current_rev`)."""


class IncompatibleBundleError(OfficialUpdateError):
    """Raised when bundle schema/version requires upgrading the DevForge application first."""


class RollbackUnavailableError(OfficialUpdateError):
    """Raised when no verified previous release exists for rollback."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_official_root_dir() -> Path:
    env_val = str(os.environ.get("DEVFORGE_OFFICIAL_ROOT") or "").strip()
    if env_val:
        return Path(env_val)
    return Path.home() / ".devforge" / "official"


def _parse_semver(ver: str) -> Tuple[int, ...]:
    parts: List[int] = []
    for tok in str(ver or "").strip().lstrip("vV").split("."):
        num = ""
        for ch in tok:
            if ch.isdigit():
                num += ch
            else:
                break
        parts.append(int(num or 0))
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


_PROCESS_THREAD_LOCKS_GUARD = threading.Lock()
_PROCESS_THREAD_LOCKS: Dict[str, threading.RLock] = {}
_LOCK_HELD_DEPTH = threading.local()


def _get_process_thread_lock(lock_path: Path) -> threading.RLock:
    key = str(lock_path.resolve()).lower()
    with _PROCESS_THREAD_LOCKS_GUARD:
        lock = _PROCESS_THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PROCESS_THREAD_LOCKS[key] = lock
        return lock


class CrossProcessFileLock:
    """
    Reentrant per-thread + OS cross-process advisory file lock (`msvcrt.locking` on Windows,
    `fcntl.flock` on POSIX) preventing lost updates and Windows `WinError 5` races.
    """

    def __init__(self, lock_path: Path, timeout_s: float = 15.0) -> None:
        self.lock_path = Path(lock_path)
        self.timeout_s = max(0.5, float(timeout_s))
        self._thread_lock = _get_process_thread_lock(self.lock_path)
        self._fh: Optional[Any] = None
        self._reentrant_outer = False

    def __enter__(self) -> "CrossProcessFileLock":
        self._thread_lock.acquire()
        key = str(self.lock_path.resolve()).lower()
        depths = getattr(_LOCK_HELD_DEPTH, "counts", None)
        if depths is None:
            depths = {}
            _LOCK_HELD_DEPTH.counts = depths
        if depths.get(key, 0) > 0:
            depths[key] += 1
            self._reentrant_outer = True
            return self

        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(self.lock_path, "a+b")
        try:
            if os.name == "nt":
                fh.seek(0, os.SEEK_END)
                if fh.tell() == 0:
                    fh.write(b"0")
                    fh.flush()
            deadline = time.monotonic() + self.timeout_s
            while True:
                try:
                    if os.name == "nt":
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError as exc:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring lock {self.lock_path}: {exc}") from exc
                    time.sleep(0.015)
            self._fh = fh
            depths[key] = 1
            return self
        except Exception:
            try:
                fh.close()
            except OSError:
                pass
            self._thread_lock.release()
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        key = str(self.lock_path.resolve()).lower()
        depths = getattr(_LOCK_HELD_DEPTH, "counts", {})
        try:
            if self._reentrant_outer:
                depths[key] = max(0, depths.get(key, 1) - 1)
            else:
                depths[key] = 0
                if self._fh is not None:
                    try:
                        if os.name == "nt":
                            self._fh.seek(0)
                            msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
                    except OSError:
                        pass
                    try:
                        self._fh.close()
                    except OSError:
                        pass
                    self._fh = None
        finally:
            self._thread_lock.release()


def _atomic_write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}")
    raw = json.dumps(payload, indent=2, sort_keys=True)
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        for attempt in range(6):
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.01 * (attempt + 1))
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _safe_rmtree(path: Path) -> bool:
    """Best-effort directory cleanup that never fails if a concurrent Windows reader locks a file."""
    if not path.exists():
        return True
    try:
        shutil.rmtree(path)
        return True
    except (PermissionError, OSError):
        return False


@dataclass(frozen=True)
class ActiveReleasePointer:
    schema_version: int
    active_release_id: str
    active_db_relpath: str
    kb_release_version: str
    monotonic_revision: int
    key_id: str
    previous_release_id: Optional[str]
    rollback_history: List[str]
    updated_at_utc: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class OfficialKnowledgeUpdateManager:
    """Windows-safe atomic installer, crash-recovery cleaner, and rollback manager for Layer A."""

    def __init__(
        self,
        official_root: Optional[Path] = None,
        *,
        trust_ring: Optional[TrustRootRing] = None,
        supported_kb_format_version: int = SUPPORTED_KB_FORMAT_VERSION,
        app_version: str = DEFAULT_DEVFORGE_APP_VERSION,
    ) -> None:
        self.official_root = Path(official_root) if official_root is not None else default_official_root_dir()
        self.releases_dir = self.official_root / "releases"
        self.staging_dir = self.official_root / "staging"
        self.pointer_path = self.official_root / "active_release.json"
        self.history_path = self.official_root / "update_history.json"
        self.trust_ring = trust_ring
        self.supported_kb_format_version = int(supported_kb_format_version)
        self.app_version = str(app_version)
        self._lock = threading.RLock()
        self._os_lock_path = self.official_root / ".official_update.lock"

    def _check_app_version_bounds(self, manifest: Dict[str, Any]) -> None:
        cur_v = _parse_semver(self.app_version)
        min_raw = str(manifest.get("min_devforge_version") or "").strip()
        if min_raw and cur_v < _parse_semver(min_raw):
            raise IncompatibleBundleError(
                f"APP_UPGRADE_REQUIRED: bundle requires DevForge >= {min_raw}, current is {self.app_version}."
            )
        max_raw = str(manifest.get("max_devforge_version") or "").strip()
        if max_raw and cur_v > _parse_semver(max_raw):
            raise IncompatibleBundleError(
                f"BUNDLE_INCOMPATIBLE: bundle supports DevForge <= {max_raw}, current is {self.app_version}."
            )

    def _append_history(
        self,
        *,
        action: str,
        status: str,
        release_id: str = "",
        kb_release_version: str = "",
        monotonic_revision: int = 0,
        source_mode: str = "offline_local",
        key_id: str = "",
        error: str = "",
    ) -> None:
        try:
            with self._lock, CrossProcessFileLock(self._os_lock_path):
                hist = self.get_update_history()
                hist.append(
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "action": action,
                        "status": status,
                        "release_id": release_id,
                        "kb_release_version": kb_release_version,
                        "monotonic_revision": int(monotonic_revision),
                        "source_mode": source_mode,
                        "key_id": key_id,
                        "error": error[:400],
                    }
                )
                _atomic_write_json(self.history_path, {"entries": hist[-50:]})
        except OSError:
            pass

    def get_update_history(self) -> List[Dict[str, Any]]:
        if not self.history_path.is_file():
            return []
        try:
            raw = json.loads(self.history_path.read_text(encoding="utf-8"))
            entries = raw.get("entries") if isinstance(raw, dict) else []
            return list(entries) if isinstance(entries, list) else []
        except Exception:
            return []

    def get_sync_report(self) -> Dict[str, Any]:
        ptr = self.read_active_pointer()
        hist = self.get_update_history()
        failures = [h for h in hist if h.get("status") != "SUCCESS"]
        return {
            "app_version": self.app_version,
            "installed": ptr is not None,
            "active_release": ptr.to_dict() if ptr else None,
            "last_sync_at_utc": ptr.updated_at_utc if ptr else (hist[-1]["timestamp_utc"] if hist else None),
            "last_failure_reason": failures[-1].get("error") if failures else None,
            "history_count": len(hist),
            "recent_history": hist[-10:],
        }

    def _effective_trust_ring(self) -> TrustRootRing:
        return self.trust_ring if self.trust_ring is not None else get_embedded_trust_ring()

    def recover_interrupted_state(self) -> Dict[str, int]:
        """Clean orphaned staging dirs and interrupted pointer temp files without affecting active releases."""
        cleaned_staging = 0
        cleaned_tmp = 0
        with self._lock:
            if self.staging_dir.is_dir():
                for child in self.staging_dir.iterdir():
                    if _safe_rmtree(child):
                        cleaned_staging += 1
            if self.official_root.is_dir():
                for tmp in self.official_root.glob("active_release.json.tmp.*"):
                    try:
                        tmp.unlink()
                        cleaned_tmp += 1
                    except OSError:
                        pass
        return {"cleaned_staging": cleaned_staging, "cleaned_pointer_temps": cleaned_tmp}

    def read_active_pointer(self, *, strict: bool = False) -> Optional[ActiveReleasePointer]:
        if not self.pointer_path.is_file():
            return None
        try:
            raw = json.loads(self.pointer_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError("active_release.json root must be a JSON object")
            return ActiveReleasePointer(
                schema_version=int(raw.get("schema_version", 1)),
                active_release_id=str(raw["active_release_id"]),
                active_db_relpath=str(raw["active_db_relpath"]),
                kb_release_version=str(raw["kb_release_version"]),
                monotonic_revision=int(raw["monotonic_revision"]),
                key_id=str(raw.get("key_id") or ""),
                previous_release_id=raw.get("previous_release_id"),
                rollback_history=list(raw.get("rollback_history") or []),
                updated_at_utc=str(raw.get("updated_at_utc") or ""),
            )
        except Exception as exc:
            if strict:
                raise OfficialUpdateError(f"Corrupt active release pointer {self.pointer_path}: {exc}") from exc
            return None

    def _verify_immutable_release_dir(self, rel_dir: Path) -> Tuple[Dict[str, Any], Path]:
        man_path = rel_dir / "manifest.json"
        sig_path = rel_dir / "manifest.json.sig"
        db_path = rel_dir / "official_knowledge.db"
        if not man_path.is_file() or not sig_path.is_file() or not db_path.is_file():
            raise OfficialUpdateError(f"Release directory incomplete: {rel_dir}")

        manifest = json.loads(man_path.read_text(encoding="utf-8"))
        sig_b64 = sig_path.read_text(encoding="utf-8").strip()
        verify_manifest_signature(manifest, sig_b64, trust_ring=self._effective_trust_ring())

        kb_fmt = int(manifest.get("kb_format_version", 1))
        if kb_fmt > self.supported_kb_format_version:
            raise IncompatibleBundleError(
                f"APP_UPGRADE_REQUIRED: bundle kb_format_version={kb_fmt} exceeds supported {self.supported_kb_format_version}."
            )
        self._check_app_version_bounds(manifest)

        actual_raw_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
        if actual_raw_sha != manifest.get("uncompressed_db_sha256"):
            raise OfficialUpdateError(
                f"CHECKSUM_MISMATCH in {db_path.name}: expected {manifest.get('uncompressed_db_sha256')}, got {actual_raw_sha}"
            )

        from .official_knowledge_store import FORBIDDEN_LAYER_A_TABLES

        con = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=10.0)
        try:
            con.execute("PRAGMA query_only=ON;")
            integ = str(con.execute("PRAGMA integrity_check").fetchone()[0])
            if integ != "ok":
                raise OfficialUpdateError(f"SQLite PRAGMA integrity_check failed in {db_path}: {integ!r}")
            tables = {str(r[0]) for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            leaked = tables & (FORBIDDEN_LAYER_A_TABLES | _FORBIDDEN_LAYER_A_FALLBACK)
            if leaked:
                raise OfficialUpdateError(f"Forbidden tables inside Layer-A DB: {sorted(leaked)}")
            if "official_bundle_metadata" not in tables or "engineering_knowledge_fts" not in tables:
                raise OfficialUpdateError("Staged Layer-A DB missing required official tables.")
            meta_rows = {
                str(r[0]): str(r[1])
                for r in con.execute("SELECT meta_key, meta_value FROM official_bundle_metadata").fetchall()
            }
            if meta_rows.get("kb_release_version") != str(manifest.get("kb_release_version")):
                raise OfficialUpdateError("Bundle SQLite metadata kb_release_version mismatch against manifest.")
            if str(meta_rows.get("monotonic_revision")) != str(manifest.get("monotonic_revision")):
                raise OfficialUpdateError("Bundle SQLite metadata monotonic_revision mismatch against manifest.")
            # Smoke FTS5 read
            con.execute("SELECT COUNT(*) FROM engineering_knowledge_fts").fetchone()
        finally:
            con.close()
        return manifest, db_path

    def install_from_bundle_dir(self, bundle_dir: Path, *, source_mode: str = "offline_local") -> Dict[str, Any]:
        """Validate a signed bundle directory in staging, promote immutably, and atomically switch active pointer."""
        bdir = Path(bundle_dir)
        man_path = bdir / "manifest.json"
        if not man_path.is_file() and (bdir / "release_manifest.json").is_file():
            man_path = bdir / "release_manifest.json"
        sig_path = bdir / "manifest.json.sig"
        if not man_path.is_file() or not sig_path.is_file():
            self._append_history(action="install", status="FAILED", source_mode=source_mode, error="Missing manifest/sig")
            raise OfficialUpdateError(f"Bundle missing manifest.json or manifest.json.sig in {bdir}")

        try:
            manifest = json.loads(man_path.read_text(encoding="utf-8"))
            sig_b64 = sig_path.read_text(encoding="utf-8").strip()

            # 1. Verify signature BEFORE touching staging/unpack
            ver = verify_manifest_signature(manifest, sig_b64, trust_ring=self._effective_trust_ring())

            # 2. Compatibility check
            kb_fmt = int(manifest.get("kb_format_version", 1))
            if kb_fmt > self.supported_kb_format_version:
                raise IncompatibleBundleError(
                    f"APP_UPGRADE_REQUIRED: bundle kb_format_version={kb_fmt} > supported {self.supported_kb_format_version}."
                )
            self._check_app_version_bounds(manifest)
        except Exception as exc:
            self._append_history(action="install", status="FAILED", source_mode=source_mode, error=str(exc))
            raise

        with self._lock, CrossProcessFileLock(self._os_lock_path):
            self.recover_interrupted_state()
            current = self.read_active_pointer(strict=True)
            new_rev = int(manifest["monotonic_revision"])
            if current is not None and new_rev <= int(current.monotonic_revision):
                raise DowngradeRejectedError(
                    f"Downgrade or duplicate revision rejected: incoming revision {new_rev} <= active {current.monotonic_revision}."
                )

            bundle_filename = str(manifest.get("bundle_filename") or "")
            if (
                not bundle_filename
                or "/" in bundle_filename
                or "\\" in bundle_filename
                or bundle_filename in {".", ".."}
                or Path(bundle_filename).name != bundle_filename
            ):
                raise OfficialUpdateError(f"Invalid bundle_filename in manifest: {bundle_filename!r}")
            gz_path = (bdir / bundle_filename).resolve()
            if gz_path.parent != bdir.resolve():
                raise OfficialUpdateError(f"bundle_filename escapes bundle directory: {bundle_filename!r}")
            if not gz_path.is_file():
                raise OfficialUpdateError(f"Compressed bundle payload missing: {gz_path}")
            gz_bytes = gz_path.read_bytes()
            actual_gz_sha = hashlib.sha256(gz_bytes).hexdigest()
            if actual_gz_sha != manifest.get("bundle_sha256"):
                raise OfficialUpdateError(
                    f"CHECKSUM_MISMATCH on {bundle_filename}: expected {manifest.get('bundle_sha256')}, got {actual_gz_sha}"
                )

            # 3. Unpack into isolated staging/<tx_uuid> on the same NTFS volume
            tx_dir = self.staging_dir / f"tx_{uuid.uuid4().hex[:12]}"
            tx_dir.mkdir(parents=True, exist_ok=True)
            try:
                raw_db_bytes = gzip.decompress(gz_bytes)
                (tx_dir / "official_knowledge.db").write_bytes(raw_db_bytes)
                (tx_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
                (tx_dir / "manifest.json.sig").write_text(sig_b64 + "\n", encoding="utf-8")

                # 4. Full verification inside staging (?mode=ro + integrity + FTS5 smoke)
                self._verify_immutable_release_dir(tx_dir)

                # 5. Promote into immutable release directory
                ver_tag = str(manifest["kb_release_version"]).replace("/", "_").replace("\\", "_").replace("..", "_")
                release_id = f"v{ver_tag}_r{new_rev}"
                self.releases_dir.mkdir(parents=True, exist_ok=True)
                dest_dir = self.releases_dir / release_id
                if dest_dir.exists():
                    # Previously orphaned partial target of same ID: verify or replace safely
                    _safe_rmtree(dest_dir)
                    if dest_dir.exists():
                        release_id = f"{release_id}_{uuid.uuid4().hex[:6]}"
                        dest_dir = self.releases_dir / release_id
                os.replace(str(tx_dir), str(dest_dir))
            except Exception:
                _safe_rmtree(tx_dir)
                raise

            # 6. Atomically swap active_release.json
            history: List[str] = list(current.rollback_history) if current else []
            if current and current.active_release_id not in history:
                history.append(current.active_release_id)
            ptr = ActiveReleasePointer(
                schema_version=1,
                active_release_id=release_id,
                active_db_relpath=f"releases/{release_id}/official_knowledge.db",
                kb_release_version=str(manifest["kb_release_version"]),
                monotonic_revision=new_rev,
                key_id=ver.key_id,
                previous_release_id=current.active_release_id if current else None,
                rollback_history=history[-5:],
                updated_at_utc=_utc_now_iso(),
            )
            _atomic_write_json(self.pointer_path, ptr.to_dict())

            # 7. Deferred best-effort GC (keeps active + previous + latest 2 history items; skips locked Windows handles)
            keep_ids = {release_id}
            if ptr.previous_release_id:
                keep_ids.add(ptr.previous_release_id)
            for h_id in ptr.rollback_history[-2:]:
                keep_ids.add(h_id)
            for child in self.releases_dir.iterdir():
                if child.is_dir() and child.name not in keep_ids:
                    _safe_rmtree(child)

            return {
                "installed": True,
                "release_id": release_id,
                "kb_release_version": ptr.kb_release_version,
                "monotonic_revision": ptr.monotonic_revision,
                "key_id": ptr.key_id,
                "previous_release_id": ptr.previous_release_id,
                "history_recorded": self._append_history(
                    action="install",
                    status="SUCCESS",
                    release_id=release_id,
                    kb_release_version=ptr.kb_release_version,
                    monotonic_revision=ptr.monotonic_revision,
                    source_mode=source_mode,
                    key_id=ptr.key_id,
                ) is None,
            }

    def install_from_zip(self, bundle_zip_path: Path) -> Dict[str, Any]:
        """Extract a local offline signed `.zip` bundle safely (blocking path traversal) and install."""
        import tempfile

        zpath = Path(bundle_zip_path)
        if not zpath.is_file():
            raise OfficialUpdateError(f"Offline bundle archive not found: {zpath}")
        with tempfile.TemporaryDirectory() as td:
            unpack_dir = Path(td)
            with zipfile.ZipFile(zpath, "r") as zf:
                for member in zf.infolist():
                    if member.is_dir():
                        continue
                    rel = Path(member.filename)
                    if rel.is_absolute() or ".." in rel.parts or len(rel.parts) != 1:
                        raise OfficialUpdateError(
                            f"Unsafe zip member path in offline bundle: {member.filename!r}"
                        )
                    target = (unpack_dir / rel.name).resolve()
                    if target.parent != unpack_dir.resolve():
                        raise OfficialUpdateError(f"Zip path escape rejected: {member.filename!r}")
                    target.write_bytes(zf.read(member))
            return self.install_from_bundle_dir(unpack_dir)

    def rollback_to_previous(self, *, target_release_id: Optional[str] = None) -> Dict[str, Any]:
        """Verify previous immutable release directory cleanly and atomically roll back `active_release.json`."""
        with self._lock, CrossProcessFileLock(self._os_lock_path):
            current = self.read_active_pointer()
            if current is None:
                raise RollbackUnavailableError("No active official release pointer exists.")
            target_id = target_release_id or current.previous_release_id
            if not target_id:
                raise RollbackUnavailableError("No previous official release recorded for rollback.")
            rel_dir = self.releases_dir / target_id
            if not rel_dir.is_dir():
                raise RollbackUnavailableError(f"Previous release directory missing: {rel_dir}")

            manifest, _db_path = self._verify_immutable_release_dir(rel_dir)
            new_history = [h for h in current.rollback_history if h != target_id]
            ptr = ActiveReleasePointer(
                schema_version=1,
                active_release_id=target_id,
                active_db_relpath=f"releases/{target_id}/official_knowledge.db",
                kb_release_version=str(manifest["kb_release_version"]),
                monotonic_revision=int(manifest["monotonic_revision"]),
                key_id=str(manifest.get("key_id") or ""),
                previous_release_id=current.active_release_id,
                rollback_history=new_history[-5:],
                updated_at_utc=_utc_now_iso(),
            )
            _atomic_write_json(self.pointer_path, ptr.to_dict())
            self._append_history(
                action="rollback",
                status="SUCCESS",
                release_id=target_id,
                kb_release_version=ptr.kb_release_version,
                monotonic_revision=ptr.monotonic_revision,
                source_mode="offline_rollback",
                key_id=ptr.key_id,
            )
            return {
                "rolled_back": True,
                "active_release_id": target_id,
                "kb_release_version": ptr.kb_release_version,
                "monotonic_revision": ptr.monotonic_revision,
                "restored_from_release_id": current.active_release_id,
            }

    def _discover_channel_release(
        self,
        channel: "DistributionChannel",
        *,
        current_revision: int = 0,
    ) -> Optional[Any]:
        if getattr(channel, "supports_context_discovery", False):
            return channel.fetch_latest_release(
                trust_ring=self._effective_trust_ring(),
                app_version=self.app_version,
                supported_kb_format_version=self.supported_kb_format_version,
                current_revision=current_revision,
            )
        return channel.fetch_latest_release()

    def check_for_updates(self, channel: "DistributionChannel") -> Dict[str, Any]:
        """Discover latest release from a DistributionChannel without mutating local state."""
        current = self.read_active_pointer()
        cur_rev = int(current.monotonic_revision) if current else 0
        try:
            remote = self._discover_channel_release(channel, current_revision=cur_rev)
        except Exception as exc:
            return {
                "status": "CHECK_FAILED",
                "channel": getattr(channel, "channel_name", "unknown"),
                "current_version": current.kb_release_version if current else None,
                "current_revision": current.monotonic_revision if current else 0,
                "error": str(exc),
            }
        if remote is None:
            return {
                "status": "NO_RELEASE_AVAILABLE",
                "channel": remote.channel_name if remote else getattr(channel, "channel_name", "unknown"),
                "current_version": current.kb_release_version if current else None,
                "current_revision": current.monotonic_revision if current else 0,
            }
        cur_rev = int(current.monotonic_revision) if current else 0
        compat_error = ""
        try:
            if int(remote.kb_format_version) > self.supported_kb_format_version:
                raise IncompatibleBundleError(
                    f"APP_UPGRADE_REQUIRED: format {remote.kb_format_version} > {self.supported_kb_format_version}"
                )
            self._check_app_version_bounds(
                {
                    "min_devforge_version": remote.min_devforge_version,
                    "max_devforge_version": remote.max_devforge_version,
                }
            )
        except IncompatibleBundleError as exc:
            compat_error = str(exc)

        if compat_error:
            state = "INCOMPATIBLE_APP_VERSION"
        elif int(remote.monotonic_revision) > cur_rev:
            state = "UPDATE_AVAILABLE"
        else:
            state = "UP_TO_DATE"
        return {
            "status": state,
            "channel": remote.channel_name,
            "current_version": current.kb_release_version if current else None,
            "current_revision": cur_rev,
            "available_version": remote.kb_release_version,
            "available_revision": int(remote.monotonic_revision),
            "release_notes": remote.release_notes,
            "key_id": remote.key_id,
            "compatibility_error": compat_error,
            "release_info": remote.to_dict(),
        }

    def download_and_install_update(self, channel: "DistributionChannel") -> Dict[str, Any]:
        """Download into isolated OS temp directory, verify sig + SHA-256 + schema, and promote atomically."""
        import tempfile

        try:
            current = self.read_active_pointer(strict=True)
            cur_rev = int(current.monotonic_revision) if current else 0
            info = self._discover_channel_release(channel, current_revision=cur_rev)
            if info is None:
                raise OfficialUpdateError("No official knowledge release available on channel.")
            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                if hasattr(channel, "download_manifest_and_sig") and hasattr(channel, "download_payload"):
                    dl_dir = channel.download_manifest_and_sig(info, td_path)
                    man_path = Path(dl_dir) / "manifest.json"
                    if not man_path.is_file() and (Path(dl_dir) / "release_manifest.json").is_file():
                        man_path = Path(dl_dir) / "release_manifest.json"
                    sig_path = Path(dl_dir) / "manifest.json.sig"
                    if not man_path.is_file() or not sig_path.is_file():
                        raise OfficialUpdateError(f"Channel did not deliver manifest.json / manifest.json.sig in {dl_dir}")
                    pre_manifest = json.loads(man_path.read_text(encoding="utf-8"))
                    pre_sig = sig_path.read_text(encoding="utf-8").strip()
                    verify_manifest_signature(pre_manifest, pre_sig, trust_ring=self._effective_trust_ring())
                    kb_fmt = int(pre_manifest.get("kb_format_version", 1))
                    if kb_fmt > self.supported_kb_format_version:
                        raise IncompatibleBundleError(
                            f"APP_UPGRADE_REQUIRED: bundle kb_format_version={kb_fmt} > supported {self.supported_kb_format_version}."
                        )
                    self._check_app_version_bounds(pre_manifest)
                    current = self.read_active_pointer(strict=True)
                    if current is not None and int(pre_manifest["monotonic_revision"]) <= int(current.monotonic_revision):
                        raise DowngradeRejectedError(
                            f"Downgrade or duplicate revision rejected: incoming revision {pre_manifest['monotonic_revision']} <= active {current.monotonic_revision}."
                        )
                    channel.download_payload(info, td_path)
                else:
                    dl_dir = channel.download_release_bundle(info, td_path)
                return self.install_from_bundle_dir(dl_dir, source_mode=info.channel_name)
        except Exception as exc:
            self._append_history(
                action="remote_update",
                status="FAILED",
                source_mode=getattr(channel, "channel_name", "unknown"),
                error=str(exc),
            )
            raise


class OfficialKnowledgeHolder:
    """
    Thread-safe, hot-reloadable reader over `~/.devforge/official/active_release.json`.
    Detects immutable release pointer changes without requiring server restart and
    refuses compromised/revoked bundles even after initial install.
    """

    def __init__(
        self,
        official_root: Optional[Path] = None,
        *,
        trust_ring: Optional[TrustRootRing] = None,
        busy_timeout_ms: int = 10000,
    ) -> None:
        self.official_root = Path(official_root) if official_root is not None else default_official_root_dir()
        self.pointer_path = self.official_root / "active_release.json"
        self.trust_ring = trust_ring
        self.busy_timeout_ms = int(busy_timeout_ms)
        self._lock = threading.RLock()
        self._store: Optional[OfficialKnowledgeStore] = None
        self._loaded_signature_key: Optional[Tuple[int, str]] = None
        self._active_pointer: Optional[ActiveReleasePointer] = None
        self._loaded_manifest: Optional[Dict[str, Any]] = None
        self._loaded_sig_b64: Optional[str] = None
        self._trust_error: Optional[str] = None
        self.reload_count: int = 0
        self.last_reloaded_at_utc: Optional[str] = None
        self.refresh_if_needed()

    def _effective_trust_ring(self) -> TrustRootRing:
        return self.trust_ring if self.trust_ring is not None else get_embedded_trust_ring()

    def refresh_if_needed(self) -> bool:
        """Check pointer file mtime/id; hot-swap read-only store handle when changed. Returns True if reloaded."""
        with self._lock:
            if not self.pointer_path.is_file():
                if self._store is not None:
                    self._store.close()
                    self._store = None
                self._loaded_signature_key = None
                self._loaded_manifest = None
                self._loaded_sig_b64 = None
                self._active_pointer = None
                self._trust_error = None
                return False

            try:
                st = self.pointer_path.stat()
                ptr_raw = json.loads(self.pointer_path.read_text(encoding="utf-8"))
                if not isinstance(ptr_raw, dict):
                    raise OfficialUpdateError("active_release.json root must be a JSON object")
                release_id = str(ptr_raw.get("active_release_id") or "")
                sig_key = (st.st_mtime_ns, release_id)
                if sig_key == self._loaded_signature_key and (self._store is not None or self._trust_error is not None):
                    if self._store is not None and self._loaded_manifest is not None and self._loaded_sig_b64 is not None:
                        verify_manifest_signature(
                            self._loaded_manifest,
                            self._loaded_sig_b64,
                            trust_ring=self._effective_trust_ring(),
                        )
                    return False

                if (
                    not release_id
                    or "/" in release_id
                    or "\\" in release_id
                    or release_id in {".", ".."}
                    or Path(release_id).name != release_id
                ):
                    raise OfficialUpdateError(f"Invalid active_release_id: {release_id!r}")

                releases_root = (self.official_root / "releases").resolve()
                rel_dir = (releases_root / release_id).resolve()
                if rel_dir.parent != releases_root:
                    raise OfficialUpdateError(f"Release directory escapes official releases root: {release_id!r}")

                man_path = rel_dir / "manifest.json"
                sig_path = rel_dir / "manifest.json.sig"
                raw_db_relpath = str(ptr_raw.get("active_db_relpath") or "")
                db_path = (self.official_root / raw_db_relpath).resolve()
                if db_path.parent != rel_dir or db_path.name != "official_knowledge.db":
                    raise OfficialUpdateError(
                        f"Active database path {raw_db_relpath!r} escapes release directory {rel_dir}"
                    )

                from .official_knowledge_store import OfficialKnowledgeStore

                manifest = json.loads(man_path.read_text(encoding="utf-8"))
                sig_b64 = sig_path.read_text(encoding="utf-8").strip()
                verify_manifest_signature(manifest, sig_b64, trust_ring=self._effective_trust_ring())
                expected_db_sha = str(manifest.get("uncompressed_db_sha256") or "")
                if not expected_db_sha:
                    raise OfficialUpdateError("Release manifest missing uncompressed_db_sha256")
                actual_db_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
                if actual_db_sha != expected_db_sha:
                    raise OfficialUpdateError(
                        f"Live Layer-A DB SHA-256 mismatch for {release_id}: expected {expected_db_sha}, got {actual_db_sha}"
                    )
                new_store = OfficialKnowledgeStore(db_path, busy_timeout_ms=self.busy_timeout_ms)
            except (TrustRootError, Exception) as exc:
                if self._store is not None:
                    self._store.close()
                    self._store = None
                self._trust_error = f"{type(exc).__name__}: {exc}"
                self._loaded_signature_key = locals().get("sig_key", self._loaded_signature_key)
                self._loaded_manifest = None
                self._loaded_sig_b64 = None
                self._active_pointer = None
                return False

            old_store = self._store
            self._store = new_store
            self._trust_error = None
            self._loaded_signature_key = sig_key
            self._loaded_manifest = manifest
            self._loaded_sig_b64 = sig_b64
            self._active_pointer = ActiveReleasePointer(
                schema_version=int(ptr_raw.get("schema_version", 1)),
                active_release_id=release_id,
                active_db_relpath=str(ptr_raw.get("active_db_relpath") or ""),
                kb_release_version=str(ptr_raw.get("kb_release_version") or ""),
                monotonic_revision=int(ptr_raw.get("monotonic_revision", 0)),
                key_id=str(ptr_raw.get("key_id") or ""),
                previous_release_id=ptr_raw.get("previous_release_id"),
                rollback_history=list(ptr_raw.get("rollback_history") or []),
                updated_at_utc=str(ptr_raw.get("updated_at_utc") or ""),
            )
            if old_store is not None:
                old_store.close()
                self.reload_count += 1
                self.last_reloaded_at_utc = _utc_now_iso()
                return True
            return False

    def get_store(self) -> Optional[OfficialKnowledgeStore]:
        with self._lock:
            self.refresh_if_needed()
            return self._store

    def get_status_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            self.refresh_if_needed()
            ptr = self._active_pointer
            return {
                "installed": ptr is not None and self._store is not None,
                "active_release_id": ptr.active_release_id if ptr else None,
                "kb_release_version": ptr.kb_release_version if ptr else None,
                "monotonic_revision": ptr.monotonic_revision if ptr else None,
                "key_id": ptr.key_id if ptr else None,
                "previous_release_id": ptr.previous_release_id if ptr else None,
                "rollback_history": list(ptr.rollback_history) if ptr else [],
                "hot_reload_count": self.reload_count,
                "last_reloaded_at_utc": self.last_reloaded_at_utc,
                "trust_error": self._trust_error,
            }

    def close(self) -> None:
        with self._lock:
            if self._store is not None:
                self._store.close()
                self._store = None


MCP06_T1_MIGRATION_ID = "mcp06_v1_two_layer_metadata"


def apply_mcp06_t1_sync_migration(conn: Any) -> Dict[str, Any]:
    """Idempotent additive migration adding `official_kb_sync_state` to Layer-B ceicle_memory.db."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS official_kb_sync_state (
            state_key TEXT PRIMARY KEY,
            active_release_id TEXT NOT NULL DEFAULT '',
            kb_release_version TEXT NOT NULL DEFAULT '',
            monotonic_revision INTEGER NOT NULL DEFAULT 0,
            key_id TEXT NOT NULL DEFAULT '',
            bundle_sha256 TEXT NOT NULL DEFAULT '',
            source_mode TEXT NOT NULL DEFAULT 'offline_local',
            auto_check_enabled INTEGER NOT NULL DEFAULT 0,
            installed_at_utc TEXT NOT NULL DEFAULT '',
            updated_at_utc TEXT NOT NULL DEFAULT ''
        )
        """
    )
    has_mig = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='mcp_schema_migrations'"
    ).fetchone()
    if has_mig:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(mcp_schema_migrations)").fetchall()}
        if {"migration_id", "version", "description", "applied_at_utc"}.issubset(cols):
            conn.execute(
                """
                INSERT OR IGNORE INTO mcp_schema_migrations (migration_id, version, description, applied_at_utc)
                VALUES (?, ?, ?, ?)
                """,
                (
                    MCP06_T1_MIGRATION_ID,
                    1,
                    "MCP-06 Track I additive Layer-A official KB sync metadata state table",
                    _utc_now_iso(),
                ),
            )
    conn.commit()
    return {"migration_id": MCP06_T1_MIGRATION_ID, "applied": True}


def rollback_mcp06_t1_sync_migration(conn: Any) -> Dict[str, Any]:
    """Cleanly reverse `mcp06_v1_two_layer_metadata` without touching existing PEI tables."""
    conn.execute("DROP TABLE IF EXISTS official_kb_sync_state")
    has_mig = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='mcp_schema_migrations'"
    ).fetchone()
    if has_mig:
        conn.execute(
            "DELETE FROM mcp_schema_migrations WHERE migration_id = ?",
            (MCP06_T1_MIGRATION_ID,),
        )
    conn.commit()
    return {"migration_id": MCP06_T1_MIGRATION_ID, "rolled_back": True}


def record_official_sync_state(
    conn: Any,
    snapshot: Dict[str, Any],
    *,
    source_mode: str = "offline_local",
    auto_check_enabled: bool = False,
) -> None:
    """Persist non-destructive sync state metadata into Layer B."""
    apply_mcp06_t1_sync_migration(conn)
    now_ts = _utc_now_iso()
    conn.execute(
        """
        INSERT INTO official_kb_sync_state (
            state_key, active_release_id, kb_release_version, monotonic_revision,
            key_id, bundle_sha256, source_mode, auto_check_enabled, installed_at_utc, updated_at_utc
        ) VALUES ('active', ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(state_key) DO UPDATE SET
            active_release_id = excluded.active_release_id,
            kb_release_version = excluded.kb_release_version,
            monotonic_revision = excluded.monotonic_revision,
            key_id = excluded.key_id,
            bundle_sha256 = excluded.bundle_sha256,
            source_mode = excluded.source_mode,
            auto_check_enabled = excluded.auto_check_enabled,
            updated_at_utc = excluded.updated_at_utc
        """,
        (
            str(snapshot.get("active_release_id") or snapshot.get("release_id") or ""),
            str(snapshot.get("kb_release_version") or ""),
            int(snapshot.get("monotonic_revision") or 0),
            str(snapshot.get("key_id") or ""),
            str(snapshot.get("bundle_sha256") or ""),
            str(source_mode),
            1 if auto_check_enabled else 0,
            now_ts,
            now_ts,
        ),
    )
    conn.commit()
