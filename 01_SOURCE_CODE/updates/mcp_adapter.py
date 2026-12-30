"""
DEVFORGE Unified Update System — Workstream B: Standalone & Desktop-Managed MCP Update Adapter.

Manages PyPI version discovery (stable & beta), isolated virtual-environment targeting
(never touching arbitrary or global system Python installations), upgrade execution,
mandatory post-upgrade STDIO initialization + tool/resource/prompt compatibility verification,
Antigravity config preservation verification, and automatic rollback on failure.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
from typing import Any, Callable, Dict, List, Optional

import httpx

from .compatibility import CompatibilityResolver, current_platform_arch
from .models import (
    CHANNEL_DISPLAY_NAMES,
    CHANNEL_MCP,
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
    utc_now_iso,
    validate_https_url,
    validate_single_filename,
)
from .trust_verification import (
    OFFICIAL_PYPI_PACKAGE,
    is_valid_sha256_hex,
    verify_pypi_pep740_attestation,
    verify_signed_owner_approval,
)
from pei.official_trust_roots import TrustRootRing


class McpUpdateError(RuntimeError):
    """Raised when isolated MCP update validation, upgrade, or STDIO verification fails."""


def _sha256_file_if_exists(path: Optional[Path]) -> Optional[str]:
    if path is None or not path.is_file():
        return None
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_isolated_venv_python(py_exe: Path) -> bool:
    """
    Safety boundary: verify `py_exe` belongs to an isolated virtual environment (`pyvenv.cfg`),
    checking the symlink path itself BEFORE dereferencing to global OS Python on POSIX/Windows.
    """
    raw_p = Path(py_exe)
    if not raw_p.exists() or not raw_p.is_file():
        return False
    return (raw_p.parent / "pyvenv.cfg").is_file() or (raw_p.parent.parent / "pyvenv.cfg").is_file()


def _probe_venv_package_version(py_exe: Path, dist_name: str = "devforge-mcp") -> Optional[str]:
    if not Path(py_exe).is_file():
        return None
    try:
        out = subprocess.check_output(
            [
                str(py_exe),
                "-c",
                f"import importlib.metadata as m; print(m.version({dist_name!r}))",
            ],
            stderr=subprocess.STDOUT,
            text=True,
            timeout=15.0,
        ).strip()
        return out or None
    except Exception:
        return None


async def _stdio_handshake_async(
    py_exe: Path,
    *,
    db_path: Path,
    official_root: Path,
    access_mode: str = "session_capture",
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    if repo_root is not None:
        src_dir = Path(repo_root) / "01_SOURCE_CODE"
        if src_dir.is_dir():
            env["PYTHONPATH"] = str(src_dir)
    params = StdioServerParameters(
        command=str(py_exe),
        args=[
            "-m",
            "mcp_server",
            "--mode",
            access_mode,
            "--db-path",
            str(db_path),
            "--official-root",
            str(official_root),
            "--client-id",
            "update_verifier",
        ],
        env=env,
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as sess:
            init = await asyncio.wait_for(sess.initialize(), timeout=20.0)
            tools = await asyncio.wait_for(sess.list_tools(), timeout=15.0)
            resources = await asyncio.wait_for(sess.list_resources(), timeout=15.0)
            prompts = await asyncio.wait_for(sess.list_prompts(), timeout=15.0)
            st = await asyncio.wait_for(sess.call_tool("devforge_status", {}), timeout=15.0)
            status_obj = json.loads(st.content[0].text) if st.content else {}
            return {
                "handshake_ok": True,
                "server_name": init.serverInfo.name,
                "server_version": init.serverInfo.version,
                "tools": sorted(t.name for t in tools.tools),
                "resources": sorted(str(r.uri) for r in resources.resources),
                "prompts": sorted(p.name for p in prompts.prompts),
                "access_mode": status_obj.get("access_mode"),
            }


def run_mcp_stdio_verification(
    py_exe: Path,
    *,
    repo_root: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run an isolated temporary-DB STDIO MCP handshake + interface enumeration test."""
    with tempfile.TemporaryDirectory(prefix="devforge_mcp_upd_verify_") as td:
        root = Path(td)
        db_path = root / "verify_pei.db"
        official_root = root / "official"
        official_root.mkdir(parents=True, exist_ok=True)
        return asyncio.run(
            _stdio_handshake_async(
                Path(py_exe),
                db_path=db_path,
                official_root=official_root,
                access_mode="session_capture",
                repo_root=repo_root,
            )
        )


class McpUpdateAdapter:
    """
    Updates either an isolated standalone MCP venv (e.g. configured for Antigravity)
    or a dedicated Desktop-managed MCP venv (`~/.devforge/mcp_runtime/venv`), never global Python.
    """

    def __init__(
        self,
        *,
        package_name: str = "devforge-mcp",
        standalone_python: Optional[Path] = None,
        managed_venv_dir: Optional[Path] = None,
        antigravity_config_path: Optional[Path] = None,
        repo_root: Optional[Path] = None,
        pypi_json_url: Optional[str] = None,
        pip_index_url: Optional[str] = None,
        find_links_dir: Optional[Path] = None,
        allow_loopback_http: bool = False,
        pip_runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
        stdio_verifier: Optional[Callable[[Path], Dict[str, Any]]] = None,
        version_prober: Optional[Callable[[Path, str], Optional[str]]] = None,
        oidc_verifier: Optional[Callable[[str, str, str], Dict[str, Any]]] = None,
        require_verified_artifact: bool = True,
        trust_ring: Optional[TrustRootRing] = None,
    ) -> None:
        self.package_name = str(package_name or "devforge-mcp")
        self.repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[2]
        self.antigravity_config_path = (
            Path(antigravity_config_path)
            if antigravity_config_path is not None
            else (Path.home() / ".gemini" / "config" / "mcp_config.json")
        )
        self.managed_venv_dir = (
            Path(managed_venv_dir)
            if managed_venv_dir is not None
            else (Path.home() / ".devforge" / "mcp_runtime" / "venv")
        )
        self.standalone_python = Path(standalone_python) if standalone_python else None
        self.allow_loopback_http = bool(allow_loopback_http)
        self.pypi_json_url = str(pypi_json_url or f"https://pypi.org/pypi/{self.package_name}/json")
        self.pip_index_url = (
            validate_https_url(str(pip_index_url), allow_loopback_http=self.allow_loopback_http)
            if pip_index_url
            else None
        )
        self.find_links_dir = Path(find_links_dir) if find_links_dir else None
        self._pip_runner = pip_runner
        self._stdio_verifier = stdio_verifier
        self._version_prober = version_prober
        self._oidc_verifier = oidc_verifier
        self.require_verified_artifact = bool(require_verified_artifact)
        self.trust_ring = trust_ring
        self._lock = threading.RLock()

    def discover_environment(self) -> Dict[str, Any]:
        """Detect standalone vs Desktop-managed isolated MCP environment without touching global Python."""
        # 1. Explicit standalone python or Antigravity mcp_config.json command
        if self.standalone_python is not None:
            safe = is_isolated_venv_python(self.standalone_python)
            return {
                "context": "standalone_venv",
                "context_label": "Standalone MCP (Isolated venv)",
                "python_exe": self.standalone_python,
                "isolated": safe,
                "antigravity_configured": self.antigravity_config_path.is_file(),
            }

        if self.antigravity_config_path.is_file():
            try:
                cfg = json.loads(self.antigravity_config_path.read_text(encoding="utf-8"))
                cmd = ((cfg.get("mcpServers") or {}).get("devforge") or {}).get("command")
                if cmd:
                    p = Path(str(cmd))
                    if is_isolated_venv_python(p):
                        return {
                            "context": "standalone_venv",
                            "context_label": "Standalone MCP (Antigravity venv)",
                            "python_exe": p,
                            "isolated": True,
                            "antigravity_configured": True,
                        }
            except Exception:
                pass

        # 2. Repo `.venv_mcp` (existing local standalone dev venv)
        repo_venv = self.repo_root / ".venv_mcp" / ("Scripts" if sys.platform.startswith("win") else "bin") / (
            "python.exe" if sys.platform.startswith("win") else "python"
        )
        if repo_venv.is_file() and is_isolated_venv_python(repo_venv):
            return {
                "context": "standalone_venv",
                "context_label": "Standalone MCP (.venv_mcp)",
                "python_exe": repo_venv,
                "isolated": True,
                "antigravity_configured": self.antigravity_config_path.is_file(),
            }

        # 3. Desktop-managed isolated venv
        managed_py = self.managed_venv_dir / ("Scripts" if sys.platform.startswith("win") else "bin") / (
            "python.exe" if sys.platform.startswith("win") else "python"
        )
        if managed_py.is_file() and is_isolated_venv_python(managed_py):
            return {
                "context": "desktop_managed",
                "context_label": "Desktop-Managed MCP Runtime",
                "python_exe": managed_py,
                "isolated": True,
                "antigravity_configured": False,
            }

        # Fallback: inspect current runtime only read-only (never mutate global Python!)
        return {
            "context": "shared_source_fallback",
            "context_label": "Embedded Source Runtime (Read-only detection)",
            "python_exe": Path(sys.executable),
            "isolated": is_isolated_venv_python(Path(sys.executable)),
            "antigravity_configured": self.antigravity_config_path.is_file(),
        }

    def get_installed_version(self, env_info: Optional[Dict[str, Any]] = None) -> str:
        info = env_info or self.discover_environment()
        py_exe = Path(info["python_exe"])
        if self._version_prober is not None:
            ver = self._version_prober(py_exe, self.package_name)
            if ver:
                return ver
        ver = _probe_venv_package_version(py_exe, self.package_name)
        if ver:
            return ver
        try:
            from mcp_server.service import SERVER_VERSION

            return str(SERVER_VERSION)
        except Exception:
            return "0.6.0"

    def fetch_pypi_metadata(
        self,
        *,
        stability: str = "stable",
        target_version: Optional[str] = None,
    ) -> Dict[str, Any]:
        import urllib.parse

        cur = validate_https_url(self.pypi_json_url, allow_loopback_http=self.allow_loopback_http)
        doc: Optional[Dict[str, Any]] = None
        with httpx.Client(timeout=15.0, headers={"User-Agent": "DevForge-MCP-Updater/1.0"}) as client:
            for _ in range(4):
                resp = client.get(cur, follow_redirects=False)
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location") or ""
                    cur = validate_https_url(urllib.parse.urljoin(cur, loc), allow_loopback_http=self.allow_loopback_http)
                    continue
                resp.raise_for_status()
                raw = resp.content
                if len(raw) > 4 * 1024 * 1024:
                    raise McpUpdateError("PyPI JSON metadata exceeded 4 MiB safety limit.")
                doc = json.loads(raw.decode("utf-8"))
                break
        if not isinstance(doc, dict):
            raise McpUpdateError("Failed fetching valid PyPI release metadata JSON.")

        releases = doc.get("releases") or {}
        want_beta = str(stability or "stable").lower() == "beta"
        if target_version is not None:
            best_ver = str(target_version).strip()
            raw_files = list(releases.get(best_ver) or [])
            if not raw_files:
                raise McpUpdateError(f"Release metadata not found for {self.package_name}=={best_ver}.")
            if all(bool(f.get("yanked", False)) for f in raw_files):
                raise McpUpdateError(f"Release {self.package_name}=={best_ver} is yanked.")
            files = raw_files
        else:
            candidates: List[str] = []
            for ver, files_v in releases.items():
                if not isinstance(files_v, list) or not files_v:
                    continue
                if all(bool(f.get("yanked", False)) for f in files_v):
                    continue
                if not want_beta and is_prerelease_version(ver):
                    continue
                candidates.append(str(ver))

            if not candidates:
                latest = str((doc.get("info") or {}).get("version") or "0.6.0")
                if not want_beta and is_prerelease_version(latest):
                    return {"version": "", "files": [], "info": doc.get("info") or {}}
                candidates = [latest]

            from .models import parse_version_tuple

            best_ver = max(candidates, key=parse_version_tuple)
            files = list(releases.get(best_ver) or [])

        whl = next((f for f in files if str(f.get("filename") or "").endswith(".whl")), files[0] if files else {})
        info_blk = doc.get("info") or {}
        compat_meta = (doc.get("devforge_compatibility") or {}).get(best_ver) or {}
        return {
            "version": best_ver,
            "stability_channel": "beta" if is_prerelease_version(best_ver) else "stable",
            "release_date_utc": str(whl.get("upload_time_iso_8601") or utc_now_iso()),
            "bundle_filename": str(whl.get("filename") or ""),
            "bundle_url": str(whl.get("url") or info_blk.get("project_url") or f"https://pypi.org/project/{self.package_name}/"),
            "bundle_sha256": str((whl.get("digests") or {}).get("sha256") or "").strip().lower(),
            "requires_python": str(info_blk.get("requires_python") or ">=3.11"),
            "release_notes": str(compat_meta.get("release_notes") or info_blk.get("summary") or "PyPI release available."),
            "security_critical": bool(compat_meta.get("security_critical", False)),
            "compatibility": compat_meta.get("compatibility") or {},
        }

    def check_for_updates(
        self,
        *,
        stability: str = "stable",
        installed_desktop_version: str = "0.6.0",
        previous_version: Optional[str] = None,
    ) -> ChannelUpdateRecord:
        plat, arch = current_platform_arch()
        env_info = self.discover_environment()
        installed_ver = self.get_installed_version(env_info)
        try:
            remote = self.fetch_pypi_metadata(stability=stability)
        except Exception as exc:
            return ChannelUpdateRecord(
                channel_id=CHANNEL_MCP,
                display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_MCP],
                installed_version=installed_ver,
                platform=plat,
                arch=arch,
                stability_channel=stability,
                status=STATUS_FAILED,
                install_status="check_failed",
                status_detail="PyPI unreachable right now; existing MCP installation stays active.",
                error_details=str(exc),
                recovery_available=bool(previous_version),
                install_context=env_info["context_label"],
            )

        avail_ver = str(remote.get("version") or installed_ver)
        dep = CompatibilityDependency.from_dict(remote.get("compatibility"))
        compat = CompatibilityResolver.evaluate_channel_release(
            CHANNEL_MCP,
            dep,
            installed_desktop_version=installed_desktop_version,
            installed_mcp_version=avail_ver,
            host_platform=plat,
            host_arch=arch,
        )
        is_newer = bool(avail_ver and compare_versions(avail_ver, installed_ver) > 0)
        status = STATUS_UPDATE_AVAILABLE if is_newer else STATUS_UP_TO_DATE
        detail = (
            f"MCP Server {avail_ver} ready ({env_info['context_label']})."
            if is_newer
            else f"MCP Server v{installed_ver} is up to date ({env_info['context_label']})."
        )
        whl_sha = str(remote.get("bundle_sha256") or "").strip().lower()
        bundle_filename = str(remote.get("bundle_filename") or "")
        sig_info: Dict[str, Any] = {
            "source": "pypi_json_metadata",
            "package": self.package_name,
            "verified": False,
            "attestation_verified": False,
        }
        if self._oidc_verifier is not None and whl_sha and avail_ver:
            try:
                att = dict(self._oidc_verifier(self.package_name, avail_ver, whl_sha) or {})
                prov_bundle = att.get("provenance_bundle")
                if prov_bundle is not None:
                    sig_info = {
                        **att,
                        "package": self.package_name,
                        "version": avail_ver,
                        "sha256": whl_sha,
                    }
                elif att.get("attestation_error"):
                    sig_info["attestation_error"] = str(att.get("attestation_error"))[:200]
            except Exception as exc:
                sig_info["attestation_error"] = str(exc)[:200]

        return ChannelUpdateRecord(
            channel_id=CHANNEL_MCP,
            display_name=CHANNEL_DISPLAY_NAMES[CHANNEL_MCP],
            installed_version=installed_ver,
            available_version=avail_ver,
            release_id=f"{self.package_name}-{avail_ver}",
            release_date_utc=str(remote.get("release_date_utc") or ""),
            release_notes=str(remote.get("release_notes") or ""),
            platform=plat,
            arch=arch,
            stability_channel=str(remote.get("stability_channel") or stability),
            security_critical=bool(remote.get("security_critical", False)),
            compatibility=dep.to_dict(),
            compatibility_status=compat["status"],
            compatibility_message=compat["summary"],
            artifact_location=str(remote.get("bundle_url") or ""),
            artifact_sha256=whl_sha,
            signature_info=sig_info,
            status=status,
            install_status="available" if is_newer else "installed",
            progress_pct=0 if is_newer else 100,
            status_detail=detail,
            last_successful_check_utc=utc_now_iso(),
            recovery_available=bool(previous_version),
            restart_required=bool(env_info["antigravity_configured"]) and is_newer,
            install_context=env_info["context_label"],
            extra={
                "context_id": env_info["context"],
                "isolated_venv": bool(env_info["isolated"]),
                "antigravity_configured": bool(env_info["antigravity_configured"]),
                "bundle_filename": bundle_filename,
            },
        )

    def _run_pip(self, py_exe: Path, spec: str) -> None:
        if self.require_verified_artifact:
            raise McpUpdateError(
                "UNVERIFIED_ARTIFACT_BLOCKED: Refusing unhashed pip spec installation; "
                "use hash-pinned verified wheel staging."
            )
        cmd = [str(py_exe), "-m", "pip", "install", "--no-input", "--upgrade", spec]
        if self.pip_index_url:
            cmd.extend(["--index-url", self.pip_index_url])
        if self.find_links_dir:
            cmd.extend(["--find-links", str(self.find_links_dir)])
            if not self.pip_index_url:
                cmd.append("--no-index")
        if self._pip_runner is not None:
            proc = self._pip_runner(cmd)
        else:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180.0)
        if proc.returncode != 0:
            raise McpUpdateError(f"pip failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()[:400]}")

    def _find_local_wheel(self, version: str) -> Optional[Path]:
        if not self.find_links_dir or not self.find_links_dir.is_dir():
            return None
        pkg_norm = self.package_name.replace("-", "_").lower()
        prefix = f"{pkg_norm}-{version}-"
        for child in sorted(self.find_links_dir.iterdir(), key=lambda p: p.name):
            if child.is_file() and child.name.lower().startswith(prefix) and child.name.lower().endswith(".whl"):
                return child
        return None

    def _stage_verified_wheel(
        self,
        *,
        stage_dir: Path,
        target_version: str,
        expected_sha256: str,
        bundle_url: str = "",
        bundle_filename: str = "",
        wheel_path: Optional[Path] = None,
    ) -> Tuple[Path, Path]:
        """Download or copy exact wheel into isolated stage dir, verify filename + SHA-256, and write hash-pinned requirements."""
        exp_sha = str(expected_sha256 or "").strip().lower()
        if not is_valid_sha256_hex(exp_sha):
            raise McpUpdateError(
                f"UNVERIFIED_ARTIFACT_BLOCKED: Valid 64-hex SHA-256 digest required for {self.package_name}=={target_version}."
            )
        pkg_norm = self.package_name.replace("-", "_").lower()
        expected_prefix = f"{pkg_norm}-{str(target_version).lower()}-"

        local_src = Path(wheel_path) if wheel_path is not None else self._find_local_wheel(target_version)
        if local_src is not None:
            if not local_src.is_file():
                raise McpUpdateError(f"Wheel file not found: {local_src}")
            fname = validate_single_filename(local_src.name)
            if not fname.lower().startswith(expected_prefix) or not fname.lower().endswith(".whl"):
                raise McpUpdateError(f"Wheel filename {fname!r} does not match {self.package_name}=={target_version}.")
            staged_whl = stage_dir / fname
            shutil.copy2(local_src, staged_whl)
        elif bundle_url:
            import urllib.parse

            cur = validate_https_url(bundle_url, allow_loopback_http=self.allow_loopback_http)
            raw_fn = bundle_filename or Path(urllib.parse.urlparse(cur).path).name
            fname = validate_single_filename(raw_fn)
            if not fname.lower().startswith(expected_prefix) or not fname.lower().endswith(".whl"):
                raise McpUpdateError(f"Remote wheel filename {fname!r} does not match {self.package_name}=={target_version}.")
            staged_whl = stage_dir / fname
            max_bytes = 64 * 1024 * 1024
            total = 0
            with httpx.Client(timeout=30.0, headers={"User-Agent": "DevForge-MCP-Updater/1.0"}) as client:
                for _ in range(4):
                    with client.stream("GET", cur, follow_redirects=False) as resp:
                        if resp.status_code in (301, 302, 303, 307, 308):
                            loc = resp.headers.get("location") or ""
                            cur = validate_https_url(
                                urllib.parse.urljoin(cur, loc),
                                allow_loopback_http=self.allow_loopback_http,
                            )
                            continue
                        resp.raise_for_status()
                        with open(staged_whl, "wb") as out_fh:
                            for chunk in resp.iter_bytes(chunk_size=65536):
                                total += len(chunk)
                                if total > max_bytes:
                                    raise McpUpdateError(f"Wheel download exceeded {max_bytes} byte limit.")
                                out_fh.write(chunk)
                        break
                else:
                    raise McpUpdateError("Too many HTTP redirects while downloading wheel.")
        else:
            raise McpUpdateError(
                f"UNVERIFIED_ARTIFACT_BLOCKED: No local wheel or verifiable download URL for {self.package_name}=={target_version}."
            )

        actual_sha = hashlib.sha256(staged_whl.read_bytes()).hexdigest().lower()
        if actual_sha != exp_sha:
            try:
                staged_whl.unlink()
            except OSError:
                pass
            raise McpUpdateError(
                f"CHECKSUM_MISMATCH on {staged_whl.name}: expected {exp_sha}, got {actual_sha}."
            )

        req_path = stage_dir / "pinned_requirements.txt"
        req_path.write_text(f"{self.package_name}=={target_version} --hash=sha256:{exp_sha}\n", encoding="utf-8")
        return staged_whl, req_path

    def _run_hash_pinned_pip(self, py_exe: Path, stage_dir: Path, req_path: Path) -> None:
        cmd = [
            str(py_exe),
            "-m",
            "pip",
            "install",
            "--no-input",
            "--upgrade",
            "--no-deps",
            "--only-binary=:all:",
            "--require-hashes",
            "--no-index",
            "--find-links",
            str(stage_dir),
            "-r",
            str(req_path),
        ]
        if self._pip_runner is not None:
            proc = self._pip_runner(cmd)
        else:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180.0)
        if proc.returncode != 0:
            raise McpUpdateError(f"pip failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()[:400]}")

    def _verify_stdio(self, py_exe: Path) -> Dict[str, Any]:
        if self._stdio_verifier is not None:
            return self._stdio_verifier(py_exe)
        return run_mcp_stdio_verification(py_exe)

    def ensure_desktop_managed_venv(self, *, base_python: Optional[Path] = None) -> Path:
        """Create an isolated Desktop-managed MCP venv (`~/.devforge/mcp_runtime/venv`) cleanly if needed."""
        py_name = ("Scripts/python.exe" if sys.platform.startswith("win") else "bin/python")
        target_py = self.managed_venv_dir / py_name
        if target_py.is_file() and is_isolated_venv_python(target_py):
            return target_py
        creator = Path(base_python) if base_python else Path(sys.executable)
        self.managed_venv_dir.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run([str(creator), "-m", "venv", str(self.managed_venv_dir)], check=True, timeout=120.0)
        if not is_isolated_venv_python(target_py):
            raise McpUpdateError(f"Failed creating isolated Desktop-managed venv at {self.managed_venv_dir}")
        return target_py

    def upgrade(
        self,
        *,
        target_version: Optional[str] = None,
        stability: str = "stable",
        installed_desktop_version: str = "0.6.0",
        create_managed_if_missing: bool = False,
        allow_breaking_changes: bool = False,
        expected_sha256: Optional[str] = None,
        wheel_path: Optional[Path] = None,
        rollback_sha256: Optional[str] = None,
        rollback_wheel_path: Optional[Path] = None,
        signed_owner_approval: Optional[Dict[str, Any]] = None,
        trust_ring: Optional[TrustRootRing] = None,
        progress_cb: Optional[Callable[[str, int, str], None]] = None,
    ) -> Dict[str, Any]:
        """Safely upgrade ONLY the isolated MCP environment with SHA-256 + hash-pinned install, STDIO verify, and auto-rollback."""
        def _emit(st: str, pct: int, msg: str) -> None:
            if progress_cb is not None:
                progress_cb(st, pct, msg)

        with self._lock:
            env_info = self.discover_environment()
            py_exe = Path(env_info["python_exe"])
            if not env_info["isolated"]:
                if create_managed_if_missing:
                    py_exe = self.ensure_desktop_managed_venv()
                    env_info = {
                        "context": "desktop_managed",
                        "context_label": "Desktop-Managed MCP Runtime",
                        "python_exe": py_exe,
                        "isolated": True,
                        "antigravity_configured": self.antigravity_config_path.is_file(),
                    }
                else:
                    raise McpUpdateError(
                        "Safety guard blocked updating a non-isolated/global Python environment. "
                        "Configure a dedicated MCP venv or enable Desktop-managed MCP runtime."
                    )

            _emit(STATUS_VERIFYING, 10, "Inspecting current MCP installation & Antigravity config...")
            prev_ver = self.get_installed_version(env_info)
            cfg_sha_before = _sha256_file_if_exists(self.antigravity_config_path)

            baseline_stdio: Optional[Dict[str, Any]] = None
            try:
                baseline_stdio = self._verify_stdio(py_exe)
            except Exception:
                baseline_stdio = None

            remote_compat: Dict[str, Any] = {}
            bundle_url = ""
            bundle_filename = ""
            resolved_sha = str(expected_sha256 or "").strip().lower()
            if target_version is None:
                remote = self.fetch_pypi_metadata(stability=stability)
                target_version = str(remote.get("version") or "")
                remote_compat = dict(remote.get("compatibility") or {})
                bundle_url = str(remote.get("bundle_url") or "")
                bundle_filename = str(remote.get("bundle_filename") or "")
                if not resolved_sha:
                    resolved_sha = str(remote.get("bundle_sha256") or "").strip().lower()
            elif wheel_path is None and self._find_local_wheel(target_version) is None and self.pypi_json_url:
                try:
                    remote = self.fetch_pypi_metadata(stability=stability, target_version=target_version)
                    remote_compat = dict(remote.get("compatibility") or {})
                    bundle_url = str(remote.get("bundle_url") or "")
                    bundle_filename = str(remote.get("bundle_filename") or "")
                    if not resolved_sha:
                        resolved_sha = str(remote.get("bundle_sha256") or "").strip().lower()
                except McpUpdateError:
                    if self.require_verified_artifact:
                        raise

            if not target_version:
                raise McpUpdateError("No target MCP version found on PyPI.")
            if compare_versions(target_version, prev_ver) < 0:
                raise McpUpdateError(f"Downgrade blocked: target {target_version} < installed {prev_ver}.")

            if signed_owner_approval is not None:
                verify_signed_owner_approval(
                    signed_owner_approval,
                    expected_channel_id=CHANNEL_MCP,
                    expected_package_name=self.package_name,
                    expected_version=target_version,
                    expected_sha256=resolved_sha,
                    trust_ring=trust_ring or self.trust_ring,
                )

            plat, arch = current_platform_arch()
            pre_compat = CompatibilityResolver.evaluate_channel_release(
                CHANNEL_MCP,
                CompatibilityDependency.from_dict(remote_compat),
                installed_desktop_version=installed_desktop_version,
                installed_mcp_version=target_version,
                host_platform=plat,
                host_arch=arch,
            )
            if not pre_compat["compatible"]:
                raise McpUpdateError(f"MCP compatibility check failed: {pre_compat['summary']}")

            with tempfile.TemporaryDirectory(prefix="devforge_mcp_stage_") as td:
                td_root = Path(td)
                target_stage = td_root / "target"
                target_stage.mkdir(parents=True, exist_ok=True)
                rollback_stage: Optional[Tuple[Path, Path]] = None

                if self.require_verified_artifact:
                    _emit(STATUS_DOWNLOADING, 35, f"Downloading & verifying {self.package_name}=={target_version} wheel...")
                    staged_whl, target_req = self._stage_verified_wheel(
                        stage_dir=target_stage,
                        target_version=target_version,
                        expected_sha256=resolved_sha,
                        bundle_url=bundle_url,
                        bundle_filename=bundle_filename,
                        wheel_path=wheel_path,
                    )
                    # Best-effort pre-stage verified rollback wheel for prev_ver
                    try:
                        rb_url = ""
                        rb_fn = ""
                        rb_sha = str(rollback_sha256 or "").strip().lower()
                        if not rb_sha and self.pypi_json_url and prev_ver:
                            rb_meta = self.fetch_pypi_metadata(stability=stability, target_version=prev_ver)
                            rb_url = str(rb_meta.get("bundle_url") or "")
                            rb_fn = str(rb_meta.get("bundle_filename") or "")
                            rb_sha = str(rb_meta.get("bundle_sha256") or "").strip().lower()
                        if is_valid_sha256_hex(rb_sha) and prev_ver and prev_ver != target_version:
                            rb_dir = td_root / "rollback"
                            rb_dir.mkdir(parents=True, exist_ok=True)
                            _, rb_req = self._stage_verified_wheel(
                                stage_dir=rb_dir,
                                target_version=prev_ver,
                                expected_sha256=rb_sha,
                                bundle_url=rb_url,
                                bundle_filename=rb_fn,
                                wheel_path=rollback_wheel_path,
                            )
                            rollback_stage = (rb_dir, rb_req)
                    except Exception:
                        rollback_stage = None
                else:
                    _emit(STATUS_DOWNLOADING, 35, f"Installing {self.package_name}=={target_version} in isolated venv...")

                rolled_back = False
                try:
                    _emit(STATUS_INSTALLING, 60, f"Upgrading {env_info['context_label']} to v{target_version}...")
                    if self.require_verified_artifact:
                        self._run_hash_pinned_pip(py_exe, target_stage, target_req)
                    else:
                        self._run_pip(py_exe, f"{self.package_name}=={target_version}")

                    _emit(STATUS_VERIFYING, 80, "Verifying installed version & live STDIO MCP handshake...")
                    actual_ver = _probe_venv_package_version(py_exe, self.package_name) if self._version_prober is None else self._version_prober(py_exe, self.package_name)
                    if actual_ver != target_version:
                        raise McpUpdateError(f"Installed version mismatch: expected {target_version}, got {actual_ver}")

                    after_stdio = self._verify_stdio(py_exe)
                    if not after_stdio.get("handshake_ok"):
                        raise McpUpdateError("Post-upgrade MCP STDIO handshake failed.")

                    diff = CompatibilityResolver.diff_mcp_contracts(baseline_stdio, after_stdio)
                    if diff["breaking_changes_detected"] and not allow_breaking_changes:
                        raise McpUpdateError(f"Breaking MCP contract change detected: {diff['summary']}")
                    cfg_sha_after = _sha256_file_if_exists(self.antigravity_config_path)
                    if cfg_sha_before != cfg_sha_after:
                        raise McpUpdateError("Antigravity MCP config changed unexpectedly during MCP upgrade.")

                    restart_req = bool(env_info["antigravity_configured"])
                    _emit(
                        STATUS_RESTART_REQUIRED if restart_req else STATUS_UP_TO_DATE,
                        100,
                        f"MCP v{target_version} verified cleanly; restart client to reconnect." if restart_req else f"MCP v{target_version} verified cleanly.",
                    )
                    return {
                        "upgraded": True,
                        "previous_version": prev_ver,
                        "installed_version": target_version,
                        "verified_sha256": resolved_sha if self.require_verified_artifact else None,
                        "context": env_info["context"],
                        "context_label": env_info["context_label"],
                        "stdio_verified": True,
                        "contract_diff": diff,
                        "antigravity_config_preserved": True,
                        "restart_required": restart_req,
                        "rolled_back": False,
                    }
                except Exception as exc:
                    try:
                        if prev_ver and prev_ver != target_version:
                            if self.require_verified_artifact:
                                if rollback_stage is not None:
                                    self._run_hash_pinned_pip(py_exe, rollback_stage[0], rollback_stage[1])
                                    self._verify_stdio(py_exe)
                                    rolled_back = True
                            else:
                                self._run_pip(py_exe, f"{self.package_name}=={prev_ver}")
                                self._verify_stdio(py_exe)
                                rolled_back = True
                    except Exception:
                        rolled_back = False
                    raise McpUpdateError(
                        f"MCP upgrade to {target_version} failed ({exc}); rollback_restored={rolled_back}."
                    ) from exc

    def rollback(
        self,
        *,
        previous_version: str,
        expected_sha256: Optional[str] = None,
        wheel_path: Optional[Path] = None,
        progress_cb: Optional[Callable[[str, int, str], None]] = None,
    ) -> Dict[str, Any]:
        if not previous_version:
            raise McpUpdateError("No previous MCP version recorded for rollback.")
        with self._lock:
            env_info = self.discover_environment()
            py_exe = Path(env_info["python_exe"])
            if not env_info["isolated"]:
                raise McpUpdateError("Cannot rollback a non-isolated/global Python environment.")
            if progress_cb:
                progress_cb(STATUS_INSTALLING, 40, f"Restoring {self.package_name}=={previous_version}...")
            if self.require_verified_artifact:
                rb_url = ""
                rb_fn = ""
                rb_sha = str(expected_sha256 or "").strip().lower()
                if not rb_sha and wheel_path is None and self._find_local_wheel(previous_version) is None and self.pypi_json_url:
                    rb_meta = self.fetch_pypi_metadata(target_version=previous_version)
                    rb_url = str(rb_meta.get("bundle_url") or "")
                    rb_fn = str(rb_meta.get("bundle_filename") or "")
                    rb_sha = str(rb_meta.get("bundle_sha256") or "").strip().lower()
                with tempfile.TemporaryDirectory(prefix="devforge_mcp_rb_") as td:
                    stage_dir = Path(td)
                    _, req_p = self._stage_verified_wheel(
                        stage_dir=stage_dir,
                        target_version=previous_version,
                        expected_sha256=rb_sha,
                        bundle_url=rb_url,
                        bundle_filename=rb_fn,
                        wheel_path=wheel_path,
                    )
                    self._run_hash_pinned_pip(py_exe, stage_dir, req_p)
            else:
                self._run_pip(py_exe, f"{self.package_name}=={previous_version}")
            if progress_cb:
                progress_cb(STATUS_VERIFYING, 80, "Verifying restored MCP STDIO handshake...")
            stdio_res = self._verify_stdio(py_exe)
            if not stdio_res.get("handshake_ok"):
                raise McpUpdateError("Restored MCP failed STDIO handshake check.")
            return {
                "rolled_back": True,
                "restored_version": previous_version,
                "stdio_verified": True,
                "context_label": env_info["context_label"],
            }
