"""
DEVFORGE MCP-06 Track II — Public Official Knowledge Distribution Channels & Registry Discovery

Implements:
  - Primary public channel: GitHubReleasesDistributionChannel (HTTPS REST API + asset download)
  - Fallback HTTP channel: HttpManifestDistributionChannel (static HTTPS release index JSON)
  - Offline/air-gapped mirror channel: LocalDirectoryDistributionChannel
  - Interrupted/truncated download guards & HTTPS enforcement (loopback HTTP allowed ONLY in tests)
  - Optional Official MCP Registry (`server.json`) discovery generator & validator (never hosts KB)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Protocol
import httpx


DEFAULT_MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024  # 64 MiB bounded bundle cap


class DistributionChannelError(RuntimeError):
    """Raised when a remote or local distribution channel fails discovery or download."""


class TransportPolicyError(DistributionChannelError):
    """Raised when an unencrypted non-loopback HTTP URL or unsafe redirect is supplied."""


def _validate_channel_url(url: str, *, allow_loopback_http: bool = False) -> str:
    parsed = urllib.parse.urlparse(str(url or "").strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https":
        if not host:
            raise TransportPolicyError(f"HTTPS URL missing hostname: {url!r}")
        return url.strip()
    if scheme == "http" and allow_loopback_http and host in ("127.0.0.1", "localhost", "::1"):
        return url.strip()
    raise TransportPolicyError(
        f"Blocked non-HTTPS distribution URL {url!r}: HTTPS is required outside loopback test servers."
    )


_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$")


def _validate_single_segment_filename(filename: str) -> str:
    fn = str(filename or "").strip()
    if not fn or "/" in fn or "\\" in fn or ".." in fn or ":" in fn or not _SAFE_FILENAME_RE.match(fn) or Path(fn).name != fn:
        raise TransportPolicyError(f"Unsafe or non-single-segment bundle_filename rejected: {filename!r}")
    return fn


@dataclass(frozen=True)
class DistributionReleaseInfo:
    channel_name: str
    tag_name: str
    kb_release_version: str
    monotonic_revision: int
    bundle_filename: str
    bundle_url: str
    manifest_url: str
    signature_url: str
    min_devforge_version: str = "0.6.0"
    max_devforge_version: str = ""
    kb_format_version: int = 1
    key_id: str = ""
    bundle_sha256: str = ""
    release_notes: str = ""
    published_at_utc: str = ""

    def __post_init__(self) -> None:
        _validate_single_segment_filename(self.bundle_filename)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DistributionChannel(Protocol):
    channel_name: str

    def fetch_latest_release(self) -> Optional[DistributionReleaseInfo]:
        ...

    def download_release_bundle(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
        ...


def _http_get_json(
    client: httpx.Client,
    url: str,
    *,
    allow_loopback_http: bool,
    max_redirects: int = 3,
    allow_404: bool = False,
) -> Optional[Any]:
    """Perform bounded redirect-validated HTTPS GET returning parsed JSON (or None on allowed 404)."""
    cur_url = _validate_channel_url(url, allow_loopback_http=allow_loopback_http)
    for _ in range(max_redirects + 1):
        resp = client.get(cur_url, follow_redirects=False)
        if allow_404 and resp.status_code == 404:
            return None
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("location") or ""
            next_url = urllib.parse.urljoin(cur_url, loc)
            cur_url = _validate_channel_url(next_url, allow_loopback_http=allow_loopback_http)
            continue
        resp.raise_for_status()
        return resp.json()
    raise DistributionChannelError(f"Exceeded max redirects ({max_redirects}) fetching {url!r}.")


def _download_bounded(
    client: httpx.Client,
    url: str,
    dest_path: Path,
    *,
    allow_loopback_http: bool,
    max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
    expected_size: Optional[int] = None,
) -> Path:
    safe_name = _validate_single_segment_filename(dest_path.name)
    safe_dest = (dest_path.parent.resolve() / safe_name).resolve()
    if safe_dest.parent != dest_path.parent.resolve():
        raise TransportPolicyError(f"Path containment violation for {dest_path!r}")
    safe_url = _validate_channel_url(url, allow_loopback_http=allow_loopback_http)
    tmp_path = safe_dest.with_name(f"{safe_dest.name}.part")
    if tmp_path.exists():
        tmp_path.unlink()
    total = 0
    try:
        with client.stream("GET", safe_url, follow_redirects=False) as resp:
            if resp.status_code in (301, 302, 303, 307, 308):
                redir = resp.headers.get("location") or ""
                _validate_channel_url(redir, allow_loopback_http=allow_loopback_http)
                with client.stream("GET", redir, follow_redirects=False) as r2:
                    r2.raise_for_status()
                    with open(tmp_path, "wb") as fh:
                        for chunk in r2.iter_bytes(chunk_size=65536):
                            total += len(chunk)
                            if total > max_bytes:
                                raise DistributionChannelError(f"Download exceeded {max_bytes} bytes limit.")
                            fh.write(chunk)
                        fh.flush()
            else:
                resp.raise_for_status()
                with open(tmp_path, "wb") as fh:
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        total += len(chunk)
                        if total > max_bytes:
                            raise DistributionChannelError(f"Download exceeded {max_bytes} bytes limit.")
                        fh.write(chunk)
                    fh.flush()
        if expected_size is not None and int(expected_size) > 0 and total != int(expected_size):
            raise DistributionChannelError(
                f"Interrupted or truncated download on {dest_path.name}: expected {expected_size} bytes, got {total}."
            )
        tmp_path.replace(safe_dest)
        return safe_dest
    except (TransportPolicyError, DistributionChannelError):
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    except Exception as exc:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise DistributionChannelError(f"Download failed for {dest_path.name}: {exc}") from exc


class GitHubReleasesDistributionChannel:
    """
    Primary Track II distribution adapter querying GitHub Releases assets
    (`manifest.json`, `manifest.json.sig`, `devforge-official-kb-*.db.gz`).
    Supports custom `api_base` + `allow_loopback_http=True` for local integration tests.
    """

    channel_name = "github_releases"

    def __init__(
        self,
        owner: str,
        repo: str,
        *,
        api_base: str = "https://api.github.com",
        allow_loopback_http: bool = False,
        timeout_s: float = 15.0,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.owner = str(owner).strip()
        self.repo = str(repo).strip()
        if not self.owner or not self.repo:
            raise ValueError("GitHub owner and repo must be non-empty.")
        self.allow_loopback_http = bool(allow_loopback_http)
        self.api_base = _validate_channel_url(api_base.rstrip("/"), allow_loopback_http=self.allow_loopback_http)
        self.timeout_s = float(timeout_s)
        self._external_client = http_client

    def _client(self) -> httpx.Client:
        if self._external_client is not None:
            return self._external_client
        return httpx.Client(
            timeout=self.timeout_s,
            headers={"Accept": "application/vnd.github+json", "User-Agent": "DevForge-MCP06-Updater/1.0"},
        )

    def fetch_latest_release(self) -> Optional[DistributionReleaseInfo]:
        url = f"{self.api_base}/repos/{self.owner}/{self.repo}/releases/latest"
        owns = self._external_client is None
        client = self._client()
        try:
            rel = _http_get_json(
                client,
                url,
                allow_loopback_http=self.allow_loopback_http,
                allow_404=True,
            )
            if rel is None:
                return None
            assets = {str(a.get("name") or ""): a for a in (rel.get("assets") or [])}
            man_asset = assets.get("manifest.json") or assets.get("release_manifest.json")
            sig_asset = assets.get("manifest.json.sig")
            gz_asset = next((a for n, a in assets.items() if n.endswith(".db.gz")), None)
            if not man_asset or not sig_asset or not gz_asset:
                raise DistributionChannelError(
                    "GitHub Release is incomplete: requires manifest.json, manifest.json.sig, and *.db.gz asset."
                )
            man_url = str(man_asset["browser_download_url"])
            manifest = _http_get_json(
                client,
                man_url,
                allow_loopback_http=self.allow_loopback_http,
            )
            return DistributionReleaseInfo(
                channel_name=self.channel_name,
                tag_name=str(rel.get("tag_name") or manifest.get("kb_release_version") or ""),
                kb_release_version=str(manifest.get("kb_release_version") or ""),
                monotonic_revision=int(manifest.get("monotonic_revision") or 0),
                bundle_filename=str(manifest.get("bundle_filename") or gz_asset["name"]),
                bundle_url=str(gz_asset["browser_download_url"]),
                manifest_url=man_url,
                signature_url=str(sig_asset["browser_download_url"]),
                min_devforge_version=str(manifest.get("min_devforge_version") or "0.6.0"),
                max_devforge_version=str(manifest.get("max_devforge_version") or ""),
                kb_format_version=int(manifest.get("kb_format_version") or 1),
                key_id=str(manifest.get("key_id") or ""),
                bundle_sha256=str(manifest.get("bundle_sha256") or ""),
                release_notes=str(manifest.get("release_notes") or manifest.get("changelog_summary") or rel.get("body") or ""),
                published_at_utc=str(rel.get("published_at") or manifest.get("created_at_utc") or ""),
            )
        except DistributionChannelError:
            raise
        except Exception as exc:
            raise DistributionChannelError(f"GitHub Releases discovery failed: {exc}") from exc
        finally:
            if owns:
                client.close()

    def download_manifest_and_sig(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
        out_dir = Path(dest_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        owns = self._external_client is None
        client = self._client()
        try:
            _download_bounded(
                client, info.manifest_url, out_dir / "manifest.json", allow_loopback_http=self.allow_loopback_http
            )
            _download_bounded(
                client, info.signature_url, out_dir / "manifest.json.sig", allow_loopback_http=self.allow_loopback_http
            )
            return out_dir
        finally:
            if owns:
                client.close()

    def download_payload(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
        out_dir = Path(dest_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_fn = _validate_single_segment_filename(info.bundle_filename)
        owns = self._external_client is None
        client = self._client()
        try:
            _download_bounded(
                client, info.bundle_url, out_dir / safe_fn, allow_loopback_http=self.allow_loopback_http
            )
            return out_dir
        finally:
            if owns:
                client.close()

    def download_release_bundle(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
        self.download_manifest_and_sig(info, dest_dir)
        return self.download_payload(info, dest_dir)


class HttpManifestDistributionChannel:
    """Fallback static-HTTPS `latest_release.json` distribution channel."""

    channel_name = "http_static_manifest"

    def __init__(
        self,
        index_url: str,
        *,
        allow_loopback_http: bool = False,
        timeout_s: float = 15.0,
        http_client: Optional[httpx.Client] = None,
    ) -> None:
        self.allow_loopback_http = bool(allow_loopback_http)
        self.index_url = _validate_channel_url(index_url, allow_loopback_http=self.allow_loopback_http)
        self.timeout_s = float(timeout_s)
        self._external_client = http_client

    def _client(self) -> httpx.Client:
        if self._external_client is not None:
            return self._external_client
        return httpx.Client(timeout=self.timeout_s, headers={"User-Agent": "DevForge-MCP06-Updater/1.0"})

    def fetch_latest_release(self) -> Optional[DistributionReleaseInfo]:
        owns = self._external_client is None
        client = self._client()
        try:
            doc = _http_get_json(
                client,
                self.index_url,
                allow_loopback_http=self.allow_loopback_http,
                allow_404=True,
            )
            if doc is None:
                return None
            return DistributionReleaseInfo(
                channel_name=self.channel_name,
                tag_name=str(doc.get("tag_name") or doc.get("kb_release_version") or ""),
                kb_release_version=str(doc["kb_release_version"]),
                monotonic_revision=int(doc["monotonic_revision"]),
                bundle_filename=str(doc["bundle_filename"]),
                bundle_url=_validate_channel_url(str(doc["bundle_url"]), allow_loopback_http=self.allow_loopback_http),
                manifest_url=_validate_channel_url(str(doc["manifest_url"]), allow_loopback_http=self.allow_loopback_http),
                signature_url=_validate_channel_url(str(doc["signature_url"]), allow_loopback_http=self.allow_loopback_http),
                min_devforge_version=str(doc.get("min_devforge_version") or "0.6.0"),
                max_devforge_version=str(doc.get("max_devforge_version") or ""),
                kb_format_version=int(doc.get("kb_format_version") or 1),
                key_id=str(doc.get("key_id") or ""),
                bundle_sha256=str(doc.get("bundle_sha256") or ""),
                release_notes=str(doc.get("release_notes") or ""),
                published_at_utc=str(doc.get("published_at_utc") or ""),
            )
        except DistributionChannelError:
            raise
        except Exception as exc:
            raise DistributionChannelError(f"Static HTTPS manifest discovery failed: {exc}") from exc
        finally:
            if owns:
                client.close()

    def download_manifest_and_sig(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
        out_dir = Path(dest_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        owns = self._external_client is None
        client = self._client()
        try:
            _download_bounded(
                client, info.manifest_url, out_dir / "manifest.json", allow_loopback_http=self.allow_loopback_http
            )
            _download_bounded(
                client, info.signature_url, out_dir / "manifest.json.sig", allow_loopback_http=self.allow_loopback_http
            )
            return out_dir
        finally:
            if owns:
                client.close()

    def download_payload(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
        out_dir = Path(dest_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_fn = _validate_single_segment_filename(info.bundle_filename)
        owns = self._external_client is None
        client = self._client()
        try:
            _download_bounded(
                client, info.bundle_url, out_dir / safe_fn, allow_loopback_http=self.allow_loopback_http
            )
            return out_dir
        finally:
            if owns:
                client.close()

    def download_release_bundle(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
        self.download_manifest_and_sig(info, dest_dir)
        return self.download_payload(info, dest_dir)


class LocalDirectoryDistributionChannel:
    """Air-gapped / offline filesystem mirror channel performing full trust/signature/checksum verification before selection."""

    channel_name = "offline_directory"
    supports_context_discovery = True

    def __init__(
        self,
        mirror_root: Path,
        *,
        trust_ring: Optional[Any] = None,
        app_version: str = "0.6.0",
        supported_kb_format_version: int = 1,
    ) -> None:
        self.mirror_root = Path(mirror_root)
        self.trust_ring = trust_ring
        self.app_version = str(app_version)
        self.supported_kb_format_version = int(supported_kb_format_version)
        self.last_rejected_candidates: List[Dict[str, Any]] = []

    @staticmethod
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

    def fetch_latest_release(
        self,
        *,
        trust_ring: Optional[Any] = None,
        app_version: Optional[str] = None,
        supported_kb_format_version: Optional[int] = None,
        current_revision: Optional[int] = None,
    ) -> Optional[DistributionReleaseInfo]:
        from .official_trust_roots import get_embedded_trust_ring, verify_manifest_signature

        self.last_rejected_candidates = []
        if not self.mirror_root.is_dir():
            return None

        ring = trust_ring if trust_ring is not None else (
            self.trust_ring if self.trust_ring is not None else get_embedded_trust_ring()
        )
        eff_app_ver = self._parse_semver(app_version or self.app_version)
        max_fmt = int(
            supported_kb_format_version if supported_kb_format_version is not None else self.supported_kb_format_version
        )
        cur_rev = int(current_revision) if current_revision is not None else 0

        valid_candidates: List[Tuple[int, Path, Dict[str, Any], str]] = []
        candidates = [self.mirror_root] + sorted((p for p in self.mirror_root.iterdir() if p.is_dir()), key=lambda p: p.name)
        saw_candidate_dir = False

        for d in candidates:
            mp = d / "manifest.json"
            if not mp.is_file() and (d / "release_manifest.json").is_file():
                mp = d / "release_manifest.json"
            sp = d / "manifest.json.sig"
            if not mp.is_file() or not sp.is_file():
                continue
            saw_candidate_dir = True
            cand_rev = -1
            try:
                man = json.loads(mp.read_text(encoding="utf-8"))
                if not isinstance(man, dict):
                    raise DistributionChannelError("Manifest JSON root must be an object.")
                for req_k in ("kb_release_version", "monotonic_revision", "bundle_filename", "bundle_sha256"):
                    if req_k not in man:
                        raise DistributionChannelError(f"Manifest missing required field {req_k!r}.")
                cand_rev = int(man["monotonic_revision"])
                safe_fn = _validate_single_segment_filename(str(man["bundle_filename"]))
                bundle_path = d / safe_fn
                if not bundle_path.is_file():
                    raise DistributionChannelError(f"Compressed payload missing: {bundle_path}")

                # 1. Validate signing key trust, revocation state, and Ed25519 signature BEFORE selecting candidate
                sig_b64 = sp.read_text(encoding="utf-8").strip()
                verify_manifest_signature(man, sig_b64, trust_ring=ring)

                # 2. Validate payload SHA-256 checksum
                actual_sha = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
                if actual_sha != str(man["bundle_sha256"]):
                    raise DistributionChannelError(
                        f"CHECKSUM_MISMATCH on {safe_fn}: expected {man['bundle_sha256']}, got {actual_sha}"
                    )

                # 3. Validate schema compatibility & app version bounds
                kb_fmt = int(man.get("kb_format_version") or 1)
                if kb_fmt > max_fmt:
                    raise DistributionChannelError(
                        f"Incompatible kb_format_version={kb_fmt} > supported {max_fmt}"
                    )
                min_raw = str(man.get("min_devforge_version") or "").strip()
                if min_raw and eff_app_ver < self._parse_semver(min_raw):
                    raise DistributionChannelError(
                        f"Incompatible app version: requires >= {min_raw}"
                    )
                max_raw = str(man.get("max_devforge_version") or "").strip()
                if max_raw and eff_app_ver > self._parse_semver(max_raw):
                    raise DistributionChannelError(
                        f"Incompatible app version: supports <= {max_raw}"
                    )

                # 4. Anti-downgrade filter when an active revision is already installed
                if cur_rev > 0 and cand_rev < cur_rev:
                    raise DistributionChannelError(
                        f"Downgrade candidate rev={cand_rev} < active rev={cur_rev}"
                    )

                valid_candidates.append((cand_rev, d, man, safe_fn))
            except Exception as exc:
                self.last_rejected_candidates.append(
                    {"dir": str(d), "monotonic_revision": cand_rev, "error": f"{type(exc).__name__}: {exc}"}
                )
                continue

        if not valid_candidates:
            if saw_candidate_dir and self.last_rejected_candidates:
                worst = max(self.last_rejected_candidates, key=lambda x: int(x.get("monotonic_revision") or -1))
                raise DistributionChannelError(
                    f"No valid signed compatible release in {self.mirror_root}: {worst['error']}"
                )
            return None

        _rev, rel_dir, man, safe_fn = max(valid_candidates, key=lambda item: item[0])
        return DistributionReleaseInfo(
            channel_name=self.channel_name,
            tag_name=f"v{man['kb_release_version']}_r{man['monotonic_revision']}",
            kb_release_version=str(man["kb_release_version"]),
            monotonic_revision=int(man["monotonic_revision"]),
            bundle_filename=safe_fn,
            bundle_url=str((rel_dir / safe_fn).resolve()),
            manifest_url=str((rel_dir / ("manifest.json" if (rel_dir / "manifest.json").is_file() else "release_manifest.json")).resolve()),
            signature_url=str((rel_dir / "manifest.json.sig").resolve()),
            min_devforge_version=str(man.get("min_devforge_version") or "0.6.0"),
            max_devforge_version=str(man.get("max_devforge_version") or ""),
            kb_format_version=int(man.get("kb_format_version") or 1),
            key_id=str(man.get("key_id") or ""),
            bundle_sha256=str(man.get("bundle_sha256") or ""),
            release_notes=str(man.get("release_notes") or man.get("changelog_summary") or ""),
            published_at_utc=str(man.get("created_at_utc") or ""),
        )

    def download_release_bundle(self, info: DistributionReleaseInfo, dest_dir: Path) -> Path:
        out_dir = Path(dest_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe_fn = _validate_single_segment_filename(info.bundle_filename)
        src_bundle = Path(info.bundle_url).resolve()
        if not src_bundle.is_file() or src_bundle.name != safe_fn:
            raise DistributionChannelError(f"Unsafe or missing mirror payload: {info.bundle_url!r}")
        shutil.copy2(info.manifest_url, out_dir / "manifest.json")
        shutil.copy2(info.signature_url, out_dir / "manifest.json.sig")
        shutil.copy2(src_bundle, out_dir / safe_fn)
        return out_dir


def build_registry_server_json(
    *,
    github_username: str,
    repo_name: str = "devforge",
    remote_mcp_url: str,
    version: str = "1.0.0",
) -> Dict[str, Any]:
    """
    Generate Official MCP Registry discovery metadata (`server.json`, 2025-12-11 schema).
    Strictly metadata-only: remote `streamable-http` URL only, NO PyPI / `packages`.
    """
    uname = str(github_username or "").strip()
    if not uname:
        raise ValueError("github_username must be non-empty.")
    url = _validate_channel_url(remote_mcp_url, allow_loopback_http=False)
    doc: Dict[str, Any] = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        "name": f"io.github.{uname}/{repo_name}",
        "title": "DevForge Engineering Intelligence",
        "description": "Evidence-backed official engineering intelligence, architecture guidance, and verified technology competence.",
        "repository": {
            "url": f"https://github.com/{uname}/{repo_name}",
            "source": "github",
        },
        "version": str(version),
        "remotes": [
            {
                "type": "streamable-http",
                "url": url,
            }
        ],
    }
    validate_registry_server_json(doc)
    return doc


def validate_registry_server_json(doc: Dict[str, Any]) -> None:
    """Validate Official MCP Registry `server.json` policy (remote HTTPS only, zero PyPI)."""
    if not isinstance(doc, dict):
        raise ValueError("server.json must be a JSON object.")
    if "packages" in doc:
        raise ValueError("PyPI/packages array prohibited by DevForge policy.")
    for req in ("$schema", "name", "version", "remotes"):
        if not doc.get(req):
            raise ValueError(f"server.json missing required field {req!r}.")
    if not re.match(r"^io\.github\.[A-Za-z0-9\-]+/[A-Za-z0-9_.\-]+$", str(doc["name"])):
        raise ValueError(f"Invalid GitHub reverse-DNS name: {doc['name']!r}")
    remotes = doc["remotes"]
    if not isinstance(remotes, list) or not remotes:
        raise ValueError("server.json remotes must be a non-empty list.")
    for r in remotes:
        if r.get("type") != "streamable-http":
            raise ValueError(f"Unsupported remote transport in server.json: {r.get('type')!r}")
        _validate_channel_url(str(r.get("url") or ""), allow_loopback_http=False)
