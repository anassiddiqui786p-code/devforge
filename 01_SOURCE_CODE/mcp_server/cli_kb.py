"""
DEVFORGE Official Knowledge End-User CLI (`devforge-kb`)

User-facing CLI distributed with `devforge-mcp` for managing local Layer-A Official Knowledge:
  - Inspect status & sync history (never modifies Personal PEI)
  - Check for signed updates from GitHub Releases, static HTTPS manifest, or local mirror
  - Download, verify Ed25519 signature + SHA-256 + schema, and install atomically
  - Import offline `.zip` or signed bundle directory
  - Roll back cleanly to previous verified release
  - Run local diagnostics & print standard MCP client configuration
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional

_PKG_DIR = Path(__file__).resolve().parent
_SRC_DIR = _PKG_DIR.parent
_REPO_ROOT = _SRC_DIR.parent
for _p in (str(_SRC_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ceicle.experience_memory import default_ceicle_db_path  # noqa: E402
from mcp_server.service import SERVER_VERSION  # noqa: E402
from pei.official_distribution import (  # noqa: E402
    GitHubReleasesDistributionChannel,
    HttpManifestDistributionChannel,
    LocalDirectoryDistributionChannel,
)
from pei.official_trust_roots import get_embedded_trust_ring  # noqa: E402
from pei.official_update_manager import (  # noqa: E402
    OfficialKnowledgeHolder,
    OfficialKnowledgeUpdateManager,
    default_official_root_dir,
)


def _resolve_channel(args: argparse.Namespace):
    if getattr(args, "github_repo", None):
        parts = str(args.github_repo).strip().split("/", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise ValueError("--github-repo must use 'owner/repo' format.")
        return GitHubReleasesDistributionChannel(
            parts[0],
            parts[1],
            api_base=getattr(args, "api_base", "https://api.github.com"),
            allow_loopback_http=bool(getattr(args, "allow_loopback_http", False)),
        )
    if getattr(args, "index_url", None):
        return HttpManifestDistributionChannel(
            str(args.index_url),
            allow_loopback_http=bool(getattr(args, "allow_loopback_http", False)),
        )
    if getattr(args, "mirror_dir", None):
        return LocalDirectoryDistributionChannel(Path(args.mirror_dir))
    raise ValueError("Provide a source: --github-repo owner/repo, --index-url https://..., or --mirror-dir PATH.")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="devforge-kb", description="DEVFORGE Official Knowledge Manager CLI")
    p.add_argument("--version", action="version", version=f"devforge-kb {SERVER_VERSION}")
    p.add_argument("--official-root", type=str, default=None, help="Override Layer-A directory (default ~/.devforge/official)")
    p.add_argument("--db-path", type=str, default=None, help="Personal PEI SQLite path (for read-only doctor check)")

    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show active Official KB release, sync report, and Personal PEI isolation status.")
    sub.add_parser("trust-roots", help="Inspect embedded pinned Ed25519 signing trust roots.")
    sub.add_parser("rollback", help="Verify previous immutable Official KB release and roll back atomically.")
    sub.add_parser("doctor", help="Check installation health, SQLite integrity, trust roots, and MCP client config.")

    for cmd_name, help_txt in (
        ("check-updates", "Check channel for newer signed Official KB releases (read-only)."),
        ("update", "Download, verify signature + SHA-256 + schema, and install Official KB update atomically."),
    ):
        c = sub.add_parser(cmd_name, help=help_txt)
        c.add_argument("--github-repo", type=str, default=None, help="GitHub owner/repo (e.g. anassiddiqui786p-code/devforge)")
        c.add_argument("--api-base", type=str, default="https://api.github.com", help="Optional GitHub API base URL")
        c.add_argument("--index-url", type=str, default=None, help="Static HTTPS latest_release.json URL")
        c.add_argument("--mirror-dir", type=str, default=None, help="Local/air-gapped signed mirror directory")
        c.add_argument("--allow-loopback-http", action="store_true", help=argparse.SUPPRESS)

    iz = sub.add_parser("install-zip", help="Install an offline signed `.zip` Official KB bundle.")
    iz.add_argument("zip_path", type=str)

    id_cmd = sub.add_parser("install-dir", help="Install an unpacked signed Official KB bundle directory.")
    id_cmd.add_argument("bundle_dir", type=str)

    return p


def _doctor_report(*, official_root: Optional[Path], db_path: Optional[Path]) -> Dict[str, Any]:
    off_root = official_root if official_root is not None else default_official_root_dir()
    pei_db = db_path if db_path is not None else default_ceicle_db_path()
    holder = OfficialKnowledgeHolder(official_root=off_root)
    try:
        off_status = holder.get_status_snapshot()
    finally:
        holder.close()
    ring = get_embedded_trust_ring()

    pei_integrity = "not_initialized_yet"
    if pei_db.is_file():
        con = sqlite3.connect(f"{pei_db.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
        try:
            con.execute("PRAGMA query_only=ON;")
            pei_integrity = str(con.execute("PRAGMA integrity_check").fetchone()[0])
        finally:
            con.close()

    return {
        "package_version": SERVER_VERSION,
        "official_root": str(off_root),
        "official_kb": off_status,
        "personal_pei_db": str(pei_db),
        "personal_pei_integrity": pei_integrity,
        "pinned_trust_roots": [e.to_dict() for e in ring.list_entries()],
        "mcp_client_config_example": {
            "mcpServers": {
                "devforge": {
                    "command": sys.executable,
                    "args": ["-m", "mcp_server", "--mode", "read_only"],
                }
            }
        },
        "cli_client_config_example": {
            "mcpServers": {
                "devforge": {
                    "command": "devforge-mcp",
                    "args": ["--mode", "read_only"],
                }
            }
        },
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    off_root = Path(args.official_root) if args.official_root else None
    db_path = Path(args.db_path) if args.db_path else None
    mgr = OfficialKnowledgeUpdateManager(official_root=off_root, app_version=SERVER_VERSION)

    if args.command == "status":
        print(json.dumps({"status": "OK", "sync_report": mgr.get_sync_report()}, indent=2))
        return 0
    if args.command == "trust-roots":
        ring = get_embedded_trust_ring()
        print(json.dumps({"status": "OK", "trust_roots": [e.to_dict() for e in ring.list_entries()]}, indent=2))
        return 0
    if args.command == "rollback":
        print(json.dumps({"status": "OK", "rollback": mgr.rollback_to_previous()}, indent=2))
        return 0
    if args.command == "install-zip":
        print(json.dumps({"status": "OK", "install": mgr.install_from_zip(Path(args.zip_path))}, indent=2))
        return 0
    if args.command == "install-dir":
        print(json.dumps({"status": "OK", "install": mgr.install_from_bundle_dir(Path(args.bundle_dir))}, indent=2))
        return 0
    if args.command == "check-updates":
        ch = _resolve_channel(args)
        print(json.dumps({"status": "OK", "update_check": mgr.check_for_updates(ch)}, indent=2))
        return 0
    if args.command == "update":
        ch = _resolve_channel(args)
        print(json.dumps({"status": "OK", "update": mgr.download_and_install_update(ch)}, indent=2))
        return 0
    if args.command == "doctor":
        print(json.dumps({"status": "OK", "doctor": _doctor_report(official_root=off_root, db_path=db_path)}, indent=2))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
