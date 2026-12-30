"""
DEVFORGE MCP-01 — Safe Read-Only CLI Launcher (`python -m mcp_server`)

Usage:
  devforge-mcp --mode read_only
  python -m mcp_server --mode read_only
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import List, Optional

_PKG_DIR = Path(__file__).resolve().parent
_SRC_DIR = _PKG_DIR.parent
_REPO_ROOT = _SRC_DIR.parent
for _p in (str(_REPO_ROOT), str(_SRC_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import anyio  # noqa: E402

from mcp_server.server import configure_stderr_logging, serve_stdio  # noqa: E402
from mcp_server.service import SERVER_VERSION  # noqa: E402


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="DEVFORGE MCP Server (Local STDIO default / Optional Streamable HTTP)")
    parser.add_argument("--version", action="version", version=f"devforge-mcp {SERVER_VERSION}")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable_http"],
        default="stdio",
        help="Default stdio keeps local private operation; streamable_http enables optional remote official-only MCP gateway.",
    )
    parser.add_argument(
        "--mode",
        choices=["read_only", "session_capture", "learning_curate"],
        default="read_only",
        help="Default read_only disables writes; session_capture enables opt-in sessions; learning_curate adds gated MCP-04 learning tools.",
    )
    parser.add_argument("--db-path", type=str, default=None, help="Optional path to ceicle_memory.db (STDIO only)")
    parser.add_argument("--client-id", type=str, default="mcp_client", help="Calling MCP client identity for ownership & status")
    parser.add_argument("--busy-timeout-ms", type=int, default=10000, help="SQLite busy_timeout in milliseconds")
    parser.add_argument("--staging-dir", type=str, default=None, help="Optional session recovery staging directory")
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Optional remote HTTP bind host")
    parser.add_argument("--port", type=int, default=8765, help="Optional remote HTTP port")
    parser.add_argument("--profile", choices=["local_http_test", "staging", "production"], default="local_http_test")
    parser.add_argument("--official-root", type=str, default=None, help="Optional Layer-A official root directory")
    parser.add_argument("--auth-db-path", type=str, default=None, help="Optional remote OAuth/token SQLite DB")
    parser.add_argument("--enable-swarm", action="store_true", help="Enable additive lazy-loaded Swarm MCP tools")
    parser.add_argument("--swarm-db-path", type=str, default=None, help="Optional isolated Swarm runtime SQLite DB path")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    configure_stderr_logging()
    args = parse_args(argv)
    if args.transport == "streamable_http":
        from mcp_server.http_gateway import serve_streamable_http

        return serve_streamable_http(
            host=args.host,
            port=args.port,
            profile=args.profile,
            official_root=Path(args.official_root) if args.official_root else None,
            auth_db_path=Path(args.auth_db_path) if args.auth_db_path else None,
            require_https=args.profile in ("staging", "production"),
        )

    db_path = Path(args.db_path) if args.db_path else None
    staging_dir = Path(args.staging_dir) if args.staging_dir else None
    official_root = Path(args.official_root) if args.official_root else None
    swarm_db_path = Path(args.swarm_db_path) if getattr(args, "swarm_db_path", None) else None
    try:
        return anyio.run(
            lambda: serve_stdio(
                db_path=db_path,
                client_id=args.client_id,
                busy_timeout_ms=args.busy_timeout_ms,
                access_mode=args.mode,
                staging_dir=staging_dir,
                official_root=official_root,
                enable_swarm_tools=True if getattr(args, "enable_swarm", False) else None,
                swarm_db_path=swarm_db_path,
            )
        )
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
