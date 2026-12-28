#!/usr/bin/env python3
"""
DEVFORGE MCP-01 — Safe Local Read-Only MCP Server Launcher

Launches the official-SDK STDIO MCP server cleanly without requiring callers
to pre-configure PYTHONPATH and without importing Desktop UI / ML packages.
"""

from __future__ import annotations

from pathlib import Path
import sys

BASE_DIR = Path(__file__).resolve().parent
SRC_DIR = BASE_DIR / "01_SOURCE_CODE"
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from mcp_server.__main__ import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
