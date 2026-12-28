# DEVFORGE MCP-06 — Local MCP Client Configuration Guide

**Default & Mandatory Architecture:** Local STDIO transport (`--transport stdio --mode read_only`).  
**Verified Clients in Environment:**
- Official `mcp` Python SDK STDIO client (`mcp.client.stdio.stdio_client` + `ClientSession`) against both installed `devforge-mcp.exe` (in a clean fresh venv) and repository entrypoint `devforge_mcp.py`.
- Antigravity MCP configuration (`%USERPROFILE%\.gemini\config\mcp_config.json` -> `devforge_mcp.py --client-id antigravity`, handshake verified `5` tools / `11` resources / `integrity = ok`).

## 1. Using Installed PyPI CLI (`devforge-mcp`)
### Antigravity / Claude Desktop / Cursor (`mcpServers` JSON)
```json
{
  "mcpServers": {
    "devforge": {
      "command": "devforge-mcp",
      "args": ["--mode", "read_only"]
    }
  }
}
```
If your MCP host does not inherit your virtual environment `PATH`, specify the full executable path to the venv's `devforge-mcp.exe` (Windows) or `devforge-mcp` (Linux/macOS):
```json
{
  "mcpServers": {
    "devforge": {
      "command": "C:\\path\\to\\venv\\Scripts\\devforge-mcp.exe",
      "args": ["--mode", "read_only", "--client-id", "claude_desktop"]
    }
  }
}
```

## 2. Optional Path Isolation Flags
- `--db-path <PATH>`: Override Personal PEI SQLite path (default `~/.devforge/ceicle_memory.db`).
- `--official-root <DIR>`: Override Official Knowledge root (default `~/.devforge/official/`, or `DEVFORGE_OFFICIAL_ROOT` env var).
- `--mode read_only|session_capture|learning_curate`: Keep `read_only` (default) unless explicitly enabling session capture.

## 3. Repository Developer Configuration (Current Workspace)
```json
{
  "mcpServers": {
    "devforge": {
      "command": "<DEVFORGE_REPO>\\.venv_mcp\\Scripts\\python.exe",
      "args": [
        "<DEVFORGE_REPO>\\devforge_mcp.py",
        "--mode",
        "read_only",
        "--client-id",
        "antigravity"
      ],
      "cwd": "<DEVFORGE_REPO>"
    }
  }
}
```
Note: Optional remote HTTP mode (`--transport streamable_http`) is disabled by default and not needed for local operation.
