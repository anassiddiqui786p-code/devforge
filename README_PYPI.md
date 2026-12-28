# devforge-mcp

Local-first **Personal Engineering Intelligence (PEI)** & **Verified Official Knowledge** Model Context Protocol (MCP) server.

## Architecture

- **PyPI (`devforge-mcp`):** Installs the lightweight local MCP application (`devforge-mcp`) and knowledge manager CLI (`devforge-kb`) with zero heavyweight ML/training dependencies.
- **GitHub Releases:** Distributes versioned, Ed25519-signed Official Engineering Knowledge bundles separately from the Python wheel.
- **Local STDIO Execution (Default):** Runs locally via STDIO for Antigravity, Claude Desktop, Gemini CLI, Cursor, and any compliant MCP client. Your Personal PEI database (`~/.devforge/ceicle_memory.db`) stays private on your machine.

## Installation & Quickstart

```bash
python -m pip install devforge-mcp
devforge-mcp --version
```

Download and verify Official Engineering Knowledge (example from GitHub Releases or local signed mirror):

```bash
devforge-kb doctor
devforge-kb update --github-repo <owner>/<repo>
devforge-kb status
```

Configure your local MCP client (`mcpServers`):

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

## Integrity & Privacy Guarantees

- Official Knowledge bundles are verified with pinned Ed25519 trust roots, SHA-256 checksums, schema compatibility bounds, and monotonic anti-downgrade rules before atomic activation.
- Previous verified Official Knowledge releases remain retained locally for instant rollback (`devforge-kb rollback`).
- Official updates write solely to `~/.devforge/official/` and never overwrite or upload your Personal PEI database (`~/.devforge/ceicle_memory.db`).
- Optional remote HTTP transport (`--transport streamable_http`) is **disabled by default** and never exposes Personal PEI.
