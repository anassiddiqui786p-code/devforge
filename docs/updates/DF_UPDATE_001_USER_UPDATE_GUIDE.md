# DevForge Unified Update Center — Installation & User Update Guide

This guide explains how DevForge updates work across **Desktop**, **MCP Server**, and **Engineering Intelligence** (`DevForge -> Updates`).

---

## 1. Opening the Update Center
- Open **DevForge Desktop** (`python devforge_desktop.py`) in either **Simple Mode** or **Technical Mode**.
- Click **Updates** in the left navigation rail (or click the **Updates** badge in the top header bar).

The screen shows:
1. **Global Status Banner:** `All up to date`, `Updates available`, `Update in progress`, or `Action required`.
2. **Desktop Application:** Installed vs available desktop runtime version, release notes, progress bar, update button, and **Recover Previous** (when a previous immutable release is retained).
3. **MCP Server:** Installed vs available `devforge-mcp` version, detected installation context (`Standalone MCP (Antigravity venv)` vs `Desktop-Managed MCP Runtime`), compatibility status, and STDIO validation.
4. **Engineering Intelligence:** Installed vs available signed Official Knowledge version (`kb-v*`), verified Technology Registry capability counts, and **Recover Previous** without altering Personal PEI (`~/.devforge/ceicle_memory.db`).

---

## 2. How Updates Work Safely
- **Automatic checks, explicit approval:** By default DevForge checks on startup (throttled to every 6 hours) and notifies you once per new version. Automatic installation stays **disabled** — nothing installs or restarts without your confirmation.
- **No manual reinstall needed:** Desktop releases unpack into immutable versioned directories under `~/.devforge/desktop_runtime/releases/`, MCP updates target **only** the isolated virtual environment (`pyvenv.cfg`), and Official Knowledge updates swap atomically under `~/.devforge/official/`.
- **Your private data stays untouched:** Preferences, credentials, workspaces, and your Personal PEI SQLite database are never overwritten during an update or rollback.

---

## 3. Standalone MCP-Only Users (CLI)
If you use `devforge-mcp` without DevForge Desktop:
```powershell
# Update Official Engineering Intelligence from GitHub Releases
devforge-kb update --github-repo anassiddiqui786p-code/devforge

# Check status, trust roots, or diagnostics
devforge-kb status
devforge-kb trust-roots
devforge-kb doctor

# Recover previous knowledge release if needed
devforge-kb rollback
```
To upgrade `devforge-mcp` inside its isolated virtual environment:
```powershell
C:\path\to\your\mcp_venv\Scripts\python.exe -m pip install --upgrade devforge-mcp
devforge-mcp --version
```
