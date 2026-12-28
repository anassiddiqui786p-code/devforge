# DEVFORGE MCP-06 — User Update & Rollback Guide (`devforge-kb`)

**Audience:** End users running `devforge-mcp` locally.  
**Data Isolation:** All operations below touch ONLY `~/.devforge/official/`. Your Personal PEI database (`~/.devforge/ceicle_memory.db`) is never modified, uploaded, or overwritten.

## 1. Check Status & Sync History
```bash
devforge-kb status
devforge-kb doctor
devforge-kb trust-roots
```

## 2. Check & Install Official Knowledge Updates
### From GitHub Releases (Once Public Repo Configured)
```bash
devforge-kb check-updates --github-repo <owner>/<repo>
devforge-kb update --github-repo <owner>/<repo>
```

### From Static HTTPS Fallback Index (`latest_release.json`)
```bash
devforge-kb check-updates --index-url https://<host>/latest_release.json
devforge-kb update --index-url https://<host>/latest_release.json
```

### Air-Gapped / Offline Installation
- Signed local mirror directory (automatically skips any tampered/untrusted higher revisions before selecting highest valid signed bundle):
  ```bash
  devforge-kb update --mirror-dir D:\devforge_kb_mirror
  ```
- Unpacked signed release folder:
  ```bash
  devforge-kb install-dir .\kb-v1.0.0
  ```
- Offline signed `.zip` bundle:
  ```bash
  devforge-kb install-zip .\kb-v1.0.0.zip
  ```

## 3. Atomic Activation, Failure Protection & Rollback
Every update downloads into an isolated temporary folder, verifies the Ed25519 signature BEFORE fetching or unpacking payload when supported, validates SHA-256 + `PRAGMA integrity_check` + FTS5 readability in staging, rejects downgrades (`new_rev <= active_rev`), and atomically swaps `active_release.json`. Any verification or disk failure retains the working release untouched.

To revert immediately to the previous verified immutable release:
```bash
devforge-kb rollback
```
Running `devforge-mcp` servers detect pointer swaps dynamically via `OfficialKnowledgeHolder.refresh_if_needed()` without requiring restart.
