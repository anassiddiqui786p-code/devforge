# DEVFORGE MCP-06 — Admin Release Guide (Stage 3 + PyPI + GitHub Releases)

**Audience:** Repository Owner (`OWNER_ADMIN`)  
**Signing Vault:** `%USERPROFILE%\.devforge_admin\signing_key_vault.json` (Windows DPAPI protected, `key_id = devforge-official-ed25519-2026-12`)

## 1. Stage 3 Curation & Hash-Bound Approval Workflow
1. Stage sanitized candidates read-only from Personal PEI (`~/.devforge/ceicle_memory.db?mode=ro`) into isolated Layer C (`~/.devforge_admin/curation_staging.db`):
   ```powershell
   .\.venv_mcp\Scripts\python.exe devforge_mcp_admin.py prepare-curation-staging --source-db "$env:USERPROFILE\.devforge\ceicle_memory.db"
   .\.venv_mcp\Scripts\python.exe devforge_mcp_admin.py curation-status
   ```
2. Review interactively via Desktop Workbench (`Open Stage 3 Owner Review Workbench`) or CLI `review-candidate`. Content-hash binding (`require_content_hash_binding=True`) is mandatory on every exported entity (`OfficialExportApprovalError` rejects ID-only or `require_content_hash_binding=False` manifests).
3. Export approval manifest and materialize sanitized Layer-B DB:
   ```powershell
   .\.venv_mcp\Scripts\python.exe devforge_mcp_admin.py export-approval-manifest --reference "OWNER-CURATION-YYYY-MM-DD" --out-file approval_manifest.json
   ```

## 2. Building & Verifying Signed Official Knowledge Release Bundles
```powershell
.\.venv_mcp\Scripts\python.exe devforge_mcp_admin.py export-official-kb `
  --source-db <materialized_sanitized.db> `
  --approval-file approval_manifest.json `
  --out-dir dist\releases\kb-vX.Y.Z `
  --kb-version X.Y.Z `
  --revision <N> `
  --changelog "Release summary"

.\.venv_mcp\Scripts\python.exe devforge_mcp_admin.py verify-bundle --bundle-dir dist\releases\kb-vX.Y.Z
```

## 3. Owner Actions Required for Live Public Publication
1. **Configure GitHub Repository & Remote:**
   - Create/connect the authorized `anassiddiqui786p-code/devforge` repository (`git remote add origin ...`), push the reviewed commit/branch, and publish the release assets from `dist/releases/kb-v1.0.0/`:
     ```powershell
     gh release create kb-v1.0.0 `
       dist\releases\kb-v1.0.0\devforge-official-kb-1.0.0.db.gz `
       dist\releases\kb-v1.0.0\official_knowledge.db `
       dist\releases\kb-v1.0.0\manifest.json `
       dist\releases\kb-v1.0.0\release_manifest.json `
       dist\releases\kb-v1.0.0\manifest.json.sig `
       dist\releases\kb-v1.0.0\SHA256SUMS.txt `
       --title "DevForge Official Knowledge v1.0.0" --notes "Signed Stage 3 release (24 curated records)"
     ```
2. **Publish `devforge-mcp` to PyPI:**
   - Rebuild & check: `.\.venv_mcp\Scripts\python.exe -m build --no-isolation` and `.\.venv_mcp\Scripts\python.exe -m twine check dist\devforge_mcp-*`
   - Either configure PyPI Trusted Publishing with `.github/workflows/publish-pypi.yml` OR upload locally using an interactive `TWINE_API_KEY` / PyPI token in your environment (`twine upload dist\devforge_mcp-0.6.0*`). Never store tokens inside files.
