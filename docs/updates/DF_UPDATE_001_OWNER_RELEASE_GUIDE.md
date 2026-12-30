# DevForge Owner-Controlled Multi-Channel Release Guide

This workflow lets the DevForge owner develop improvements through Google Antigravity, review diffs, validate tests and security audits, and explicitly authorize official releases across the three distribution channels.

---

## 1. Channel Impact Mapping

| Improvement Category | Affected Channel(s) | Distribution Mechanism |
|---|---|---|
| Desktop UI/UX, Desktop features & fixes | `desktop` | GitHub Releases (`desktop_manifest.json`, `.sig`, signed `.zip`, `SHA256SUMS.txt`) |
| MCP tools, schemas, STDIO/HTTP runtime | `mcp_server` | PyPI (`devforge-mcp` via GitHub Actions OIDC Trusted Publishing) |
| Official Engineering Intelligence / KB | `engineering_intelligence` | GitHub Releases (`manifest.json`, `.sig`, `devforge-official-kb-*.db.gz`, `SHA256SUMS.txt`) |
| Shared retrieval / PEI engine / Update engine | `desktop`, `mcp_server` | Both Desktop Release & PyPI `devforge-mcp` |

Use `devforge_mcp_admin.py` to classify affected channels automatically:
```powershell
.\.venv_mcp\Scripts\python.exe devforge_mcp_admin.py classify-release-channels --categories retrieval_engine
```

---

## 2. Preparing a Validated Multi-Channel Release Packet (Local Staging Only)
Release preparation **blocks** if executed tests or security audit status are not passing:
```powershell
.\.venv_mcp\Scripts\python.exe devforge_mcp_admin.py prepare-unified-release `
  --version 0.6.1 `
  --revision 2 `
  --channels desktop,mcp_server `
  --change-summary "Unified Update Center + stability fixes" `
  --release-notes "Adds DevForge -> Updates across Desktop, MCP, and Knowledge." `
  --tests "tests/test_df_update_001_unified_system.py,tests/test_mcp_*" `
  --tests-passed `
  --audit-passed `
  --out-dir dist/staging/rel_0_6_1
```
This produces `RELEASE_REVIEW_PACKET.json`, `release_compatibility.json`, and signed Desktop archives (signed locally via your DPAPI-protected Ed25519 key `devforge-official-ed25519-2026-12` — signing keys never leave your local vault).

---

## 3. Mandatory Owner Approval Gate
Publication remains blocked until explicit owner approval covering every affected channel is validated:
```powershell
.\.venv_mcp\Scripts\python.exe devforge_mcp_admin.py authorize-unified-release `
  --packet-file dist/staging/rel_0_6_1/RELEASE_REVIEW_PACKET.json `
  --owner-id OWNER_ADMIN `
  --reference OWNER-REL-2026-12-29 `
  --approved-channels desktop,mcp_server `
  --approve
```
Only after explicit owner authorization should you push approved public `main` commits, tag/upload GitHub Releases, or dispatch `.github/workflows/publish-pypi.yml`.
