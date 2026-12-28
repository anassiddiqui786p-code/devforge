# DEVFORGE MCP-06 — GitHub Release Official Knowledge Distribution Guide

**Release Channel:** GitHub Releases (separate from PyPI `devforge-mcp` application wheel)  
**Verified Local Release Staging Artifact:** `dist/releases/kb-v1.0.0/`  
**Live GitHub Publication Status:** Prepared and cryptographically verified locally; **not published publicly** because local git repository has zero configured remotes (`git remote -v` empty) and no `devforge` repository currently exists under `anassiddiqui786p-code`.

## 1. Signed Release Artifact Structure (`kb-v1.0.0`)
| Artifact File | Size (Bytes) | Purpose |
| :--- | :---: | :--- |
| `devforge-official-kb-1.0.0.db.gz` | `65,384` | Deterministic gzip-compressed SQLite Layer-A database (`VACUUM`, `journal_mode=DELETE`) |
| `official_knowledge.db` | `344,064` | Verified SQLite database (`24` experiences, `24` unified records, `24` evidence rows, `105` tags, `73` classifications) |
| `manifest.json` & `release_manifest.json` | `1,430` | Canonical release metadata (`kb_release_version`, `monotonic_revision=1`, `min_devforge_version="0.6.0"`, SHA-256 digests, `key_id`) |
| `manifest.json.sig` | `90` | Detached Base64 Ed25519 signature signed by `devforge-official-ed25519-2026-12` |
| `SHA256SUMS.txt` | `355` | Digest manifest for offline verification |

## 2. Privacy & Export Enforcement
- Only the `24` explicitly owner-approved, content-hash-bound, sanitized Stage 3 records enter `kb-v1.0.0`.
- `5` personal/restricted records (`KEEP_PERSONAL`, including Android Play Protect guidance) and `1` `INSUFFICIENT_EVIDENCE` record remain excluded.
- Independent SQLite content scanning confirmed `integrity = ok` and `0` leaked project names, home paths, emails, or secrets inside exported columns.

## 3. Safe Multi-Candidate Discovery (`LocalDirectoryDistributionChannel`)
When inspecting local/mirror directories, `LocalDirectoryDistributionChannel.fetch_latest_release()` validates every candidate's manifest structure, single-segment filename, signing key trust, Ed25519 signature, payload `bundle_sha256`, schema bounds, and revocation status **before** selecting the highest valid compatible release (skipping corrupted higher revisions instead of blocking valid releases).
