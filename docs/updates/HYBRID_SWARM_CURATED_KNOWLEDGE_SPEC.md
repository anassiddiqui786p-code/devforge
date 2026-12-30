# HYBRID ENGINEERING SWARM — CURATED LAYER-A KNOWLEDGE SPECIFICATION

**Target Channel:** Engineering Intelligence (`engineering_intelligence`)  
**Proposed KB Candidate Target:** `kb-v1.1.0` (`kb_format_version = 1`, `min_devforge_version = 0.6.0`)  
**Curation Status:** `CURATED_CANDIDATE — PENDING_OWNER_REVIEW` (Live `~/.devforge/ceicle_memory.db` remains untouched)

---

## Candidate Curated Records Derived From Verified Phase 1–5 Evidence

1. **`exp_official_hybrid_cuda128_kaggle_pin`** (`technology_competence` / `runtime_compatibility`)
   - **Title:** Match Prebuilt `llama.cpp` CUDA Binary Version to Kaggle Host Driver (`12.8` on CUDA `13.0`)
   - **Summary:** Prebuilt `llama.cpp` CUDA 13.5 binaries can silently fall back to CPU (`--list-devices` shows no GPU) on Kaggle CUDA `13.0` environments. Bootstrapping `b13815` CUDA 12.8 + `cudart` alongside `LD_LIBRARY_PATH` and failing closed when `--list-devices` reports no CUDA device guarantees GPU execution (`31.65–41.08 tok/s` vs `2.63 tok/s` CPU fallback).
   - **Privacy & Scope:** General runtime compatibility engineering pattern; zero user paths, secrets, or personal project history.

2. **`exp_official_hybrid_gpu_mutual_exclusion`** (`architecture_pattern` / `resource_governance`)
   - **Title:** Sequential Dual-Model GPU Mutual Exclusion (`14B.5 + SmolSwarm-9B`) Within 15 GB VRAM
   - **Summary:** Coordinate planner/architect/reviewer waves (`SmolSwarm-9B-Q4_K_M`, ~9.0 GiB across `CUDA0`/`CUDA1`) and coder/tester/verifier waves (`Stage 14B.5` QLoRA on `Qwen2.5-Coder-1.5B-Instruct`, ~3.0 GiB) through `DualBackendCoordinator` + `SharedInferenceGateway`, strictly unloading the inactive backend before loading the next so VRAM collisions never occur.
   - **Privacy & Scope:** Reusable multi-model orchestration architecture pattern; zero customer/personal history.

3. **`exp_official_hybrid_consent_and_deterministic_monitor`** (`security_policy` / `governance`)
   - **Title:** Default-Deny Remote GPU Consent Gate & Deterministic Zero-LLM Swarm Monitor
   - **Summary:** Require explicit pre-dispatch `RemoteConsentManager` authorization (`RemoteConsentError` pre-grant) and keep swarm monitoring (`AgentRoleId.MONITOR`) strictly deterministic (`requires_llm=False`) to eliminate quota waste and unapproved remote compute.
   - **Privacy & Scope:** General security & governance rule.

4. **`exp_official_hybrid_archive_symlink_containment`** (`security_fix` / `archive_extraction`)
   - **Title:** Post-SHA-256 Relative-Only Internal Symlink Containment for Shared Library Tarballs
   - **Summary:** Default `safe_extract_archive` to rejecting symlinks (`allow_internal_symlinks=False`), and allow them strictly inside post-SHA-256 verified runtime bundles only when the link target is relative, has zero `..` escapes, and resolves inside the destination directory.
   - **Privacy & Scope:** General archive-extraction security pattern.
