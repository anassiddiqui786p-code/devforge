# DEVFORGE v0.6.1 — HYBRID ENGINEERING SWARM RELEASE NOTES

**Release Version:** `0.6.1` (Desktop & MCP) / Curated Layer-A KB Candidate (`1.1.0` target spec)  
**Release Date:** `2026-12-30`  
**Channels Affected:**
1. **Desktop Application** (`desktop`)
2. **Standalone & Embedded MCP Server** (`mcp_server`)
3. **Engineering Intelligence / Official Knowledge** (`engineering_intelligence`)

---

## 1. Summary of Hybrid Engineering Swarm Changes (`14B.5 + SmolSwarm-9B`)

### Desktop Application (`desktop`, `swarm`, `inference`, `kaggle_runtime`, `updates`)
- **Dual-Model Hybrid Inference Gateway & Resource Governance:** Sequential GPU mutual exclusion between `Stage 14B.5` (`Qwen/Qwen2.5-Coder-1.5B-Instruct` + `stage14b5_qlora_adapter`) and `SmolSwarm-9B-Q4_K_M` over Kaggle Tesla T4 workers.
- **9-Role Swarm Orchestration:** Coordinated execution across `planner`, `task_allocator`, `researcher`, `architect`, `code_reviewer`, `coder`, `tester`, `verifier`, and deterministic zero-LLM `monitor` (`requires_llm=False` enforced).
- **Kaggle Worker CUDA 12.8 Runtime & Security Hardening (`remote_kaggle_worker.py`):**
  - Pinned `HuggingFaceSwarms/SmolSwarm-9B-GGUF` revision `610fb7db8056e97f54ee9ade9e97d038504cda4b` (`SmolSwarm-9B-Q4_K_M.gguf`, SHA-256 `325e0100...4a10`) and `Qwen/Qwen2.5-Coder-1.5B-Instruct` revision `2e1fd397ee46e1388853d2af2c993145b0f1098a` (`model.safetensors`, SHA-256 `c1b9b30e...13a8`).
  - Added `ggml-org/llama.cpp` `b13815` CUDA 12.8 runtime + matching `cudart` (`_build_llama_env`), `--list-devices` `require_gpu` startup guard, regex `(build NNN, ...)` probe, and strict relative-only internal `.so` symlink containment post-SHA-256 verification.
- **Release Packaging Fix (`updates/release_pipeline.py`):** Included `swarm` in `package_signed_desktop_release` and classified `01_SOURCE_CODE/swarm/` under shared `desktop` + `mcp_server` impact.

### Standalone & Embedded MCP Server (`mcp_server`, `swarm`, `inference`, `pyproject.toml`, `MANIFEST.in`)
- Aligned `SERVER_VERSION = "0.6.1"` and `pyproject.toml` `version = "0.6.1"`.
- Added `swarm` and `inference` to `pyproject.toml` package includes and `MANIFEST.in` so standalone `devforge-mcp --enable-swarm` installations include `SwarmMcpDispatcher` and its lazy dependencies without requiring a source checkout.
- Preserved all core read-only and `session_capture` MCP tools, resources, and prompts with zero breaking removals.
- Updated `compute_mcp_build_fingerprint()` in `mcp_server/service.py` to cover core `swarm/` modules.

### Cross-Channel Compatibility Matrix (`0.6.1`)
- `min_desktop_version`: `0.6.0` (backward-compatible floor; `0.6.1` recommended for full Swarm UI + release packaging).
- `min_mcp_version`: `0.6.0` (`0.6.1` required for standalone `devforge-mcp --enable-swarm` wheel support).
- `min_kb_format_version`: `1`, `max_kb_format_version`: `1`, `min_retrieval_engine_version`: `1.0.0`.
- `supported_platforms`: `["win32", "linux", "darwin"]` (`mcp_server` / `engineering_intelligence` cross-platform; Kaggle worker CUDA runtime targets Linux x86_64 GPU hosts).

### Known Documented Limitations
1. `Stage 14B.5` (1.5B parameter QLoRA) raw code-generation precision on multi-file fixes may still require harness/verification retries or escalation to human review.
2. `AgentRoleId.MONITOR` enforces `requires_llm=False` intentionally to remain deterministic and zero-GPU-cost.
3. Optional PyPI `sigstore` client package is absent in local Python environments; release signing uses DevForge's DPAPI-protected Ed25519 trust ring.
4. Two pre-existing unrelated legacy tests (`test_k9_workflow_a_coding_ceicle_verification_and_experience_reuse` and `test_notebook_selects_local_qwen_mode`) predate this release.
