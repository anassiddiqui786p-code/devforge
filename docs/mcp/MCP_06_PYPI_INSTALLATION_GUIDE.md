# DEVFORGE MCP-06 — PyPI Installation Guide (`devforge-mcp`)

**Package Name:** `devforge-mcp` (verified available on PyPI — status `404` on index lookup; bare `devforge` is already taken on PyPI)  
**Version:** `0.6.0`  
**Built Distributions (`dist/`):**
- Wheel: `dist/devforge_mcp-0.6.0-py3-none-any.whl`
- Source Distribution: `dist/devforge_mcp-0.6.0.tar.gz`  
*(Both passed `twine check`. Publication to public PyPI requires owner PyPI API token or GitHub OIDC Trusted Publishing setup — not yet uploaded.)*

## 1. Prerequisites
- Python `>=3.11` (verified on Python `3.13.14` on Windows)
- Lightweight runtime dependencies only (`mcp>=1.26.0,<2.0.0`, `cryptography>=44.0.0`, `httpx>=0.28.0,<1.0.0`, `pydantic>=2.10.0,<3.0.0`, `anyio>=4.8.0,<5.0.0`, `starlette>=0.45.0,<1.0.0`, `sse-starlette>=2.2.1,<4.0.0`, `uvicorn>=0.34.0,<1.0.0`)
- Zero PyTorch, HuggingFace Transformers, CUDA, or training dependencies required (`torch_loaded: false`).
- Fresh isolated virtualenv install footprint measured at `65.24 MB` (`site-packages`).

## 2. Standard User Installation (Once Published on PyPI)
```bash
python -m venv .venv_devforge
# Windows PowerShell:
.\.venv_devforge\Scripts\Activate.ps1
# Linux / macOS:
# source .venv_devforge/bin/activate

python -m pip install --upgrade pip
python -m pip install devforge-mcp
```

### Offline / Local Wheel Installation (Verified Locally Today)
```powershell
python -m pip install dist\devforge_mcp-0.6.0-py3-none-any.whl
```

## 3. Verifying Installation
```bash
devforge-mcp --version
# devforge-mcp 0.6.0

devforge-kb --version
# devforge-kb 0.6.0

devforge-kb doctor
```
`devforge-kb doctor` inspects your local `~/.devforge/official/` Layer-A status, `~/.devforge/ceicle_memory.db` Personal PEI integrity (without creating or modifying private data), and pinned Ed25519 trust roots (`devforge-official-ed25519-2026-12`).

## 4. Upgrading & Uninstalling
```bash
python -m pip install --upgrade devforge-mcp
python -m pip uninstall devforge-mcp
```
Upgrading or uninstalling the Python package leaves your local Personal PEI (`~/.devforge/ceicle_memory.db`) and Official Knowledge (`~/.devforge/official/`) data untouched.
