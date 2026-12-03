# Contributing to Impact Map

## Engineering Principles

1. Respect the two-plane boundary: `packages/` MUST NEVER import from `reference_app/`.
2. Respect one-way layer imports inside `packages/`: `core` <- `integrations`/`analysis` <- `evaluation` <- `interfaces`.
3. Follow ASCII-only Python source and output conventions for Windows CP1252 compatibility.
4. Keep static repository scanning untrusted-safe (AST/config parsing only; never import untrusted candidate PR modules).
5. All tests MUST pass offline using `deterministic_stub` LLM/embedding modes without paid API keys.
6. Update relevant `docs/architecture/` specs, ADRs, and `docs/implementation/IMPLEMENTATION_LEDGER.md` alongside code changes.

## Local Setup

See [DEVELOPMENT_GUIDE.md](docs/implementation/DEVELOPMENT_GUIDE.md) for toolchain prerequisites (`Python >=3.11,<3.14`, `uv`, `Docker`) and verification commands (`ruff`, `mypy`, `pytest`).
