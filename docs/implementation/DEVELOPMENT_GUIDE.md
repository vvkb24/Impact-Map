# Impact Map - Development Guide

## 1. Prerequisites

- Python `>=3.11,<3.14` (tested on `Python 3.13.15`)
- `uv` (`>=0.9.x`) for dependency and workspace management
- Git
- Docker & Docker Compose (for PostgreSQL + `pgvector` and isolated integration environments)
- Node.js `>=20` (only required starting in Milestone 5 for `dashboard/`)

## 2. Repository Layout

- `packages/core/` -> `impactmap.core` domain models, registry repo, config, redaction, migrations
- `packages/integrations/` -> `impactmap.integrations` adapters (LangGraph, LangChain, MCP, OTel, Git)
- `packages/analysis/` -> `impactmap.analysis` dependency graph, change detector, impact analyzer
- `packages/evaluation/` -> `impactmap.evaluation` test planner, pytest runner, failure attribution
- `packages/interfaces/` -> `impactmap.interfaces` SDK, Typer CLI, FastAPI app, HTML/JSON reports
- `reference_app/acmecloud_ops_agent/` -> decoupled AcmeCloud enterprise agent & 3 MCP servers
- `benchmark/` -> synthetic data generators, golden cases, controlled mutations, expected impacts
- `tests/` -> `unit/`, `contract/`, `integration/`, `regression/`, `security/`
- `dashboard/` -> React + TypeScript UI (Milestone 5)
- `docker/` & `.github/workflows/` -> container builds & CI workflows

## 3. Environment & Coding Workflow

1. Copy `.env.example` to `.env` (never commit `.env`).
2. Create and sync the `uv` environment (once Milestone 1 workspace dependencies are declared):
   ```powershell
   uv sync --all-extras
   ```
3. Run code quality checks before every commit:
   ```powershell
   uv run ruff check .
   uv run ruff format --check .
   uv run mypy packages reference_app
   ```
4. Run fast offline tests:
   ```powershell
   uv run pytest tests/unit tests/contract tests/security
   ```

## 4. Windows CP1252 Compatibility Rule

All Python source files, log statements, print output, and CLI text MUST use plain ASCII characters only (`[PASS]`, `[FAIL]`, `->`, `-`). Do not embed Unicode emojis or box-drawing symbols in Python source or terminal output.

## 5. Multi-Agent Development Workflow

When using Antigravity specialist agents (`.agents/agents/`):
- Define/review interfaces with `system-architect` before parallelizing implementation.
- Assign disjoint package paths to specialist engineers (never two agents editing the same file simultaneously).
- Run `security-reviewer` on security-sensitive changes and prior to milestone completion.
- Update `docs/implementation/IMPLEMENTATION_LEDGER.md` at the end of every milestone.
