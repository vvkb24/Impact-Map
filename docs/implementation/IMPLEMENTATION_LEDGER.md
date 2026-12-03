# Impact Map - Implementation Ledger

This ledger tracks concrete repository state, verified decisions, completed milestones, and active next steps across sessions. Never mark an item `[COMPLETED]` or `[VERIFIED]` unless its artifacts exist and checks have actually passed.

## Current State (2026-12-03)

- **Active Milestone**: Milestone 0 (Initialization & Architecture Preparation) - `[COMPLETED]` upon Phase 4 sign-off.
- **Next Milestone**: Milestone 1 (AcmeCloud Reference Vertical Slice) - `[NOT STARTED]`.
- **Git Repository**: Initialized on `main` (`https://github.com/vvkb24/Impact-Map`).

## Completed Work

### Phase 0: Repository & Toolchain Inspection (2026-12-03)
- Verified host toolchain: `Python 3.13.15`, `uv 0.9.26`, `Node v22.23.2`, `Docker 29.5.3`.
- Checked PyPI availability: `impactmap` is already taken (`0.0.3`); `impact-map` returns HTTP 404 (available).
- Verified latest compatible PyPI releases (`langgraph==1.2.25`, `langchain-core==1.8.5`, `mcp==2.3.0`, `fastapi==0.165.1`, `pydantic==2.14.4`, `sqlalchemy==2.1.9`, `alembic==1.20.1`, `rdflib==7.6.0`, `pyshacl==0.40.2`, `pgvector==0.5.1`, `opentelemetry-api==1.45.3`, `pytest==9.2.0`, `typer==0.29.3`, `ruff==0.17.6`, `mypy==2.4.1`, `sentence-transformers==6.3.0`, `torch==2.15.0`).

### Phase 1 & 2: Architecture Analysis, Antigravity Setup & Initial Documentation (2026-12-03)
- Created `AGENTS.md`, 8 custom agents in `.agents/agents/`, 6 rules in `.agents/rules/`, and 5 skills in `.agents/skills/`.
- Authored complete `docs/` specifications (`PRODUCT_SPEC.md`, `INITIAL_ARCHITECTURE_REVIEW.md`, `SYSTEM_ARCHITECTURE.md`, `DATA_MODEL.md`, `INTEGRATION_CONTRACTS.md`, `BENCHMARK_SPEC.md`, `EVALUATION_METHODOLOGY.md`, `THREAT_MODEL.md`, `ROADMAP.md`, `DEVELOPMENT_GUIDE.md`, and `ADR-001` through `ADR-007`).
- Created initial repository directory structure and base project configuration (`pyproject.toml`, `.gitignore`, `.env.example`, `README.md`, `CONTRIBUTING.md`).

### Phase 3: Independent Architecture & Security Readiness Reviews (2026-12-03)
- Ran independent read-only `research` subagent reviews (as Architecture Readiness Reviewer and Security Readiness Reviewer; custom agent types in `.agents/agents/` are loaded at session start, so built-in `research` subagents were used during initialization).
- Incorporated all substantive findings:
  - Fixed `pyproject.toml` (`[build-system]`, `[project.scripts]`, `[tool.uv.workspace]`, `langchain`/`ontology` extras, aligned versions, `model_download` marker), added `LICENSE` and `reference_app/acmecloud_ops_agent/pyproject.toml`.
  - Fixed `DATA_MODEL.md` reverse CTE orientation for `COVERED_BY`, `EXPOSES`, `CONTAINS`, added `POLICY` & `SHACL_SHAPE` artifact types, per-artifact `certainty`/`evidence`/`coverage_status`, immutable snapshot edge semantics, and SQLite-compatible CTE cycle tracking.
  - Expanded `INTEGRATION_CONTRACTS.md` and `THREAT_MODEL.md` with per-server MCP tokens, signed approval receipts, idempotency/retry bounds, fail-closed FastAPI auth, XSS/CSP report escaping, symlink/untrusted-scan protections, uniform redaction, and container/CI SHA-pinning hardening.
  - Added `dev/` vs. `held_out/` isolation and `expected_direct_vs_transitive` / `expected_fallback_triggered` to `BENCHMARK_SPEC.md`, and brought forward `tests/security/` and baseline CI into Milestone 1 in `ROADMAP.md`.

### Phase 3.5: WorkflowGuard Gap Alignment & Decision Updates (2026-12-03)
- Added `ADR-008-knowledge-placement-strategy.md` (explicit Ontology vs. RAG vs. Deterministic Policy vs. Prompt placement rules) and `ADR-009-observability-and-knowledge-adapter-neutrality.md` (hash-first customer knowledge neutrality + OTel/Phoenix/Langfuse interop).
- Added `docs/architecture/WORKFLOW_ARCHETYPES.md` and `archetype` / `task_map` fields in `INTEGRATION_CONTRACTS.md`.
- Updated `DATA_MODEL.md` and `EVALUATION_METHODOLOGY.md` with Hash-First Metadata Storage and multi-contributing-cause failure attribution (`contributing_causes[]`).
- Updated `INTEGRATION_CONTRACTS.md` and `PRODUCT_SPEC.md` with full `impactmap.yaml` discovery/evaluation/tracking schema, `--format markdown|html|json` (`GitHubPRReport`), 4-screen dashboard API contracts, and M6 optional `impactmap` MCP server.
- Updated `BENCHMARK_SPEC.md` and `THREAT_MODEL.md` with proposed per-category mutation targets and `benchmark/external_fixtures/` permissive open-source compatibility corpus policy.
- Re-sequenced `ROADMAP.md` for faster deployment: runnable `Dockerfile` + minimal `docker-compose.yml` + CI in Milestone 1; core FastAPI + CLI + external fixture checks in Milestone 3.

## Pending / Planned Next Steps

1. Begin **Milestone 1**: implement deployable AcmeCloud vertical slice (`reference_app/acmecloud_ops_agent/`), `uv.lock`, `tests/{unit,integration,security}`, minimal `Dockerfile` / `docker-compose.yml`, and `.github/workflows/ci.yml`.
