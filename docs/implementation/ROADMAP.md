# Impact Map - Implementation Roadmap

> **Lean MVP Milestone Note**: Under the Lean MVP Directive, Steps 1 (Executable AcmeCloud Agent Slice), 2 (Impact Map Core Registry, AST/MCP/Knowledge/Git Scanners, Recursive CTE Analyzer & CLI), and 3 (Selective Pytest Runner, 11-Category Deterministic Failure Attributor, 16 Golden Cases, 18 Controlled Mutations across `dev/` & `held_out/`, and Jinja2-Autoescaped CSP HTML/Markdown/JSON Reporting) have been implemented and verified offline ahead of full PostgreSQL/Docker/Dashboard scaling. The multi-milestone production roadmap below remains the target architecture for subsequent phases.

## Milestone 0: Initialization & Architecture Readiness (Complete)
- **Deliverables**: `AGENTS.md`, 8 specialist agents, 6 rules, 5 skills, complete `docs/` (specs, data model, workflow archetypes, contracts, threat model, benchmark spec, 9 ADRs), repo layout & dev config.
- **Acceptance Criteria**: Architecture and security reviews passed; zero application code prematurely fabricated; coding-readiness report approved.

## Milestone 1: Deployable End-to-End AcmeCloud Vertical Slice + Baseline Docker & CI
- **Dependencies**: Milestone 0 + `uv.lock` generation.
- **Deliverables**:
  - Minimal AcmeCloud dataset (2-3 services, teams, roles, sample runbooks, Turtle ontology + SHACL shapes).
  - Independent `service_registry_mcp` and `incident_mcp` servers (`mcp>=2.3` `MCPServer`) running as live subprocesses (stdio or Streamable HTTP) with strict Pydantic `extra="forbid"` schemas, per-server auth, timeouts, bounded retries (reads only), idempotency key + args-hash checks on writes, and signed authorization/approval receipt verification.
  - One LangGraph incident workflow (`intake` -> `intent_classification` -> `hybrid_retrieval` [deterministic in-memory retriever + `rdflib` SPARQL in M1] -> `ownership` -> `policy_check` [local deterministic Python rules prior to M2 `policy_mcp`] -> `human_approval` [`interrupt()` + Pydantic `Command(resume=...)` validation] -> `mcp_action` -> `result_recording`) with `deterministic_stub` LLM and `MemorySaver` behind a checkpointer interface (swapped to `PostgresSaver` in M2).
  - Structured JSON/OTel-compatible execution traces with default redaction.
  - Runnable **`Dockerfile` + minimal `docker-compose.yml`** (non-root) so the vertical slice can be deployed and smoke-tested immediately.
  - Unit, integration, AND security tests (`tests/unit/`, `tests/integration/`, `tests/security/` covering MCP auth rejection, approval gate enforcement, and trace redaction) + minimal GitHub Actions lint/test workflow (`.github/workflows/ci.yml`, pinned 40-char SHAs, `contents: read`).
- **Acceptance Criteria**: Complete offline request runs end-to-end (`pytest tests/unit tests/integration tests/security` green without paid API keys; `ruff` and `mypy` clean; Docker smoke check passes).

## Milestone 2: Complete AcmeCloud Reference App, Third MCP Server, Postgres/pgvector & RAG/Ontology Experiments
- **Dependencies**: Milestone 1.
- **Deliverables**:
  - Extend `docker-compose.yml` with PostgreSQL + `pgvector` (non-root, separate `impactmap_app` / `acmecloud_app` roles) + `PostgresSaver` checkpointer integration.
  - `policy_mcp` server; expand to 8 services, 5 teams, 6 roles, 20 docs, 10 policies, 50-100 RDF triples, 3 LangGraph workflows, 15 MCP tools.
  - PostgreSQL + `pgvector` RAG store.
  - Reproducible RAG experiment script (`@pytest.mark.model_download` for weight-fetching tests) comparing >=2 embedding models x >=3 chunking strategies (measuring Recall@5, MRR, latency, answer quality) + empirical knowledge-placement validation report.
- **Acceptance Criteria**: All 3 workflows, 3 MCP servers, Postgres checkpointer, SHACL/SPARQL checks, and RAG experiment outputs recorded with reproducible seeds.

## Milestone 3: Impact Map Core Registry, Adapters, Dependency Graph Engine & FastAPI Service
- **Dependencies**: Milestone 1 (can overlap partially with M2 after interfaces lock).
- **Deliverables**:
  - `packages/core`: Pydantic models (hash-first metadata, `archetype`, `KnowledgePlacementRecord`), PostgreSQL + Alembic schema, SQLite unit-test parity, central redaction filter, fail-closed settings validation.
  - `packages/integrations`: Untrusted-safe AST LangGraph/LangChain adapters (with `Path.resolve()` containment & file-size caps), `OntologyScanner`/`PromptScanner`/`RAGConfigScanner`, `KnowledgeSourceAdapter` protocol, MCP contract normalizer/fingerprinter, OTel span normalizer, Git diff adapter, `impactmap.yaml` loader.
  - `packages/analysis`: Dialect-portable recursive CTE reverse traversal, typed change detection (5-way MCP classification), direct/transitive impact report, conservative `FULL_SUITE_FALLBACK`.
  - Early **`packages/interfaces` CLI & FastAPI read/analyze service** (`init`, `scan`, `snapshot`, `impact --base ...`, `/health`, `/api/v1/projects`, `/api/v1/snapshots/{id}/graph`, `/api/v1/impact/analyze` with fail-closed auth) deployed in Docker Compose, plus permissive-licensed external compatibility fixture checks (`benchmark/external_fixtures/`).
  - Import-boundary enforcement test verifying `packages/` never imports `reference_app/`.
- **Acceptance Criteria**: `impactmap init/scan/snapshot/impact`, core FastAPI endpoints, external fixture static scan checks, and unit/contract/security tests pass.

## Milestone 4: Evaluation Planner, Multi-Cause Attribution, PR Reporting & Mutation Benchmark
- **Dependencies**: Milestones 2 and 3.
- **Deliverables**:
  - `packages/evaluation`: Pytest selective test planner + isolated runner + release gates + 11-category multi-contributing-cause deterministic failure attribution engine (`UNDETERMINED` fallback).
  - `packages/interfaces`: Complete Typer CLI (`test --affected`, `report --format markdown|html|json` with Jinja2 autoescape + strict CSP), remaining FastAPI evaluation/trend/report endpoints, GitHub Actions PR impact workflow posting `GitHubPRReport` comments.
  - `benchmark/`: 40-50 golden cases, 50-80 controlled mutations split into `dev/` (~80%) and frozen `held_out/` (~20%), automated benchmark runner comparing selective vs. full-suite execution.
- **Acceptance Criteria**: Empirical benchmark report published from actual runs (precision, recall, FNR, overall & non-fallback test reduction, multi-cause attribution accuracy).

## Milestone 5: React/TypeScript Web Dashboard (4 Screens) & Full Hardened Stack
- **Dependencies**: Milestone 4 (stable FastAPI contracts).
- **Deliverables**:
  - `dashboard/`: (1) Project Overview, (2) Dependency Explorer, (3) PR Impact Analysis, (4) Evaluation & Regression History (strict JSX escaping, zero `dangerouslySetInnerHTML`).
  - `docker/` & `docker-compose.yml` running PostgreSQL+pgvector, FastAPI, dashboard, and hardened sandboxed execution containers (`--network=none`, `--cap-drop=ALL`, `no-new-privileges`, non-root).
- **Acceptance Criteria**: Frontend component/build tests pass; `docker compose` stack passes smoke health & E2E verification.

## Milestone 6: Optional Extensions (Deferred Until Core Verified)
- Expose Impact Map as an MCP server (`impactmap.inspect_dependencies`, `analyze_changes`, `get_affected_tests`, `explain_failure`) for IDE coding agents.
- Optional read-only trace connectors for Arize Phoenix / Langfuse APIs.
- Optional LLM-assisted natural-language failure summary layer strictly behind deterministic attribution.
