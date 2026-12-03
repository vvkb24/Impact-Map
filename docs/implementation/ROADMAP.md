# Impact Map - Implementation Roadmap

## Milestone 0: Initialization & Architecture Readiness (Current Phase - Complete upon Phase 4)
- **Deliverables**: `AGENTS.md`, 8 specialist agents, 6 rules, 5 skills, complete `docs/` (specs, data model, contracts, threat model, benchmark spec, JD traceability, 7 ADRs), repo layout & dev config.
- **Acceptance Criteria**: Architecture and security reviews passed; zero application code prematurely fabricated; coding-readiness report approved.

## Milestone 1: End-to-End AcmeCloud Reference Vertical Slice + Baseline CI
- **Dependencies**: Milestone 0 + Git init + `uv.lock` generation.
- **Deliverables**:
  - Minimal AcmeCloud dataset (2-3 services, teams, roles, sample runbooks, Turtle ontology + SHACL shapes).
  - Independent `service_registry_mcp` and `incident_mcp` servers (`mcp>=2.3` `MCPServer`) running as live subprocesses (stdio or Streamable HTTP) with strict Pydantic `extra="forbid"` schemas, per-server auth, timeouts, bounded retries (reads only), idempotency key + args-hash checks on writes, and signed authorization/approval receipt verification.
  - One LangGraph incident workflow (`intake` -> `intent_classification` -> `hybrid_retrieval` [deterministic in-memory retriever + `rdflib` SPARQL in M1] -> `ownership` -> `policy_check` [local deterministic Python rules prior to M2 `policy_mcp`] -> `human_approval` [`interrupt()` + Pydantic `Command(resume=...)` validation] -> `mcp_action` -> `result_recording`) with `deterministic_stub` LLM and `MemorySaver` behind a checkpointer interface (swapped to `PostgresSaver` in M2).
  - Structured JSON/OTel-compatible execution traces with default redaction.
  - Unit, integration, AND security tests (`tests/unit/`, `tests/integration/`, `tests/security/` covering MCP auth rejection, approval gate enforcement, and trace redaction) + minimal GitHub Actions lint/test workflow (`.github/workflows/ci.yml`, pinned 40-char SHAs, `contents: read`).
- **Acceptance Criteria**: Complete offline request runs end-to-end (`pytest tests/unit tests/integration tests/security` green without paid API keys; `ruff` and `mypy` clean).

## Milestone 2: Complete AcmeCloud Reference App, Third MCP Server, Postgres/pgvector & RAG/Ontology Experiments
- **Dependencies**: Milestone 1.
- **Deliverables**:
  - `docker-compose.yml` PostgreSQL + `pgvector` baseline (non-root, separate `impactmap_app` / `acmecloud_app` roles) + `PostgresSaver` checkpointer integration.
  - `policy_mcp` server; expand to 8 services, 5 teams, 6 roles, 20 docs, 10 policies, 50-100 RDF triples, 3 LangGraph workflows, 15 MCP tools.
  - PostgreSQL + `pgvector` RAG store.
  - Reproducible RAG experiment script (`@pytest.mark.model_download` for weight-fetching tests) comparing >=2 embedding models x >=3 chunking strategies (measuring Recall@5, MRR, latency, answer quality) + knowledge-placement report.
- **Acceptance Criteria**: All 3 workflows, 3 MCP servers, Postgres checkpointer, SHACL/SPARQL checks, and RAG experiment outputs recorded with reproducible seeds.

## Milestone 3: Impact Map Core Registry, Adapters & Dependency Graph Engine
- **Dependencies**: Milestone 1 (can overlap partially with M2 after interfaces lock).
- **Deliverables**:
  - `packages/core`: Pydantic models, PostgreSQL + Alembic schema, SQLite unit-test parity, central redaction filter, fail-closed settings validation.
  - `packages/integrations`: Untrusted-safe AST LangGraph/LangChain adapters (with `Path.resolve()` containment & file-size caps), `OntologyScanner`/`PromptScanner`/`RAGConfigScanner`, MCP contract normalizer/fingerprinter, OTel span normalizer, Git diff adapter, `impactmap.yaml` loader.
  - `packages/analysis`: Dialect-portable recursive CTE reverse traversal, typed change detection (5-way MCP classification), direct/transitive impact report, conservative `FULL_SUITE_FALLBACK`.
  - Import-boundary enforcement test verifying `packages/` never imports `reference_app/`.
- **Acceptance Criteria**: `impactmap init`, `impactmap scan`, `impactmap snapshot`, `impactmap impact --base ...` pass unit, contract, and security tests.

## Milestone 4: Evaluation Planner, Failure Attribution, CLI, FastAPI & Mutation Benchmark
- **Dependencies**: Milestones 2 and 3.
- **Deliverables**:
  - `packages/evaluation`: Pytest selective test planner + isolated runner + release gates + 11-category deterministic failure attribution engine (`UNDETERMINED` fallback).
  - `packages/interfaces`: Complete Typer CLI (`test --affected`, `report --format html` with Jinja2 autoescape + strict CSP), FastAPI backend (fail-closed auth, CORS, limits), GitHub Actions PR impact workflow.
  - `benchmark/`: 40-50 golden cases, 50-80 controlled mutations split into `dev/` (~80%) and frozen `held_out/` (~20%), automated benchmark runner comparing selective vs. full-suite execution.
- **Acceptance Criteria**: Empirical benchmark report published from actual runs (precision, recall, FNR, overall & non-fallback test reduction, attribution accuracy).

## Milestone 5: React/TypeScript Web Dashboard & Full Docker Compose Stack
- **Dependencies**: Milestone 4 (stable FastAPI contracts).
- **Deliverables**:
  - `dashboard/`: Project overview, dependency graph explorer, PR impact view, evaluation history & failure diagnostics UI (strict JSX escaping, zero `dangerouslySetInnerHTML`).
  - `docker/` & `docker-compose.yml` running PostgreSQL+pgvector, FastAPI, dashboard, and hardened sandboxed execution containers (`--network=none`, `--cap-drop=ALL`, `no-new-privileges`, non-root).
- **Acceptance Criteria**: Frontend component/build tests pass; `docker compose` stack passes smoke health & E2E verification.

## Milestone 6: Optional Enhancements (Deferred Until Core Verified)
- External open-source LangGraph/MCP compatibility test fixtures (license-checked).
- Optional LLM-assisted failure summary layer strictly behind deterministic attribution.
