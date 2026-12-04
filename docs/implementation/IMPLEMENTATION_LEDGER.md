# Impact Map - Implementation Ledger

This ledger tracks concrete repository state, verified decisions, completed milestones, and active next steps across sessions. Never mark an item `[COMPLETED]` or `[VERIFIED]` unless its artifacts exist and checks have actually passed.

## Current State (2026-12-04)

- **Active Phase**: Lean MVP Directive -- Steps 1, 2 & 3 `[IMPLEMENTED AND VERIFIED]` on branch `feat/m1-acmecloud-domain-foundation`.
- **Next Step**: Human review and merge of `feat/m1-acmecloud-domain-foundation` into `main` (and M2+ PostgreSQL/Docker/Dashboard extensions thereafter).
- **Git Repository**: `main` at `6c945f7` (`https://github.com/vvkb24/Impact-Map`); active work on `feat/m1-acmecloud-domain-foundation`.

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

### Phase 4 (Governance): Engineering Workflow & Agent Governance Setup (2026-12-03)
- Added `test-engineer` and strictly read-only `code-reviewer` (`P0`/`P1`/`P2`/`P3`) custom agents under `.agents/agents/` and registered both in `AGENTS.md`.
- Added 6 development skills (`engineering-task-execution`, `feature-implementation`, `test-driven-development`, `bug-investigation`, `code-review`, `integration-verification`) and extended `release-readiness`.
- Added `.agents/rules/git-workflow.md`, `docs/implementation/AGENT_CODING_WORKFLOW.md`, `docs/implementation/AUTOMATION_STRATEGY.md`, `FEATURE_TASK_TEMPLATE.md`, `BUG_REPORT_TEMPLATE.md`, and `IMPLEMENTATION_REPORT_TEMPLATE.md`.
- Embedded the mandatory `engineering-task-execution` directive in `AGENTS.md` so future coding requests execute autonomously through the full lifecycle without manual phase coordination.

### Milestone 1.1: AcmeCloud Domain Foundation (2026-12-03)
- Generated `uv.lock` (`154` packages resolved) and configured `[dependency-groups] dev` in `pyproject.toml`; added minimal SHA-pinned `.github/workflows/ci.yml` (`contents: read`, `uv sync --locked`).
- Implemented strict Pydantic v2 domain layer (`domain/{enums,errors,models}.py`: `Team`, `Role`, `Service`, `ServiceOwnership`, `ServiceDependency`, `Incident`, `Runbook`, `OperationalPolicy` with `extra="forbid"`, `\A...\Z` anchors, and size bounds).
- Implemented offline deterministic providers (`providers/protocols.py`, `providers/deterministic/stubs.py`: `DeterministicLLMProvider` and `DeterministicEmbeddingProvider` with `is_test_stub=True`, `is_semantic=False`, dimension bounds `4..8192`).
- Implemented closed-world `DeterministicPolicyEvaluator` (`policies/evaluator.py`) denying unknown roles, unauthorized actions, and unapproved/invalid-ticket write/escalation requests.
- Implemented untrusted-safe RDF/OWL + SHACL + SPARQL layer (`knowledge/ontology/{acmecloud.ttl,shapes.ttl,loader.py}`) requiring `allowed_root` for filesystem paths, blocking symlinks/path traversal, bounded reads (`max_bytes + 1`), rejecting `owl:imports`, offline `pyshacl.validate(..., advanced=False, js=False, inference="none")`, and parameterized SPARQL competency queries.
- Created consistent synthetic enterprise dataset (`data/fixtures.py` + `data/runbooks/*.md`: 3 services, 2 teams, 4 roles, 3 ownerships, 3 dependencies, 3 incidents, 1 policy, 3 runbooks).
- Verified with `ruff check .`, `ruff format --check .` (`93` files), `mypy reference_app tests` (`22` files, `0` issues), and `pytest tests/unit tests/security --basetemp=d:\Impactmap\.pytest_tmp -v` (`113 passed in 1.20s`).

### Lean MVP Step 1: Executable AcmeCloud Agent Slice (2026-12-04)
- Implemented two independent bearer-authenticated Streamable HTTP `mcp>=2.3.0` (`MCPServer`) servers: `service_registry_mcp` (4 read-only tools) and `incident_mcp` (2 read tools + 2 write tools enforcing `incident:write` scope, verified `token.subject == actor_role`, closed-world policy validation for caller & approver roles, single-use `receipt_id` replay prevention, and `idempotency_key` + canonical args hash checks).
- Implemented `AcmeMCPClient` (`mcp_client/client.py`, `httpx2` with `trust_env=False`, bounded `connect <= 5s`, `read <= 15s`, `max_read_retries <= 2` unwrapping `anyio` `BaseExceptionGroup` for reads only, zero retries on writes).
- Implemented fail-closed `AcmeCloudSettings` (`security/auth.py`, `None` secret defaults, HMAC approval receipts, substring/regex redaction), `DeterministicRunbookRetriever` (`knowledge/rag/retriever.py`), complete 7-stage LangGraph workflow (`agent/workflow.py`: `MemorySaver` non-durable checkpointer + `interrupt()`/`Command(resume=...)` with `action_digest` verification), FastAPI (`/health`, `/run`, `/approve`, `/docs` disabled in `production`), and `acmecloud` Typer CLI.
- Independent `code-reviewer` (`0 P0/P1/P2`) and `security-reviewer` (`PASS`, `SEC-S1-001..008` closed) approved Step 1 (`141` tests passing at Step 1 gate).

### Lean MVP Step 2: Impact Map Core Engine & CLI (2026-12-04)
- Configured `[tool.hatch.build.targets.wheel]` `dev-mode-dirs` in `pyproject.toml` so PEP 420 multi-src `impactmap.*` namespace packages install cleanly (`uv run impactmap --help`).
- Implemented `impactmap.core` (`packages/core/`): SQLAlchemy 2.x SQLite/PostgreSQL immutable snapshot registry (`projects`, `repositories`, `snapshots`, `artifacts`, `artifact_versions`, `dependency_edges`, `impact_reports`), fail-closed `ImpactMapSettings`, recursive redaction, and `ensure_safe_repo_path` + bounded `read_safe_utf8`.
- Implemented `impactmap.integrations` (`packages/integrations/`): strict `impactmap.yaml` loader (`extra="forbid"`), AST-only `scan_langgraph_file`/`scan_langgraph_repository` (zero code import/execution, `PARTIAL` warning on dynamic routing), `mcp_scanner` (canonical snake/camel annotation normalization, nested `stdio` blocking, loopback-only live introspection), `knowledge_scanner` (RDF/OWL `owl:imports` blocking, recursive `trust_remote_code` blocking), `git_adapter` (`shell=False`, `-c core.hooksPath=/dev/null`, `--no-ext-diff`, option-injection guard), and `scan_repository` bare-to-scoped MCP tool linking.
- Implemented `impactmap.analysis` (`packages/analysis/`): 5-way MCP schema classifier (`BREAKING`, `SECURITY_RELEVANT`, `POTENTIALLY_BREAKING`, `BACKWARD_COMPATIBLE`, `METADATA_ONLY`), snapshot change detector, recursive SQLAlchemy `WITH RECURSIVE` CTE reverse closure (`ImpactAnalyzer`), sibling MCP tool isolation, and conservative per-workflow `FULL_SUITE_FALLBACK`.
- Implemented `impactmap.interfaces` (`packages/interfaces/cli.py`): `impactmap init`, `scan`, `snapshot list|show`, and `impact`.
- Verified `ruff format --check` (`75` files), `ruff check`, `mypy packages reference_app tests` (`65` files, `0` issues), and `pytest` (`162 passed`).

### Lean MVP Step 3: Selective Evaluation, Mutation Benchmark & Reporting (2026-12-04)
- Extended `impactmap.core` (`packages/core/`): added `EvaluationMode`, `CaseOutcome`, `RootCauseCategory`, `BroadCategory`, `AttributionStatus`, evaluation/attribution schemas (`CaseExecutionRecord`, `ContributingCause`, `FailureRecordItem`, `EvaluationRunRecord`), SQLAlchemy persistence (`evaluation_runs`, `failure_records`, `save_evaluation_run`, `get_evaluation_run`, `list_evaluation_runs`, `list_impact_reports`), model-level summary/reason redaction, and strict `is_sensitive_key` scrubbing while preserving typed `FailureRecordItem.redacted_tool_io` dicts.
- Fixed deterministic static discovery across `impactmap.integrations`: canonical Turtle graph hashing via `rdflib.compare.to_canonical_graph` (resolving non-deterministic `shapes.ttl` blank-node IDs), `strict_targets=False` manifest merge so `shacl_shape:` edges validate after merging knowledge artifacts, `.pytest_tmp*` skip guards in walkers, root `impactmap.yaml`, and exported static tool snapshots under `reference_app/acmecloud_ops_agent/schemas/{service_registry_mcp,incident_mcp}.json`.
- Implemented `impactmap.evaluation` (`packages/evaluation/`): conservative selective test planner (`build_execution_plan` with `FULL_SUITE_FALLBACK` and `FULL_SUITE`), isolated offline pytest runner (`validate_pytest_targets`, sanitized child env, `--` argument separator, `-o junit_family=xunit1`, 10 MiB JUnit XML cap with DTD/ENTITY blocking, fail-closed on unexpected exit codes or empty collections), 11-category multi-contributing-cause `FailureAttributor` (with `primary_msg` scoping, fallback inference guard, and sorted priority), and mutation benchmark harness (`evaluate_mutation_scenarios`).
- Authored AcmeCloud benchmark corpus (`benchmark/`): `16` golden cases (`GC-01`..`GC-16`) and `18` controlled mutations (`13` `dev/` `MUT-DEV-01`..`13`, `5` frozen `held_out/` `MUT-HO-01`..`05`). Measured benchmark results:
  - `dev` (`n=13`): precision `1.0`, recall `1.0`, depth accuracy `1.0`, seeded regression detection `1.0`, attribution accuracy `1.0`, overall test reduction `0.7308`, non-fallback test reduction `0.8636`.
  - `held_out` (`n=5`): precision `1.0`, recall `1.0`, depth accuracy `1.0`, seeded regression detection `1.0`, attribution accuracy `1.0`, overall test reduction `0.8875`, non-fallback test reduction `0.8875`.
- Extended `impactmap.interfaces`: Jinja2 `autoescape=True` HTML report with strict CSP (`script-src 'none'`), Markdown/JSON renderers (`reporting.py`), symlink-safe `--output` validation, and `impactmap test` / `impactmap report` CLI commands (`cli.py`).
- Verified E2E offline CLI pipeline on `d:\Impactmap` (`impactmap init`, repeated `impactmap scan` yielding `35` artifacts and `49` edges with `coverage=COMPLETE`, `impactmap snapshot list`, `impactmap impact`, `impactmap test --affected`, and `impactmap report --format html|markdown`).
- Added unit, contract, regression, E2E integration, and security tests (`test_impactmap_evaluation_and_attribution.py`, `test_impactmap_reporting_and_runner.py`, `test_acmecloud_benchmark_suite.py`, `test_impactmap_step3_e2e_cli.py`, `test_impactmap_step3_security.py`). Full Step 3 test/lint/typecheck suite run executed after final edits.

## Pending / Planned Next Steps

1. Review & merge branch `feat/m1-acmecloud-domain-foundation` into `main` (requires explicit human approval and push outside sandboxed proxy if TLS MITM blocks in-sandbox push).
2. Begin full M2+ production scaling milestones (`policy_mcp`, PostgreSQL/pgvector migration, GitHub Actions PR workflow, and React/TypeScript dashboard).
