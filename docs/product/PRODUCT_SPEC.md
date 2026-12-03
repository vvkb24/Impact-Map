# Impact Map - Product Specification

## 1. Problem Statement

Production agentic applications combine multiple heterogeneous, fast-moving artifacts:
- Stateful orchestration graphs (LangGraph nodes, edges, conditional routing, checkpointers).
- Agent wrappers, retrievers, and runnable chains (LangChain).
- Independently deployed tool servers and schemas (Model Context Protocol / MCP).
- Retrieval-augmented generation (RAG) indices, chunking configs, embedding models, and runbooks.
- Structured domain knowledge (RDF/OWL ontologies, SPARQL queries, SHACL constraints).
- System prompts, deterministic authorization policies, and evaluation datasets.

Traditional software dependency tooling (`git diff`, Python import graphs, unit test coverage) captures module imports but misses cross-boundary agentic dependencies:
- An MCP server changes a tool input schema or auth scope, silently breaking a LangGraph node.
- A runbook paragraph or chunking configuration changes, degrading retrieval for a specific escalation workflow.
- An ontology predicate or SHACL constraint changes, breaking a competency query.
- A prompt or conditional edge edit causes behavioral regression on downstream workflows.

Teams either run every expensive end-to-end evaluation on every commit or guess which tests matter and ship silent regressions.

## 2. Target Users

- **Agentic Application Engineers**: building and maintaining LangGraph/LangChain workflows and MCP integrations.
- **ML / Knowledge Engineers**: maintaining RAG pipelines, embedding models, and OWL/RDF ontologies.
- **AI Platform & DevOps Engineers**: operating CI/CD release gates, PR impact checks, and self-hosted validation infrastructure.

## 3. Product Purpose and Positioning

**Tagline:** *Change-impact intelligence for agentic applications.*

**Technical Identifiers:**
- Repository: `impact-map`
- Distribution name (PyPI-verified available as of 2026-12-03): `impact-map` (note: `impactmap` is already occupied on PyPI at `0.0.3`, so the distribution package MUST be `impact-map` while keeping the Python import namespace `impactmap` and CLI entrypoint `impactmap`, subject to final pre-release namespace check).

**What Impact Map IS:**
- A self-hostable, open-source developer platform that constructs a versioned cross-artifact dependency graph, maps Git/artifact changes to affected workflows and evaluation suites, executes targeted pytest-based validation with conservative full-suite fallback, and performs deterministic failure attribution.

**What Impact Map IS NOT:**
- Not an agent orchestration framework (does not replace LangGraph or LangChain).
- Not a chatbot or general LLM observability SaaS (complements OpenTelemetry).
- Not an MCP server marketplace or vector database.
- Not a guarantee of agent safety or correctness; all findings are bounded by dependency coverage, provenance certainty, and evaluation suite quality.

## 4. Core Functionality

1. **Multi-Modal Dependency Discovery**: Combines explicit declarations (`DECLARED`), untrusted-safe static AST/config/schema scanning (`DISCOVERED`), and OpenTelemetry runtime trace correlation (`OBSERVED`).
2. **Versioned Artifact Registry & Dependency Graph**: Persists snapshots of workflows, nodes, MCP servers/tools/schemas, prompts, RAG sources/embeddings, ontologies, and eval cases in PostgreSQL.
3. **Typed Change Detection**: Compares base vs. candidate snapshots and classifies changes (including 5-way MCP contract compatibility classification) instead of treating every hash diff as breaking.
4. **Explainable Reverse Impact Analysis**: Traverses reverse edges to identify direct and transitive impacted workflows, nodes, tools, knowledge consumers, and eval cases, explicitly flagging incomplete coverage and triggering full-suite fallback when unsafe to narrow.
5. **Targeted Evaluation Planner & Pytest Runner**: Selects affected validation suites (contract, workflow, retrieval, ontology, behavioral), executes them in isolated environments, compares against full-suite baselines, and enforces configurable release gates.
6. **Deterministic Failure Attribution**: Classifies failures into an 11-category root-cause taxonomy rolled up into Agent / Tool / Data / Evaluator categories, reporting `UNDETERMINED` whenever evidence is insufficient.
7. **Developer Interfaces**: Python SDK, `impactmap` Typer CLI, GitHub Actions PR integration, FastAPI backend, and React/TypeScript web dashboard.
8. **Reference Enterprise Agent**: Includes the decoupled **AcmeCloud Incident Operations Agent** (`reference_app/acmecloud_ops_agent/`) as a realistic, self-contained evaluation target.

## 5. Primary User Journey

1. Developer runs `impactmap init` in an agent repository and optionally adds `impactmap.yaml` declarations for dynamic dependencies.
2. `impactmap scan` statically inspects workflows, prompts, MCP configs, RAG configs, ontologies, and test markers without executing untrusted candidate code.
3. `impactmap snapshot` records a baseline version in the registry (and optionally correlates OpenTelemetry runtime spans from test runs).
4. On a pull request, `impactmap impact --base origin/main` computes typed change events, runs reverse dependency traversal, and outputs affected workflows, test selection rationale, or a mandatory full-suite fallback notice.
5. `impactmap test --affected` runs selected pytest targets (with isolated fixtures and deterministic model stubs in CI), attributes any failures deterministically (supporting primary + simultaneous contributing causes), and produces structured Markdown/HTML/JSON reports (`impactmap report --format markdown|html|json`) and GitHub PR checks.

## 6. Non-Goals (Initial Release)

- Hosted multi-tenant SaaS cloud control plane.
- Automatic mutation or self-healing of customer prompts/code via LLMs.
- Real-time production traffic interception or inline LLM firewalling.
- Replacing OpenTelemetry collectors, Arize Phoenix, Langfuse, LangSmith, or pytest itself (interoperates via OpenTelemetry per ADR-009).
- Requiring customers to migrate vector databases or ontology backends (`Hash-First Metadata Storage`).

## 7. MVP Scope, Dashboard Screens & Deferred Scope

### MVP Scope (Milestones 1-4)
- Complete AcmeCloud reference agent (vertical slice + Docker + CI in M1, expanding to 3 workflows, 3 MCP servers, 15 tools, hybrid RAG + RDF/OWL + SHACL in M2).
- Core registry + PostgreSQL persistence (with local SQLite test parity, hash-first metadata storage, `archetype` & `KnowledgePlacementRecord` metadata) + Alembic migrations.
- Static + runtime adapters for LangGraph, LangChain, MCP (`mcp` v2 `MCPServer` + v1 normalization), OpenTelemetry GenAI, knowledge sources, and Git.
- Reverse impact engine with direct/transitive classification and conservative full-suite fallback.
- Pytest evaluation planner + 11-category multi-cause deterministic failure attribution + CLI + FastAPI read/run endpoints (deployed in M3) + GitHub Actions PR validation.
- Controlled mutation benchmark (`benchmark/`) with empirical precision/recall/attribution measurements, plus permissive-licensed external compatibility fixtures.

### Web Dashboard (Milestone 5 - 4 Core Screens)
1. **Project Overview**: registered workflow, MCP tool, evaluation case, and knowledge-source counts plus recent change-impact alerts.
2. **Dependency Explorer**: interactive dependency graph (`workflow -> node -> MCP/RAG/OWL/Policy`), workflow archetypes, and click-to-inspect schema/version/test coverage.
3. **Pull Request Impact Analysis**: changed artifact diff, affected vs. unaffected workflows, selected tests, pass/fail breakdown, deterministic failure evidence, and CI merge gate verdict.
4. **Evaluation & Regression History**: workflow pass trends, frequently failing tools, retrieval-failing knowledge sources, test reduction vs. full suite, and `UNDETERMINED` rate.

### Deferred Scope (Post-MVP - Milestone 6)
- Exposing Impact Map itself as an MCP server (`impactmap.inspect_dependencies`, `analyze_changes`, `get_affected_tests`, `explain_failure`) for IDE coding agents.
- Optional LLM-assisted natural-language failure summaries layered strictly behind deterministic attribution.
- Optional read-only trace connectors for Arize Phoenix / Langfuse APIs.
- Multi-repo federation and distributed worker queues (only if single-node throughput limits are demonstrated).

## 8. Product Success Criteria

All success metrics will be measured empirically against the controlled AcmeCloud mutation benchmark (including a held-out subset):
- **Impact Analysis**: Measured affected-workflow precision, recall, false-positive rate, false-negative rate (targeting zero silent false negatives under conservative fallback), and direct-vs-transitive path accuracy.
- **Regression Testing**: Seeded regression detection rate, test reduction ratio vs. full suite, and CI duration delta.
- **Failure Attribution**: Overall and per-category precision/recall, `UNDETERMINED` rate on ambiguous failures, and evidence-field completeness.
- **Operational Quality**: Scan latency, impact query latency, deterministic offline CI pass rate without paid API keys.
