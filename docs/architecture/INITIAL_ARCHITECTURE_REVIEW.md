# Phase 1 Initial Architecture Review

Date: 2026-12-03
Status: Completed (Pre-Implementation Initialization)

## 1. Architecture Critique Summary

This review challenges the initial project specification to identify contradictions, hidden assumptions, packaging conflicts, and implementation risks prior to writing production code.

### Retained Decisions

1. **Two-Plane Separation (Platform vs. AcmeCloud Reference App)**:
   - Retaining strict isolation between `packages/` and `reference_app/acmecloud_ops_agent/` ensures Impact Map remains genuinely reusable by external repositories rather than hardcoding AcmeCloud assumptions.
2. **Modular Monolith + Three Independent MCP Reference Servers**:
   - Impact Map runs as a single modular Python codebase/API (`packages/`), while AcmeCloud's three MCP servers (`incident`, `service_registry`, `policy`) run as independent processes to authentically exercise cross-process MCP contracts, auth, timeouts, and retries.
3. **PostgreSQL as Canonical Persistent Store (+ pgvector in Reference App)**:
   - Indexed relational adjacency tables with `WITH RECURSIVE` CTEs provide versioned snapshot queries and ACID guarantees without operating Neo4j.
4. **Three-Tier Provenance (`DECLARED`, `DISCOVERED`, `OBSERVED`)**:
   - Explicitly separates static discovery, user declarations, and runtime traces so uncertain edges are never misrepresented as ground truth.
5. **Deterministic Validation & Attribution First**:
   - Deterministic policy rules, SHACL/SPARQL validation, schema diffing, and rule-based failure attribution run offline without paid LLM dependencies.

### Modified Decisions

1. **PyPI Distribution Name (`impact-map` vs. `impactmap`)**:
   - *Finding*: Live PyPI lookup on 2026-12-03 shows `impactmap` is already taken (`0.0.3`), while `impact-map` returns 404.
   - *Modification*: Use `impact-map` as the Python distribution name in `pyproject.toml`, keeping `impactmap` as the internal import namespace and CLI command name.
2. **Official MCP Python SDK v2 (`MCPServer`) vs. `FastMCP` Terminology**:
   - *Finding*: Official `mcp` SDK `2.3.0` renamed `FastMCP` to `mcp.server.mcpserver.MCPServer`, switched tool schema attributes from `inputSchema` to `input_schema`, replaced `httpx` with `httpx2`, and removed `streamablehttp_client`. Standalone `fastmcp` (`4.2.6`) is a separate Prefect-maintained package.
   - *Modification*: Implement AcmeCloud MCP servers using official `mcp>=2.3,<3` (`MCPServer`) rather than mixing `mcp<2` or third-party `fastmcp`. Build normalization in `impactmap.integrations.mcp` to handle both v2 `input_schema` and JSON-Schema wire `inputSchema` payloads.
3. **Static Scanning Security Boundary (AST-Only for Untrusted Code)**:
   - *Finding*: Calling `CompiledStateGraph.get_graph()` requires importing and executing repository Python modules, violating the untrusted-content security invariant when scanning candidate PRs.
   - *Modification*: Split the LangGraph adapter into (a) an AST-based static analyzer (`scan_static`) that never executes candidate code, and (b) an opt-in runtime/sandboxed graph inspector (`inspect_compiled_graph`) used only in isolated test runners.
4. **Local CLI Storage Abstraction (PostgreSQL Canonical + SQLite Dev/Unit Parity)**:
   - *Finding*: Requiring a live PostgreSQL server merely to run `impactmap scan` locally or execute fast unit tests creates unnecessary friction.
   - *Modification*: Define a `RegistryRepository` protocol in `impactmap.core` backed by SQLAlchemy 2.x. Use PostgreSQL (+ Alembic) as the canonical self-hosted/CI database, while supporting SQLite for zero-infra local CLI experiments and unit tests.
5. **Modular Extras in Packaging (`uv` Workspace)**:
   - *Finding*: Forcing external users to install `torch` / `sentence-transformers` / `rdflib` just to scan a LangGraph/MCP repo harms adoptability.
   - *Modification*: Organize `packages/{core,integrations,analysis,evaluation,interfaces}` as layered package paths inside the `impact-map` distribution with optional extras (`langgraph`, `langchain`, `mcp`, `otel`, `postgres`, `ontology`, `rag-local`) and isolate `reference_app/acmecloud_ops_agent` in its own `uv` workspace package (`reference_app/acmecloud_ops_agent/pyproject.toml`).

### Rejected Decisions

1. **Neo4j / Redis / Kafka / Kubernetes in Initial Architecture**:
   - Rejected as unjustified operational complexity for a single-team/CI developer platform; reversible only if benchmarked graph traversal latency on PostgreSQL exceeds SLA at scale.
2. **OWL Open-World Reasoning as an Authorization Engine**:
   - Rejected; OWL open-world semantics cannot safely enforce closed-world deny-by-default authorization. Deterministic Python rules evaluate authorization policies; RDF/OWL + SHACL handle structural service/role knowledge and validation.
3. **Always-Selective Test Execution Without Fallback**:
   - Rejected; Python's dynamic nature guarantees incomplete static graphs in edge cases. Selective execution must fall back to full-suite execution whenever unmapped shared config or `PARTIAL` / `UNVERIFIED` coverage is affected.

### Open Technical Questions (To Resolve via Spikes Before Implementing Dependent Milestones)

1. Exact `langgraph` `1.2.25` AST patterns (`StateGraph`, `add_node`, `add_edge`, `add_conditional_edges`, `Command(goto=...)` routing) and how `Command` return type annotations affect static edge discovery.
2. Exact OpenTelemetry `opentelemetry-semantic-conventions` (`0.66b3`) `gen_ai.*` span attribute names stabilized vs. experimental in late 2026.
3. Performance of `sentence-transformers` (`6.3.0`) + `torch` (`2.15.0`) CPU inference on Windows Python `3.13.15` for the Milestone 2/3 RAG embedding comparison experiment.

## 2. Verified Technology Stack & Versions (Verified 2026-12-03)

| Area | Package | Latest Stable Checked | Python Req | Official Docs / Source | Notes / Compatibility Assumptions |
|---|---|---:|---|---|---|
| Language | CPython | 3.13.15 (installed) | >=3.11,<3.14 | python.org | Host verified `Python 3.13.15`, `uv 0.9.26` |
| Orchestration | `langgraph` | 1.2.25 | >=3.10 | langchain-ai.github.io/langgraph | `StateGraph`, `interrupt()`, `Command(resume=...)` |
| LangGraph PG | `langgraph-checkpoint-postgres` | 3.2.1 | >=3.10 | PyPI / langchain docs | Requires `psycopg>=3` |
| Agent Core | `langchain-core` / `langchain` | 1.8.5 / 1.5.2 | >=3.11.0 | python.langchain.com | Model/tool abstractions only where justified |
| MCP | `mcp` | 2.3.0 | >=3.10 | modelcontextprotocol.io | Uses `MCPServer` (v2 rename of `FastMCP`), `httpx2` |
| Backend | `fastapi` | 0.165.1 | >=3.11 | fastapi.tiangolo.com | Pydantic v2 native |
| Models | `pydantic` | 2.14.4 | >=3.10 | docs.pydantic.dev | Strict schema validation |
| Persistence | `sqlalchemy` / `alembic` | 2.1.9 / 1.20.1 | >=3.11 / >=3.10 | sqlalchemy.org | Sync/async `psycopg` `3.3.9` |
| Vector | `pgvector` | 0.5.1 | >=3.10 | github.com/pgvector/pgvector-python | Used in `reference_app` RAG only |
| Ontology | `rdflib` / `pyshacl` | 7.6.0 / 0.40.2 | >=3.8.1 / >=3.9 | rdflib.readthedocs.io | Turtle, SPARQL, SHACL validation |
| Embeddings | `sentence-transformers` / `torch` | 6.3.0 / 2.15.0 | >=3.10 / >=3.11 | sbert.net | Needs local Windows Python 3.13 smoke spike |
| Telemetry | `opentelemetry-api` / `sdk` | 1.45.3 | >=3.10 | opentelemetry.io | `opentelemetry-semantic-conventions` `0.66b3` |
| CLI | `typer` | 0.29.3 | >=3.11 | typer.tiangolo.com | Typed CLI commands |
| Testing | `pytest` | 9.2.0 | >=3.10 | docs.pytest.org | Primary test runner interface |
| Quality | `ruff` / `mypy` | 0.17.6 / 2.4.1 | >=3.7 / >=3.10 | docs.astral.sh / mypy-lang.org | Enforced in CI |
| Frontend | Node / React / TS | Node v22.23.2 (installed) | N/A | react.dev | Deferred to Milestone 5 |
| Containers | Docker | 29.5.3 (installed) | N/A | docs.docker.com | Host verified `Docker 29.5.3` |
