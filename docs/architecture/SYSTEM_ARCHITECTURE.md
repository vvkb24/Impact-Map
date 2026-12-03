# Impact Map - System Architecture

## 1. Two-Plane Architecture

Impact Map enforces a strict boundary between the **Customer Application Plane** (any compatible agentic repository, including the AcmeCloud reference app) and the **Impact Map Control Plane** (the reusable analysis, registry, evaluation, and reporting platform).

```text
+-------------------------------------------------------------------------+
|                   CUSTOMER APPLICATION PLANE (Untrusted)                |
|  - LangGraph workflows & Python modules                                 |
|  - LangChain agents, tools, retrievers                                  |
|  - Prompts, RAG documents, embedding configs                            |
|  - RDF/OWL ontologies (.ttl) & SHACL shapes                             |
|  - MCP Servers (e.g., AcmeCloud Incident / Registry / Policy servers)   |
|  - Pytest evaluation suites & OpenTelemetry emitters                    |
+--------------------------+-------------------------------+--------------+
                           | Static AST / Git / MCP        | OTel Spans /
                           | Config / Contract Inspection  | Pytest Events
                           v                               v
+-------------------------------------------------------------------------+
|                    IMPACT MAP CONTROL PLANE (packages/)                 |
|                                                                         |
|  [integrations]  LangGraph | LangChain | MCP | OTel | Git               |
|         |                                                               |
|         v                                                               |
|  [core]          Artifact Registry | Snapshots | Redaction | Config     |
|         |        PostgreSQL (+ SQLite local parity) | Alembic           |
|         v                                                               |
|  [analysis]      Dependency Graph (CTE) | Change Detector | Impact      |
|         |                                                               |
|         v                                                               |
|  [evaluation]    Test Planner (Full-Suite Fallback) | Pytest Runner |   |
|         |        Deterministic Failure Attribution Engine               |
|         v                                                               |
|  [interfaces]    Python SDK | Typer CLI | FastAPI Backend | GH Action   |
+------------------------------------+------------------------------------+
                                     | REST / JSON Contracts
                                     v
                        [dashboard/] React + TypeScript UI
```

## 2. Package Layering & Ownership

Inside `packages/`, dependencies strictly flow downward:

1. `impactmap.core` (`packages/core/`):
   - Domain entities (`Artifact`, `ArtifactSnapshot`, `DependencyEdge`, `ChangeEvent`, `ImpactReport`, `EvaluationRun`, `FailureReport`).
   - `RegistryRepository` protocol, SQLAlchemy ORM models, PostgreSQL + SQLite implementations, Alembic migrations.
   - Configuration validation (Pydantic Settings), structured logging with correlation IDs, deterministic redaction filter.
   - **Zero** imports from other `impactmap` packages or LLM SDKs.
2. `impactmap.integrations` (`packages/integrations/`):
   - Modular adapters: `langgraph_adapter`, `langchain_adapter`, `mcp_adapter`, `otel_adapter`, `git_adapter`, `manifest_loader` (`impactmap.yaml`).
   - Emits normalized `core` records and `DiscoveryWarning` diagnostics.
3. `impactmap.analysis` (`packages/analysis/`):
   - Graph repository queries (indexed recursive CTEs for upstream/downstream reverse traversal).
   - Structural change detector comparing base vs. candidate snapshots (including 5-category MCP contract diffing).
   - Impact analyzer producing direct/transitive impact trees, missing-dependency warnings, and mandatory `FULL_SUITE_FALLBACK` flags.
4. `impactmap.evaluation` (`packages/evaluation/`):
   - Maps impacted artifacts and change types to validation strategies and pytest node IDs.
   - Executes pytest in isolated test configurations with reproducible run metadata and release-gate checks.
   - Deterministic failure attribution engine classifying failures into 11 root-cause classes (+ Agent / Tool / Data / Evaluator rollups).
5. `impactmap.interfaces` (`packages/interfaces/`):
   - Thin facade for Python SDK, `impactmap` Typer CLI, FastAPI REST server, and HTML/JSON report renderers.

## 3. Reference Enterprise Application (`reference_app/acmecloud_ops_agent/`)

AcmeCloud Incident Operations Agent is an independent, deployable enterprise reference system for IT Incident and Policy Operations:
- **LangGraph Workflow**: 9 conceptual stages (`intake` -> `intent_classification` -> `hybrid_retrieval` -> `service_ownership` -> `policy_severity_eval` -> `action_recommendation` -> `human_approval` [`interrupt()`] -> `mcp_action_execution` -> `result_recording`), backed by `PostgresSaver` checkpointing (and `MemorySaver` option for isolated unit tests).
- **Three Independent MCP Servers** (official `mcp>=2.3` `MCPServer`):
  1. `incident_mcp`: `get_incident`, `create_incident`, `update_incident`, `list_incidents`.
  2. `service_registry_mcp`: `get_service`, `get_service_owner`, `get_service_dependencies`, `list_services`.
  3. `policy_mcp`: `get_policy`, `check_escalation_policy`, `evaluate_authorization`.
- **Hybrid Knowledge Layer**:
  - *Structured*: RDF/OWL Turtle ontology (`service` -> `team` -> `role` -> `dependencies`), queried via RDFLib SPARQL and validated via pySHACL.
  - *Unstructured*: Operational runbooks and escalation docs stored and indexed in PostgreSQL + `pgvector` with configurable chunking and embedding strategies.
  - *Policy Rules*: Deterministic Python policy evaluator (closed-world deny-by-default) rather than OWL open-world inference.
- **Offline Determinism**: Uses a `deterministic_stub` LLM/embedding mode in CI and integration tests so the full workflow executes without external API keys.

## 4. Key Data Flows

### 4.1 Discovery & Snapshot Flow
1. `GitAdapter` resolves repository root, commit SHA, and tracked file manifest.
2. Static adapters (`LangGraphASTAdapter`, `LangChainASTAdapter`, `ManifestLoader`, `OntologyScanner`, `PromptScanner`, `RAGConfigScanner`) parse files *without executing customer code* (`DISCOVERED` / `DECLARED`).
3. Optional `MCPAdapter` connects to configured sandboxed/local MCP servers (`list_tools`) to fingerprint input/output schemas (`DISCOVERED`).
4. Optional `OTelAdapter` ingests runtime test spans, redacts sensitive payloads, and links runtime calls to registered artifacts (`OBSERVED`).
5. `ArtifactRegistry` persists an immutable `Snapshot` tagged with commit SHA, environment, and provenance metadata.

### 4.2 Pull Request Impact & Validation Flow
1. `GitAdapter` computes modified files between `base` and `candidate`.
2. `ChangeDetector` diffs base vs. candidate artifact snapshots into typed `ChangeEvent` records.
3. `ImpactAnalyzer` runs reverse recursive CTE traversal from changed artifacts, collecting `DIRECT` and `TRANSITIVE` dependents plus any `DiscoveryWarning` / unmapped file flags.
4. `EvaluationPlanner` selects affected pytest targets -- or triggers `FULL_SUITE_FALLBACK` when coverage is incomplete -- and records selection rationale.
5. `PytestRunner` executes selected tests in isolated environments; `FailureAttributor` assigns deterministic root-cause labels (`UNDETERMINED` when evidence is ambiguous) and evaluates configured CI release gates.

## 5. Deployment Model

- **Local Developer CLI**: `uv` environment, optional local SQLite registry for quick `scan`/`impact` checks or Dockerized PostgreSQL for full parity.
- **Self-Hosted Docker Compose**: Services for `postgres` (with `pgvector` extension), `impactmap-api` (FastAPI), `dashboard` (Nginx/Vite static build in M5), and optional `acmecloud` MCP servers for sandboxed testing.
- **CI (GitHub Actions)**: Spins up ephemeral PostgreSQL service container, runs lint/typing/unit/contract/security suites, runs `impactmap impact` and `impactmap test --affected`, and posts structured PR report artifacts.

## 6. Failure Handling & Graceful Degradation

- **Unsupported Framework Construct / Dynamic Routing**: Record `DiscoveryWarning(code="DYNAMIC_ROUTING_UNRESOLVED")`, mark workflow coverage `PARTIAL`, and force `FULL_SUITE_FALLBACK` on changes touching that workflow.
- **MCP Server Unreachable During Scan**: Fall back to cached snapshot + declarative manifest, mark MCP contract status `UNVERIFIED`, and block release gates configured for strict contract verification.
- **Corrupted or Missing Evaluation Fixture**: Emit `DATASET_FAILURE` (or `EVALUATOR_FAILURE` on harness exception) rather than misattributing to the agent.
- **Ambiguous Multi-Fault Trace**: Emit `UNDETERMINED` with all candidate evidence pointers rather than guessing.
