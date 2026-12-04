# Impact Map - System Architecture

## 1. Two-Plane Architecture

Impact Map enforces a strict boundary between the **Customer Application Plane** (any compatible agentic repository, including the AcmeCloud reference app) and the **Impact Map Control Plane** (the reusable analysis, registry, evaluation, and reporting platform).

```mermaid
flowchart TB
    subgraph APP["Customer Application Plane (Untrusted Repository)"]
        direction TB
        CLI_APP["AcmeCloud CLI & FastAPI (/run, /approve, /docs)"]
        LG["LangGraph StateGraph + MemorySaver (7 Nodes)"]
        KNOW["Hybrid Knowledge (Runbooks + RDF/OWL + pySHACL + Deterministic Policy)"]
        MCP_CLIENT["AcmeMCPClient (Streamable HTTP + Bounded Read Retries)"]
        MCP_REG["service_registry_mcp :8102 (Read Tools)"]
        MCP_INC["incident_mcp :8101 (Read + Signed-Receipt Write Tools)"]
        PYTEST_SUITE["Pytest Suite + 16 Golden Cases + 18 Controlled Mutations"]

        CLI_APP --> LG
        LG --> KNOW
        LG --> MCP_CLIENT
        MCP_CLIENT --> MCP_REG
        MCP_CLIENT --> MCP_INC
    end

    subgraph CTRL["Impact Map Control Plane (packages/)"]
        direction TB
        INT["integrations: AST LangGraph Scanner | MCP Snapshotter | Knowledge Scanner | Git Adapter | impactmap.yaml"]
        CORE["core: Pydantic v2 Schemas | Secret Redaction | SQLAlchemy / SQLite Registry"]
        ANA["analysis: Snapshot Change Detector | 5-Way MCP Diff | Recursive CTE ImpactAnalyzer"]
        EVAL["evaluation: Selective Test Planner | Isolated Pytest Runner | 11-Class FailureAttributor | Benchmark"]
        IFACE["interfaces: Typer CLI (init/scan/snapshot/impact/test/report) | Autoescaped CSP HTML/MD/JSON Reporter"]

        INT --> CORE
        CORE --> ANA
        ANA --> EVAL
        INT --> EVAL
        EVAL --> IFACE
    end

    APP -- "Static AST, Manifest & JSON Schema Read (Zero Code Exec)" --> INT
    EVAL -- "Runs Selected Pytest Targets & Reads JUnit XML" --> PYTEST_SUITE
    IFACE -- "Self-Contained HTML Report (.impactmap/report.html)" --> DEV["Developer / CI PR Gate"]
```

*Note: In the Lean MVP (Steps 1-3), `dashboard/` is a planned Milestone 5 React/TypeScript UI; the implemented user interfaces are `impactmap` CLI (`init`, `scan`, `snapshot`, `impact`, `test`, `report`), self-contained HTML/Markdown/JSON reports, and AcmeCloud's CLI + FastAPI Swagger UI (`/docs`).*

### 1.1 Systems-Level End-to-End Change-Impact Pipeline

```mermaid
flowchart LR
    S1["1. Scan Base Snapshot (AST + YAML + MCP Schemas + TTL)"] --> DB["SQLite / SQL Registry"]
    S2["2. Scan Candidate Snapshot + Optional Git Changed Files"] --> DB
    DB --> DIFF["3. Snapshot Diff & 5-Way MCP Classifier"]
    DIFF --> CTE["4. Recursive CTE Reverse Traversal (HAS_NODE, CALLS, RETRIEVES_FROM, USES_PROMPT, USES_ONTOLOGY)"]
    CTE --> EVAL_COV{"Coverage COMPLETE & Tests Mapped?"}
    EVAL_COV -- "Yes" --> SEL["5a. AFFECTED Mode: Selected Eval NodeIDs"]
    EVAL_COV -- "No (PARTIAL / UNVERIFIED / Shared Infra)" --> FB["5b. FULL_SUITE_FALLBACK Mode"]
    SEL --> RUN["6. Isolated Offline Pytest Subprocess (-o junit_family=xunit1)"]
    FB --> RUN
    RUN --> JUNIT["7. Size-Capped XXE-Safe JUnit XML Parser + Secret Redaction"]
    JUNIT --> PASS{"All Cases Passed?"}
    PASS -- "Yes" --> GATE_OK["Release Gate: PASSED - Render HTML / MD / JSON"]
    PASS -- "No" --> ATTR["8. Deterministic 11-Category FailureAttributor"]
    ATTR --> GATE_FAIL["Release Gate: BLOCKED - Render Root Causes + Report"]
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

### 3.1 Low-Level Runtime Sequence: AcmeCloud LangGraph + MCP + Human Approval

*(Illustrates the implemented Lean MVP 7-node workflow in `reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/workflow.py` and the two MCP servers; `policy_mcp` and `PostgresSaver` remain scheduled for Milestone 2.)*

```mermaid
sequenceDiagram
    autonumber
    actor Op as "Operator / FastAPI (/run, /approve)"
    participant LG as "IncidentWorkflowRunner (StateGraph + MemorySaver)"
    participant LLM as "DeterministicLLMProvider + RunbookRetriever"
    participant ONT as "rdflib Ontology + Policy Evaluator"
    participant MCP_C as "AcmeMCPClient (Streamable HTTP)"
    participant MCP_R as "service_registry_mcp (:8102)"
    participant MCP_I as "incident_mcp (:8101)"

    Op->>LG: POST /run (service_id, query, actor_role)
    LG->>LG: intake -> classify_intent
    LG->>LLM: generate(intent) + retrieve(runbooks, top_k=2)
    LG->>ONT: SPARQL query_service_owner & dependencies (.ttl)
    LG->>MCP_C: call_read_tool("get_service", "get_service_owner", "get_service_dependencies")
    MCP_C->>MCP_R: Bearer Token (registry:read) + Bounded Read Retry (<=2)
    MCP_R-->>MCP_C: Validated service & team payloads
    LG->>ONT: evaluate_policy (closed-world deny-by-default)

    alt Policy Denied
        LG->>Op: record_result -> status = DENIED_BY_POLICY (END)
    else Policy Allowed -> Enter Human Approval Gate
        LG->>LG: human_approval computes SHA-256 action_digest
        LG-->>Op: interrupt(interrupt_payload) [Paused, zero writes executed]
        Op->>LG: POST /approve -> Command(resume=HumanApprovalInput)
        Note over LG: LangGraph restarts human_approval node from top safely
        LG->>LG: Validate HumanApprovalInput & hmac.compare_digest(action_digest)
        LG->>ONT: Check approver role + issue HMAC ApprovalReceipt
        LG->>MCP_C: execute_mcp_action -> call_write_tool("create_incident", zero retries)
        MCP_C->>MCP_I: Bearer Token (incident:write) + idempotency_key + ApprovalReceipt
        MCP_I->>MCP_I: Verify scope, subject == role, receipt_id replay, args_hash
        MCP_I-->>MCP_C: Created Incident + idempotent_replay flag
        LG->>Op: record_result -> status = COMPLETED (Redacted trace_events)
    end
```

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

### 4.3 Low-Level Component Mechanics (`scan`, `impact`, `test`, `report`)

```mermaid
flowchart TD
    subgraph SCAN["Scan & Ingestion (packages/integrations)"]
        Y["manifest.py: Load impactmap.yaml (extra=forbid, DECLARED edges)"]
        M["mcp_scanner.py: Load Static Tool JSONs (Canonical SHA-256, Block stdio)"]
        A["langgraph_scanner.py: ast.parse() Python Files (Extract StateGraph, Nodes, call_tool)"]
        K["knowledge_scanner.py: Parse .ttl (to_canonical_graph, Block owl:imports) & Runbooks/Prompts"]
        MRG["scanner.py: Merge Artifacts (OBSERVED over DISCOVERED over DECLARED) & Link Bare-to-Scoped Tools"]
        Y --> MRG
        M --> MRG
        A --> MRG
        K --> MRG
    end

    subgraph ANA_LOW["Impact Analysis Engine (packages/analysis)"]
        DET["change_detector.py: Compare Base vs Candidate Versions & Edge Signatures"]
        DIFF["mcp_diff.py: Classify MCP Schema Diffs (BREAKING, SECURITY_RELEVANT, POTENTIALLY_BREAKING, BACKWARD_COMPATIBLE, METADATA_ONLY)"]
        CTE["impact_analyzer.py: SQLite/SQL WITH RECURSIVE Closure + Cycle Path Guard"]
        COV["Check Sibling Unchanged MCP Tools & Direct/Transitive Coverage Gaps"]
        DET --> DIFF --> CTE --> COV
    end

    subgraph EVAL_LOW["Selective Execution & Attribution (packages/evaluation + interfaces)"]
        PLN["planner.py: Build TestExecutionPlan (Dedup NodeIDs or FULL_SUITE_FALLBACK)"]
        SUB["runner.py: Validate Targets (Block .. / Drives) + Strip Secret Env + Run Pytest Subprocess"]
        XML["runner.py: Parse JUnit XML (up to 10 MiB, Block DTD/ENTITY, Redact Before Truncate)"]
        ATT["attribution.py: FailureAttributor (First-Line primary_msg + Fallback Guard + Sorted Causes)"]
        RPT["reporting.py: Render HTML (Jinja2 autoescape=True, CSP script-src 'none') / MD / JSON"]
        PLN --> SUB --> XML --> ATT --> RPT
    end

    MRG --> DET
    COV --> PLN
```

### 4.4 Registry Relational Data Model (`packages/core/src/impactmap/core/storage.py`)

```mermaid
erDiagram
    projects ||--o{ repositories : "owns"
    projects ||--o{ snapshots : "tracks"
    projects ||--o{ artifacts : "catalogs"
    repositories ||--o{ snapshots : "scanned_at"
    snapshots ||--o{ artifact_versions : "captures"
    artifacts ||--o{ artifact_versions : "versioned_by"
    snapshots ||--o{ dependency_edges : "freezes"
    artifact_versions ||--o{ dependency_edges : "source_or_target"
    snapshots ||--o{ impact_reports : "base_and_candidate"
    impact_reports ||--o{ evaluation_runs : "validates"
    snapshots ||--o{ evaluation_runs : "candidate_snapshot"
    evaluation_runs ||--o{ failure_records : "attributes"
```

## 5. Deployment Model

- **Local Developer CLI**: `uv` environment, optional local SQLite registry for quick `scan`/`impact` checks or Dockerized PostgreSQL for full parity.
- **Self-Hosted Docker Compose**: Services for `postgres` (with `pgvector` extension), `impactmap-api` (FastAPI), `dashboard` (Nginx/Vite static build in M5), and optional `acmecloud` MCP servers for sandboxed testing.
- **CI (GitHub Actions)**: Spins up ephemeral PostgreSQL service container, runs lint/typing/unit/contract/security suites, runs `impactmap impact` and `impactmap test --affected`, and posts structured PR report artifacts.

## 6. Failure Handling & Graceful Degradation

- **Unsupported Framework Construct / Dynamic Routing**: Record `DiscoveryWarning(code="DYNAMIC_ROUTING_UNRESOLVED")`, mark workflow coverage `PARTIAL`, and force `FULL_SUITE_FALLBACK` on changes touching that workflow.
- **MCP Server Unreachable During Scan**: Fall back to cached snapshot + declarative manifest, mark MCP contract status `UNVERIFIED`, and block release gates configured for strict contract verification.
- **Corrupted or Missing Evaluation Fixture**: Emit `DATASET_FAILURE` (or `EVALUATOR_FAILURE` on harness exception) rather than misattributing to the agent.
- **Ambiguous Multi-Fault Trace**: Emit `UNDETERMINED` with all candidate evidence pointers rather than guessing.
