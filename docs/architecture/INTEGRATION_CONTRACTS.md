# Impact Map - Integration Contracts

All framework adapters live under `packages/integrations/` and implement strict Pydantic v2 output contracts (`ConfigDict(extra="forbid")`) defined in `impactmap.core`. Adapters MUST NOT leak third-party framework classes into `core`, `analysis`, or `evaluation`.

## 1. Shared Core Discovery & Scanner Contracts

- `DiscoveryWarning`:
  - `code: str` (e.g., `DYNAMIC_ROUTING_UNRESOLVED`, `UNSUPPORTED_FRAMEWORK_VERSION`, `REMOTE_IMPORT_BLOCKED`)
  - `message: str`
  - `source_path: str | None`
  - `line: int | None`
  - `artifact_key: str | None`
- `ArtifactDiscoveryResult` (returned by all scanners):
  - `artifacts: list[DiscoveredArtifact]` (`artifact_key`, `artifact_type`, `display_name`, `content_hash`, `source_path`, `line_start`, `line_end`, `provenance`, `certainty`, `coverage_status` [`COMPLETE|PARTIAL|UNVERIFIED`], `structured_payload`, `evidence`)
  - `edges: list[DiscoveredEdge]` (`source_key`, `relationship_type`, `target_key`, `provenance`, `certainty`, `evidence`)
  - `warnings: list[DiscoveryWarning]`
- **Universal Untrusted File Guard** (enforced by ALL static scanners):
  - Resolve target path via `Path.resolve()` and reject symlinks or paths escaping `repo_root`.
  - Enforce per-file byte limit (default `1 MiB` for source/config files, configurable) and UTF-8 read with strict error handling.

## 2. LangGraph Adapter Contract

- **Target Library**: `langgraph>=1.2.0,<2` (verified `1.2.25` on 2026-12-03, `https://langchain-ai.github.io/langgraph/`).
- **Two Modes**:
  1. **Static Untrusted Scan (`scan_static(repo_path)`)**:
     - Uses Python `ast` only; NEVER imports or executes candidate repository code.
     - Detects `StateGraph(...)`, `.add_node(name, fn)`, `.add_edge(src, dst)`, `.add_conditional_edges(src, router, mapping)`.
     - Extracts static prompt/tool/retriever symbol references inside node functions; emits `DiscoveryWarning` and marks `coverage_status=PARTIAL` on dynamic factories or unresolved `Command(goto=...)` routing.
     - Provenance: `DISCOVERED`.
  2. **Sandboxed Runtime Introspection (`inspect_compiled(graph, workflow_key)`)**:
     - Runs only inside isolated test/sandbox containers (`--network=none`, non-root).
     - Calls public `compiled_graph.get_graph()` to extract `nodes` and `edges` (including conditional edges).
- **Normalized Output**: `WorkflowArtifactSpec`:
  - `workflow_key: str`, `display_name: str`, `archetype: str | None`, `state_schema_name: str | None`, `nodes: list[WorkflowNodeSpec]` (`node_key`, `callable_name`, `step_purpose`, `requires_human_approval`, `can_mutate_state`, `tool_refs`, `prompt_refs`, `retriever_refs`, `ontology_refs`, `policy_refs`), `edges: list[WorkflowControlEdge]` (`source`, `target`, `conditional`), `coverage_status: Literal["COMPLETE", "PARTIAL", "UNVERIFIED"]`, `warnings: list[DiscoveryWarning]`.

## 3. LangChain Adapter Contract

- **Target Library**: `langchain-core>=1.8.0,<2` (verified `1.8.5` on 2026-12-03, `https://python.langchain.com/api_reference/core/`).
- **Capabilities**:
  - Static AST extraction of `@tool` decorators, `StructuredTool`, `BaseRetriever` subclasses, and `ChatPromptTemplate` / prompt constants (`DISCOVERED`).
  - Runtime callback handler (`ImpactMapCallbackHandler`, inheriting public `BaseCallbackHandler`) emitting redacted `NormalizedTraceSpan` records (`OBSERVED`).
- **Isolation**: `langchain_core` imported behind an optional dependency guard.

## 4. Knowledge, Prompt, and RAG Scanners (Untrusted-Safe Static)

- `OntologyScanner`: parses `.ttl` / `.owl` / `.rdf` / `.shacl.ttl` files via `rdflib` with **remote HTTP/network URI resolution disabled** (local file graph parsing only; blocks external `owl:imports`). Produces `ONTOLOGY` and `SHACL_SHAPE` artifacts with canonical triple-set SHA-256 hash.
- `PromptScanner`: parses `.md`, `.txt`, `.yaml`, or static Python prompt constants (`ast.Constant`) via `yaml.safe_load` / safe text hashing; never evaluates template expressions (`eval`/`jinja2` execution forbidden during scan).
- `RAGConfigScanner`: parses `.yaml` / `.json` / `.toml` retrieval config files (`chunk_size`, `chunk_overlap`, `chunking_strategy`, `embedding_model`, `top_k`) producing `RAG_SOURCE` and `EMBEDDING_CONFIG` artifacts (plus optional `KnowledgePlacementRecord` metadata). Enforces `trust_remote_code=False` when embedding configs are validated.
- `KnowledgeSourceAdapter` Protocol (Customer Neutrality): allows pluggable metadata inspection for Chroma, `pgvector`, Milvus, Pinecone, or filesystem runbooks via hashes and source pointers without migrating customer data into Impact Map core (`ADR-009`).

## 5. MCP Adapter & Reference Server Contract

- **Target Library**: Official `mcp>=2.3.0,<3` (verified `2.3.0` on 2026-12-03, `https://modelcontextprotocol.io/`).
- **Schema Normalization**: Normalizes both `mcp` v2 `MCPServer` `snake_case` attributes (`input_schema`, `output_schema`) and JSON-RPC wire `camelCase` (`inputSchema`, `outputSchema`) into `NormalizedToolContract`:
  - `server_key: str`, `tool_name: str`, `description: str`, `input_schema: dict[str, Any]`, `output_schema: dict[str, Any] | None`, `annotations: dict[str, bool]`, `schema_fingerprint: str` (canonical sorted-JSON SHA-256).
- **Untrusted Scan Safety**:
  - `impactmap scan` NEVER executes repo-declared `stdio` commands (`command`/`args`) or sends bearer tokens to repo-declared URLs. Live MCP introspection (`list_tools`) connects ONLY to explicitly trusted local/CI config endpoints allowlisted by the operator.
  - Discovery NEVER invokes mutating tools.
- **Timeouts, Bounded Retries, and Idempotency**:
  - Client calls enforce `connect_timeout_s <= 5.0` and `read_timeout_s <= 15.0`.
  - Bounded retries (`max_retries <= 2` with jittered exponential backoff) permitted **only for read-only / idempotent operations** (`readOnlyHint=True` or `idempotentHint=True` with `idempotency_key`). Non-idempotent writes MUST NOT auto-retry on unknown failure.
  - Reference `incident_mcp` write tools (`create_incident`, `update_incident`) enforce `idempotency_key` + canonical request-args SHA-256 matching (rejecting key reuse with mismatched arguments), per-server bearer/JWT authentication, and verification of a signed authorization + human-approval receipt.
- **Compatibility Diff Classes**: `BREAKING`, `POTENTIALLY_BREAKING`, `BACKWARD_COMPATIBLE`, `METADATA_ONLY`, `SECURITY_RELEVANT`.

## 6. OpenTelemetry Normalization Contract

- **Target Libraries**: `opentelemetry-api>=1.45,<2`, `opentelemetry-sdk>=1.45,<2`, `opentelemetry-semantic-conventions>=0.66b0`.
- **`NormalizedTraceSpan`**: `trace_id: str`, `span_id: str`, `parent_span_id: str | None`, `operation_name: str`, `artifact_key: str | None`, `status_code: Literal["OK", "ERROR", "UNSET"]`, `duration_ms: float`, `attributes: dict[str, str | int | float | bool]` (redacted), `provenance: Literal["OBSERVED"] = "OBSERVED"`.
- **Observability Interoperability**: Standard OTLP span ingestion/export maintains compatibility with Arize Phoenix, Langfuse, or any OTLP collector without duplicating general tracing infrastructure (`ADR-009`).
- **Default Redaction**: Strips `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, `x-api-key`, `x-auth-token`, `password`, `secret`, `token`, prompt/completion bodies, raw tool IO, and regex matches for `Bearer ...` and DSN credentials (`://user:pass@`). Disabling payload redaction (`IMPACTMAP_REDACT_PAYLOADS=false`) is **rejected outside `IMPACTMAP_ENV=local`**.

## 7. Git Integration Contract

- **Mechanism**: Subprocess calls to `git` with `shell=False`, explicit `-c core.hooksPath=/dev/null`, `--no-ext-diff`, explicit timeout, and `Path.resolve()` containment checks.
- **`GitDiffResult`**: `base_ref: str`, `candidate_ref: str`, `base_sha: str`, `candidate_sha: str`, `changed_files: list[ChangedFile]` (`path: str`, `change_type: Literal["A", "M", "D", "R"]`, `previous_path: str | None`).

## 8. Explicit Declaration Contract (`impactmap.yaml`)

Parsed strictly with `yaml.safe_load()` and Pydantic `ConfigDict(extra="forbid")`:
- `schema_version: Literal[1]`
- `project: { slug: str, name: str }`
- `discovery: { langgraph: bool, langchain: bool, mcp: bool, rag: bool, ontology: bool }`
- `evaluation: { directory: str, test_command: str | None }`
- `tracking: { git_history: bool, runtime_traces: bool }`
- `workflows: list[{ workflow_key: str, archetype: str | None, source_path: str, nodes: list[{ node_key: str, calls_mcp: list[str], retrieves_from: list[str], uses_prompts: list[str], uses_ontologies: list[str], uses_policies: list[str] }] }]`
- `knowledge_placements: list[{ artifact_key: str, fact_domain: str, placement_tier: Literal["ONTOLOGY", "RAG", "POLICY", "PROMPT"], rationale: str, owner: str }]`
- `mcp_servers: list[{ server_key: str, schema_snapshot_path: str | None }]` (never executable shell commands)
- `evaluation_coverage: list[{ eval_case_id: str, pytest_nodeid: str, covers_artifacts: list[str] }]`

## 9. Test Runner & Reporting Interface Contract

- **Runner**: `pytest>=9.2,<10` invoked via isolated subprocess (`--junitxml` / structured JSON report) with `IMPACTMAP_SEED` and `ACMECLOUD_LLM_PROVIDER=deterministic_stub`.
- **`TestExecutionResult`**: `run_id: str`, `mode: Literal["AFFECTED", "FULL_SUITE", "FULL_SUITE_FALLBACK"]`, `cases: list[CaseResult]` (`eval_case_id`, `pytest_nodeid`, `outcome: Literal["PASSED", "FAILED", "ERROR", "SKIPPED"]`, `duration_ms`, `redacted_error_summary: str | None`, `trace_id: str | None`), `duration_ms: float`.
- **Report Formats (`impactmap report --format markdown|html|json`)**:
  - `GitHubPRReport` (Markdown/JSON): summarizes changed artifacts, affected vs. unaffected workflows, selected tests + fallback status, pass/fail counts, deterministic failure attribution (`root_cause`, `contributing_causes`, `affected_node`, `evidence`, `suggested_investigation`), and release gate verdict (`PASSED` / `BLOCKED`).
  - Static HTML reports render with Jinja2 `autoescape=True` and strict CSP (`script-src 'none'`).

## 10. FastAPI & 4-Screen Dashboard Contract (Fail-Closed Auth & Limits)

- **Authentication & Network Exposure**:
  - `GET /health` is unauthenticated and returns only `{ "status": "ok", "db": "ok" | "degraded" }`.
  - All `/api/v1/*` endpoints require `Authorization: Bearer <token>` (or configured OIDC middleware) by default whenever `IMPACTMAP_ENV != "local"` OR host bind is non-loopback (`!= 127.0.0.1`); `/docs` and `/openapi.json` are disabled when `IMPACTMAP_ENV == "production"`.
  - Explicit CORS allowlist (`IMPACTMAP_CORS_ORIGINS`); request body size cap (default `1 MiB`) and rate-limit middleware hook on `POST` endpoints.
- **Versioned Endpoints (`packages/interfaces/api/`) Mapped to 4 Dashboard Views**:
  - `GET /health` -> `HealthResponse`
  - `GET /api/v1/projects` -> `list[ProjectSummary]`
  - `GET /api/v1/projects/{project_id}/overview` -> `ProjectOverviewResponse` (**Screen 1: Project Overview** -- workflow/tool/eval/knowledge counts + recent change impacts)
  - `GET /api/v1/projects/{project_id}/snapshots` -> `list[SnapshotSummary]`
  - `GET /api/v1/snapshots/{snapshot_id}/graph` -> `DependencyGraphResponse` (**Screen 2: Dependency Explorer** -- nodes, edges, archetypes, provenance, certainty)
  - `GET /api/v1/artifacts/{artifact_id}` -> `ArtifactDetailResponse` (schema, version history, dependent nodes, covering tests, knowledge placement)
  - `POST /api/v1/impact/analyze` -> `AnalyzeImpactRequest` -> `ImpactReportResponse` (**Screen 3: PR Impact Analysis**)
  - `POST /api/v1/evaluations/run` -> `TriggerEvaluationRequest` -> `EvaluationRunSummary`
  - `GET /api/v1/evaluations`, `GET /api/v1/evaluations/{run_id}`, `GET /api/v1/evaluations/trends` -> (**Screen 4: Evaluation & Regression History**)
  - `GET /api/v1/reports/{run_id}` -> HTML/Markdown/JSON report (strict UUID validation on `run_id`, zero path traversal).
