# Impact Map - Data Model Specification

## 1. Design Principles

- **Strict Separation from LangGraph State**: This schema models *cross-artifact dependencies, snapshots, changes, evaluations, and failure evidence*. Customer LangGraph `AgentState` and checkpoints live in the customer/reference application database.
- **Hash-First Metadata Storage**: Impact Map core stores SHA-256 content hashes, canonical schema fingerprints, source locations, `archetype` / `KnowledgePlacementRecord` metadata, and dependency edges -- NEVER bulk-copying proprietary RAG documents or customer source files into the registry database.
- **Immutable Snapshots + Content Addressing**: Artifacts and edges are recorded per immutable `Snapshot` keyed by repository, commit/label, and timestamp. Unchanged artifact versions may be linked or deterministically cloned per `snapshot_id` without mutating historical snapshots.
- **Explicit Provenance & Certainty**: Every artifact version and dependency edge records `provenance` (`DECLARED`, `DISCOVERED`, `OBSERVED`), `certainty` (`CERTAIN`, `UNCERTAIN`), `coverage_status` (`COMPLETE`, `PARTIAL`, `UNVERIFIED`), and supporting `evidence`.
- **PostgreSQL Canonical Schema (with SQLite Parity)**: Uses SQLAlchemy dialect-portable types (`Uuid`, `JSON` / PostgreSQL `JSONB`, `DateTime(timezone=True)`, `String` enums) and `WITH RECURSIVE` CTEs with delimited-string cycle paths (`',' || id || ','`) so identical traversal logic runs on PostgreSQL and SQLite 3.35+.

## 2. Core Entities

### 2.1 `Project` and `Repository`
- `projects`: `id (UUID PK)`, `slug (unique)`, `name`, `description`, `created_at`
- `repositories`: `id (UUID PK)`, `project_id (FK -> projects.id)`, `name`, `root_path_or_url`, `default_branch`, `created_at`

### 2.2 `Snapshot`
Represents a point-in-time capture of a repository/environment state.
- `snapshots`:
  - `id (UUID PK)`
  - `project_id (FK)`
  - `repository_id (FK)`
  - `commit_sha (VARCHAR(64), nullable)`
  - `ref_name (VARCHAR(255), nullable)`
  - `environment (VARCHAR(64), default='local')`
  - `coverage_status (ENUM: COMPLETE, PARTIAL, UNVERIFIED)`
  - `discovery_warnings (JSON)`
  - `metadata (JSON)` -- python version, adapter versions
  - `created_at (TIMESTAMPTZ)`

### 2.3 `Artifact` & `ArtifactVersion`
Canonical identity (`artifact_key`, e.g., `workflow:acmecloud.incident_triage` or `mcp_tool:incident_mcp/update_incident`) stays stable across versions.

**Artifact Types (`ArtifactType` enum):**
- `PROJECT`
- `REPOSITORY`
- `WORKFLOW`
- `WORKFLOW_NODE`
- `MCP_SERVER`
- `MCP_TOOL`
- `TOOL_SCHEMA`
- `PROMPT`
- `RAG_SOURCE`
- `DOCUMENT`
- `EMBEDDING_CONFIG`
- `ONTOLOGY`
- `SHACL_SHAPE`
- `POLICY`
- `EVALUATION_CASE`
- `RUNTIME_EXECUTION`

**Tables:**
- `artifacts`:
  - `id (UUID PK)`
  - `project_id (FK)`
  - `artifact_key (VARCHAR(512), unique per project)`
  - `artifact_type (ENUM)`
  - `display_name (VARCHAR(255))`
  - `created_at (TIMESTAMPTZ)`
- `artifact_versions`:
  - `id (UUID PK)`
  - `artifact_id (FK -> artifacts.id)`
  - `snapshot_id (FK -> snapshots.id)`
  - `version_label (VARCHAR(128))`
  - `content_hash (VARCHAR(64))` -- SHA-256 of canonicalized payload/AST/schema
  - `source_path (VARCHAR(1024), nullable)`
  - `source_line_start (INT, nullable)`
  - `source_line_end (INT, nullable)`
  - `provenance (ENUM: DECLARED, DISCOVERED, OBSERVED)`
  - `certainty (ENUM: CERTAIN, UNCERTAIN)`
  - `coverage_status (ENUM: COMPLETE, PARTIAL, UNVERIFIED)`
  - `discovery_warnings (JSON)` -- per-artifact/workflow partial discovery warnings
  - `evidence (JSON)` -- AST location, manifest reference, or span ID (redacted)
  - `environment (VARCHAR(64))`
  - `structured_payload (JSON)` -- normalized schema, AST signature, chunk config (redacted of secrets/raw prompts)
  - `created_at (TIMESTAMPTZ)`
  - Indexes: `(snapshot_id, artifact_id)`, `(content_hash)`

### 2.4 `DependencyEdge`
Directed relationship stored per immutable `snapshot_id`.

**Relationship Types & Traversal Direction (`RelationshipType` enum):**
1. **Structural Dependency Edges** (`source` depends on `target`; impact propagates **reverse: `target -> source`**):
   - `HAS_NODE` (`Workflow -> WorkflowNode`)
   - `CALLS` (`WorkflowNode -> MCPTool`)
   - `RETRIEVES_FROM` (`WorkflowNode -> RAGSource`, `RAGSource -> Document`, `RAGSource -> EmbeddingConfig`)
   - `USES_PROMPT` (`WorkflowNode -> Prompt`)
   - `USES_ONTOLOGY` (`WorkflowNode -> Ontology`, `Ontology -> SHACLShape`, `WorkflowNode -> Policy`)
2. **Containment / Exposure Edges** (`source` exposes/contains `target`; when an `MCPServer` or `MCPTool` changes, impact propagates **forward** to exposed tools/schemas and **reverse** from tools to calling nodes):
   - `CONTAINS` (`Project -> Repository`, `Repository -> Artifact`, `MCPServer -> MCPTool`)
   - `EXPOSES` (`MCPServer -> MCPTool`, `MCPTool -> ToolSchema`)
3. **Evaluation Coverage & Runtime Observation Edges** (queried in Phase 2 after structural impact closure):
   - `COVERED_BY` (`Workflow | WorkflowNode | MCPTool | Prompt | RAGSource | Ontology | Policy -> EvaluationCase`): given any impacted artifact version (`source`), `EvaluationPlanner` walks **forward (`source -> target`)** to select `EvaluationCase`s.
   - `OBSERVED_IN` (`ArtifactVersion -> RuntimeExecution`): links artifacts observed during runtime executions.

**Table `dependency_edges`:**
- `id (UUID PK)`
- `snapshot_id (FK -> snapshots.id)`
- `source_artifact_version_id (FK -> artifact_versions.id)`
- `relationship_type (ENUM)`
- `target_artifact_version_id (FK -> artifact_versions.id)`
- `provenance (ENUM: DECLARED, DISCOVERED, OBSERVED)`
- `certainty (ENUM: CERTAIN, UNCERTAIN)`
- `evidence (JSON)` -- AST file/line, `impactmap.yaml` ref, OTel `trace_id`/`span_id` (redacted)
- `created_at (TIMESTAMPTZ)`
- **Uniqueness & Provenance Merge Rule**: Unique key `(snapshot_id, source_artifact_version_id, relationship_type, target_artifact_version_id, provenance)` allows preserving independent evidence per provenance tier; impact traversal deduplicates by `(source, relationship_type, target)` preferring `OBSERVED` / `DISCOVERED` (`CERTAIN`) over `DECLARED` (`UNCERTAIN`) when summarizing certainty.
- Indexes: `(snapshot_id, target_artifact_version_id)`, `(snapshot_id, source_artifact_version_id)`, `(relationship_type)`

### 2.5 `ChangeEvent` & `ImpactReport`
- `change_events`:
  - `id (UUID PK)`
  - `base_snapshot_id (FK)`
  - `candidate_snapshot_id (FK)`
  - `artifact_id (FK)`
  - `base_artifact_version_id (FK -> artifact_versions.id, nullable)`
  - `candidate_artifact_version_id (FK -> artifact_versions.id, nullable)`
  - `change_kind (ENUM: ADDED, REMOVED, MODIFIED, RENAMED, EDGE_MODIFIED)`
  - `compatibility_class (ENUM: BREAKING, POTENTIALLY_BREAKING, BACKWARD_COMPATIBLE, METADATA_ONLY, SECURITY_RELEVANT, STRUCTURAL, CONTENT_ONLY)`
  - `summary (TEXT)`
  - `diff_details (JSON)` -- typed field-level deltas, passed through central redactor
  - `created_at (TIMESTAMPTZ)`
- `impact_reports`:
  - `id (UUID PK)`
  - `base_snapshot_id (FK)`
  - `candidate_snapshot_id (FK)`
  - `impacted_items (JSON)` -- artifact ID, depth (`DIRECT`/`TRANSITIVE`), path, provenance chain
  - `fallback_triggered (BOOLEAN)`
  - `fallback_reason (TEXT, nullable)`
  - `selected_eval_case_ids (JSON)`
  - `selection_explanations (JSON)`
  - `created_at (TIMESTAMPTZ)`

### 2.6 `RuntimeExecution`, `EvaluationRun`, and `FailureRecord`
- `runtime_executions`:
  - `id (UUID PK)`
  - `snapshot_id (FK, nullable)`
  - `trace_id (VARCHAR(64), index)`
  - `workflow_artifact_key (VARCHAR(512))`
  - `status (ENUM: SUCCEEDED, FAILED, INTERRUPTED)`
  - `redacted_spans (JSON)` -- normalized OTel spans with default payload redaction
  - `duration_ms (FLOAT)`
  - `recorded_at (TIMESTAMPTZ)`
- `evaluation_runs`:
  - `id (UUID PK)`
  - `impact_report_id (FK, nullable)`
  - `snapshot_id (FK)`
  - `mode (ENUM: AFFECTED, FULL_SUITE, FULL_SUITE_FALLBACK)`
  - `seed (INT, nullable)`
  - `software_versions (JSON)`
  - `total_cases (INT)`, `passed_cases (INT)`, `failed_cases (INT)`, `skipped_cases (INT)`
  - `duration_ms (FLOAT)`
  - `gate_passed (BOOLEAN)`
  - `gate_policy (JSON)`
  - `started_at (TIMESTAMPTZ)`, `finished_at (TIMESTAMPTZ)`
- `failure_records`:
  - `id (UUID PK)`
  - `evaluation_run_id (FK)`
  - `eval_case_id (VARCHAR(255))`
  - `workflow_artifact_key (VARCHAR(512), nullable)`
  - `node_artifact_key (VARCHAR(512), nullable)`
  - `related_artifact_key (VARCHAR(512), nullable)`
  - `root_cause_category (ENUM: AGENT_LOGIC_FAILURE, MCP_CONTRACT_FAILURE, TOOL_RUNTIME_FAILURE, AUTHORIZATION_FAILURE, RETRIEVAL_FAILURE, KNOWLEDGE_CONFLICT, ONTOLOGY_FAILURE, PROMPT_REGRESSION, DATASET_FAILURE, EVALUATOR_FAILURE, UNDETERMINED)` -- primary root cause
  - `broad_category (ENUM: AGENT, TOOL, DATA, EVALUATOR, UNDETERMINED)`
  - `contributing_causes (JSON)` -- ordered list of simultaneous contributing causes `[{ root_cause_category, broad_category, evidence_refs, confidence }]` so compound failures are preserved without forcing single-label exclusivity
  - `attribution_status (ENUM: DETERMINISTIC, UNDETERMINED)`
  - `confidence (FLOAT)` -- rule-evidence completeness score (0.0 - 1.0)
  - `expected_behavior (JSON)` -- passed through central redactor
  - `actual_behavior (JSON)` -- passed through central redactor
  - `redacted_tool_io (JSON)` -- passed through central redactor
  - `evidence (JSON)` -- passed through central redactor (including traceback snippets)
  - `suggested_investigation (TEXT)` -- redacted deterministic guidance

## 3. Two-Phase Impact & Coverage Traversal (`WITH RECURSIVE` CTE)

1. **Phase 1 (Impacted Artifact Closure)**:
   - Seed with changed `artifact_version_id`s in `candidate_snapshot_id` (or matched in `base_snapshot_id` for deletions).
   - Expand down `EXPOSES` (`MCPTool -> ToolSchema` reverse, `MCPServer -> MCPTool` forward) and `CONTAINS` (`MCPServer -> MCPTool` forward) where server/schema containers changed.
   - Walk **reverse (`target -> source`)** along `HAS_NODE`, `CALLS`, `RETRIEVES_FROM`, `USES_PROMPT`, `USES_ONTOLOGY` using delimited cycle-guard path strings (`',' || CAST(id AS VARCHAR) || ','`) compatible with both PostgreSQL and SQLite.
   - Record `depth` (`1 = DIRECT`, `>1 = TRANSITIVE`) and edge provenance/certainty chain.
2. **Phase 2 (Coverage Selection)**:
   - From the set of all impacted `artifact_version_id`s, query **forward (`source -> target`)** along `COVERED_BY` edges to collect covering `EvaluationCase` IDs and human-readable selection explanations.
   - If any changed/impacted artifact has `coverage_status != COMPLETE` or unmapped global files were modified, trigger `FULL_SUITE_FALLBACK`.
