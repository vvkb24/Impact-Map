# Impact Map - Workflow Archetypes and Interaction Maps

## 1. Purpose

Impact Map records structural **workflow archetypes** and **node-to-tool/knowledge interaction maps** alongside raw graph topology. This enables:
1. Onboarding and architectural documentation synchronized with actual versioned code (not stale wiki diagrams).
2. Cross-workflow blast-radius grouping when shared MCP tools, ontologies, or policies change.
3. Consistent validation planning based on workflow pattern risk (e.g., write-capable approval workflows vs. read-only diagnostic workflows).

## 2. Archetype Catalog (Initial Reference Set)

| Archetype ID | Pattern Description | Typical Stages | Mandatory Guardrails |
|---|---|---|---|
| `diagnose_and_escalate` | Classifies incident/ticket, retrieves procedures, resolves ownership, recommends action, gates mutations | Intake -> Classify -> Retrieve -> Ownership -> Policy Check -> Human Approval -> Execute -> Record | Human `interrupt()` + signed approval receipt before any MCP write |
| `ownership_routing` | Resolves service dependencies, team ownership, and on-call escalation path without mutating external systems | Intake -> Ontology SPARQL -> Registry MCP Read -> Escalation Policy -> Route Output | Read-only MCP tools; SHACL-validated ownership graph |
| `policy_compliance_audit` | Evaluates proposed operational actions or config snapshots against deterministic policies and ontology constraints | Load Subject -> Ontology/SHACL Check -> Deterministic Policy Matrix -> Audit Report | Closed-world deny-by-default evaluation; structured audit trail |
| `rag_qa_assistant` | Retrieves unstructured operational documentation and synthesizes grounded responses | Query Rewrite -> Vector/Hybrid Retrieve -> Grounded Synthesis -> Citation Check | Grounded citation validation; prompt injection isolation |

## 3. Interaction Map Schema

Every `WorkflowArtifactSpec` in the registry may declare or statically extract:
- `archetype: str | None` (one of the catalog IDs above or a custom team archetype)
- `task_map: list[WorkflowNodeInteraction]`:
  - `node_key: str`
  - `step_purpose: str | None`
  - `calls_mcp_tools: list[str]`
  - `reads_rag_sources: list[str]`
  - `queries_ontologies: list[str]`
  - `evaluates_policies: list[str]`
  - `requires_human_approval: bool`
  - `can_mutate_state: bool`

The `Dependency Explorer` UI and `impactmap scan` output render this interaction map directly from versioned `ArtifactVersion` + `DependencyEdge` records.
