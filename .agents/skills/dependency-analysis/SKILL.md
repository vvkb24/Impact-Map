---
name: dependency-analysis
description: >-
  Use this skill when adding dependency edge types, provenance rules,
  change classifiers, or reverse-impact traversal logic in packages/analysis.
---

# Dependency Analysis Procedure

## Steps

1. **Validate Edge and Provenance Semantics**:
   - Confirm the relationship type belongs in `DATA_MODEL.md` (`CONTAINS`, `HAS_NODE`, `CALLS`, `EXPOSES`, `RETRIEVES_FROM`, `USES_PROMPT`, `USES_ONTOLOGY`, `COVERED_BY`, `OBSERVED_IN`).
   - Attach exact provenance (`DECLARED`, `DISCOVERED`, or `OBSERVED`), confidence/certainty metadata, source location, and evidence payload.

2. **Keep Dependency Graph Distinct from Execution Graph**:
   - Store cross-artifact relationships in Impact Map's versioned registry (`PostgreSQL` recursive CTEs; SQLite parity for unit tests), separate from LangGraph workflow topology.

3. **Implement Typed Change Classification**:
   - Distinguish structural/contract changes from benign metadata or formatting edits.
   - For MCP contracts, classify into `BREAKING`, `POTENTIALLY_BREAKING`, `BACKWARD_COMPATIBLE`, `METADATA_ONLY`, or `SECURITY_RELEVANT`.

4. **Implement Explainable Reverse Traversal**:
   - Traverse reverse edges from changed artifacts to affected nodes, workflows, MCP clients, knowledge consumers, and evaluation cases.
   - Label each impacted item as `DIRECT` or `TRANSITIVE` with the exact dependency path and provenance chain.

5. **Enforce Conservative Fallback**:
   - When unmapped shared configs, global dependencies, or `PARTIAL` / `UNVERIFIED` coverage regions are touched, trigger `FULL_SUITE_FALLBACK` with an explicit reason rather than silently skipping tests.
   - Validate precision, recall, and false-negative rate against `benchmark/mutations/`.
