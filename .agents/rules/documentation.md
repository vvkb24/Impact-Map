---
trigger: model_decision
description: Apply when making architectural changes, adding dependencies, modifying public APIs, or recording benchmark experiments.
---

# Documentation and Decision Rules

1. **Architecture & ADRs**:
   - Any change to package boundaries, storage schema, dependency graph model, or infrastructure stack requires an ADR in `docs/architecture/decisions/` and an update to `docs/architecture/SYSTEM_ARCHITECTURE.md` or `DATA_MODEL.md`.
2. **Public Contracts**:
   - Update `docs/architecture/INTEGRATION_CONTRACTS.md` whenever adapter inputs/outputs, FastAPI endpoints, or CLI flags change.
3. **Evidence-Backed Benchmarks**:
   - All RAG, ontology, impact-analysis, and attribution metrics in docs MUST cite exact run scripts, dataset versions, random seeds, software versions, and raw output artifacts.
4. **Implementation Ledger**:
   - Update `docs/implementation/IMPLEMENTATION_LEDGER.md` at the end of every milestone or substantial PR so future sessions recover exact state without guessing.
