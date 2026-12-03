---
trigger: model_decision
description: Apply when writing, organizing, or running unit, integration, contract, regression, or benchmark evaluation tests.
---

# Testing and Evaluation Rules

1. **Test Taxonomy**:
   - `tests/unit/`: fast, isolated, zero network/DB/LLM credentials required.
   - `tests/contract/`: MCP schema, FastAPI contract, and adapter normalization contracts.
   - `tests/integration/`: PostgreSQL/pgvector, MCP stdio/HTTP servers, and LangGraph checkpoint/interrupt flows using deterministic LLM stubs.
   - `tests/regression/`: golden cases and controlled mutation benchmarks comparing selective vs. full-suite runs.
   - `tests/security/`: secret redaction, auth rejection, path-traversal, and untrusted-AST scan tests.
2. **Offline Determinism**:
   - Default CI and local tests MUST pass without external paid LLM API keys using `deterministic_stub` model/embedding providers and fixed seeds.
3. **Negative & Failure Injection Cases**:
   - Every integration and policy component requires explicit negative tests (invalid schema, auth denied, timeout, retry exhaustion, missing dependency, `UNDETERMINED` attribution).
4. **No Unverified Claims**:
   - Report exact commands executed, counts, scope, and any skipped/filtered conditions; never claim tests pass without running them after the final edit.
   - Do not invent arbitrary pass/fail thresholds without empirical or documented justification.
