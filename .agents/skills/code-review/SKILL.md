---
name: code-review
description: >-
  Use this skill when performing an independent, strictly read-only code review
  of a branch, diff, or milestone implementation.
---

# Code Review Procedure

## Review Checklist

1. **Correctness & Edge Cases**: logic errors, boundary conditions, null/empty handling, off-by-one or graph-cycle risks.
2. **Architecture & Boundaries**: one-way layer imports inside `packages/`, zero imports from `reference_app/` inside `packages/`, dependency-graph vs. LangGraph separation.
3. **Security**: untrusted-input isolation (no `import`/`eval`/`yaml.load` on candidate code), auth/approval enforcement, default redaction, XSS/CSP escaping, no hardcoded secrets.
4. **Concurrency & State Management**: checkpoint/resume idempotency, DB transaction scope, bounded retries on reads only, timeouts.
5. **Error Handling & Logging**: typed domain exceptions, no silent `except Exception: pass`, correlation IDs, ASCII-only output.
6. **Data Integrity**: schema validation (`extra="forbid"`), provenance & certainty preserved, no invented dependency edges.
7. **Testing Quality**: positive/negative/boundary coverage, genuine integration vs. mock-only gaps, no weakened assertions.
8. **Documentation & Backward Compatibility**: `docs/` contracts, ADRs, `IMPLEMENTATION_LEDGER.md`, and public schema compatibility match code.

## Output Rules

- Report structured findings (`Finding ID`, `Severity: P0|P1|P2|P3`, `File and Line`, `Description`, `Evidence`, `Impact`, `Suggested Correction`, `Verification Method`).
- Distinguish **confirmed defects** from **recommendations**.
- Treat `P0` and `P1` findings as merge blockers; never edit files during review.
