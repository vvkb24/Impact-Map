# ADR-006: Conservative Test Selection with Mandatory Full-Suite Fallback

Date: 2026-12-03
Status: Accepted

## Context
Selective regression testing (`impactmap test --affected`) saves CI time only if it does not silently skip tests impacted through unmapped shared configurations, dynamic Python dispatch, or incomplete dependency graphs.

## Options Considered
1. **Aggressive selective execution (run only directly matched graph dependents)**
2. **Conservative selective execution with explicit `FULL_SUITE_FALLBACK`**

## Decision
`EvaluationPlanner` narrows pytest targets ONLY when all changed artifacts are mapped with `COMPLETE` coverage and no shared global infrastructure (e.g., `pyproject.toml`, shared settings, `conftest.py`, base schemas) or `PARTIAL`/`UNVERIFIED` boundaries are touched. Otherwise, it automatically triggers `FULL_SUITE_FALLBACK` and logs the exact reason.

## Consequences
- Prevents silent false negatives caused by incomplete dependency discovery.
- Ensures benchmark comparisons transparently measure both test reduction and safety fallback frequency.

## Reversal Conditions
Narrowing rules for specific global files may be refined only if proven safe against the held-out mutation benchmark with zero regression escapes.
