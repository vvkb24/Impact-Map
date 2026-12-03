---
name: test-driven-development
description: >-
  Use this skill when designing test matrices, writing tests before or alongside
  implementation, or auditing test coverage and assertions.
---

# Test-Driven Development Procedure

## Steps

1. **Define Expected Behavior from Contracts**:
   - Derive expectations from `docs/architecture/` contracts and task acceptance criteria, not internal implementation details.

2. **Build a Complete Test Matrix**:
   - **Normal operation**: valid inputs, expected state transitions, expected outputs.
   - **Invalid inputs**: malformed schemas (`extra="forbid"`), missing required fields, wrong types.
   - **Boundary conditions**: empty lists, max sizes, zero/max retries, timeouts, cycle depth.
   - **Failure and recovery paths**: server down, auth denied, interrupted workflow resume, `UNDETERMINED` / `FULL_SUITE_FALLBACK`.

3. **Verify Tests Fail for the Intended Reason**:
   - When writing tests ahead of implementation, run them first and confirm they fail for the missing/broken behavior (not import typos or fixture bugs).

4. **Enforce Meaningful, Implementation-Independent Assertions**:
   - Assert observable contract behavior, persisted state, emitted trace/error structures, and side-effect invariants.
   - Avoid brittle assertions tied to private helper call counts or internal variable names.
   - Never weaken, skip, or delete failing assertions to force a green run; preserve all existing regression tests.

5. **Run Offline Deterministically**:
   - Ensure unit, contract, security, and default integration tests pass without paid LLM API keys (`deterministic_stub` + fixed seeds).
