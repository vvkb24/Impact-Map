---
name: bug-investigation
description: >-
  Use this skill when diagnosing, reproducing, fixing, and regression-testing
  a bug or failing CI check without introducing unrelated edits.
---

# Bug Investigation Procedure

## Steps

1. **Reproduce Reliably**:
   - Capture exact command, environment, seed, and inputs using `docs/implementation/BUG_REPORT_TEMPLATE.md`.

2. **Collect Evidence**:
   - Inspect redacted logs, OpenTelemetry/JSON traces, database state, and `git diff` / recent commits.
   - Do not guess root cause before observing the failing state directly.

3. **Identify Root Cause**:
   - Trace the defect to the exact module, contract mismatch, state transition, or data issue.
   - Confirm whether the failure lies in application code, tool/MCP contract, knowledge/data, or test harness.

4. **Write a Minimal Failing Regression Test**:
   - Add a focused test under `tests/` (`fix/<scope>-<description>` branch) reproducing the exact bug and verify it fails before the fix.

5. **Apply Minimal Correction**:
   - Fix only the root cause without unrelated refactoring or formatting churn.

6. **Verify and Obtain Independent Review**:
   - Run the new regression test, affected suites, `ruff`, and `mypy`.
   - Request read-only `code-reviewer` audit of the diff and record exact verification output.
