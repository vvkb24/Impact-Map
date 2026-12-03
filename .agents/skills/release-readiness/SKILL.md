---
name: release-readiness
description: >-
  Use this skill before completing a milestone, merging a major feature, or
  declaring a release candidate ready.
---

# Release Readiness Verification Checklist

## Steps

1. **Code Quality and Static Checks**:
   - Run `uv run ruff check .` and `uv run ruff format --check .`.
   - Run `uv run mypy packages reference_app`.
   - Confirm zero non-ASCII characters in Python source or terminal output paths.

2. **Test Suite Verification**:
   - Run unit tests: `uv run pytest tests/unit`.
   - Run contract tests: `uv run pytest tests/contract`.
   - Run security tests: `uv run pytest tests/security`.
   - Run integration tests against isolated PostgreSQL/MCP test services: `uv run pytest tests/integration`.
   - Run regression benchmarks if dependencies/analyzers changed, comparing selective vs. full suite.

3. **Documentation and Traceability Sync**:
   - Verify `docs/architecture/` and ADRs reflect any structural or contract changes.
   - Update `docs/implementation/IMPLEMENTATION_LEDGER.md`.

4. **Container and CI Validation**:
   - Validate `docker compose config` and container health checks using non-root users.
   - Verify `.github/workflows/` permissions are least-privilege and CI passes cleanly without proprietary API keys.

5. **Independent Security Review**:
   - Invoke `security-reviewer` on the diff or milestone scope and resolve or document all findings before release.
