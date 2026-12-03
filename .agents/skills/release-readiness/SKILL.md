---
name: release-readiness
description: >-
  Use this skill before completing a milestone, merging a major feature, or
  declaring a release candidate ready.
---

# Release Readiness Verification Checklist

## Steps

1. **Clean Installation & Dependency Reproducibility**:
   - Verify `uv sync --locked --frozen` succeeds in a clean virtual environment using committed `uv.lock`.
   - Confirm `pyproject.toml` extras (`postgres`, `api`, `langgraph`, `langchain`, `mcp`, `ontology`, `otel`, `dev`) and `acmecloud-ops-agent` resolve without conflicts.

2. **Code Quality and Static Checks**:
   - Run `uv run ruff check .` and `uv run ruff format --check .`.
   - Run `uv run mypy packages reference_app`.
   - Confirm zero non-ASCII characters in Python source or terminal output paths.

3. **Database Migration Validation**:
   - Verify `alembic upgrade head` (and clean rollback `alembic downgrade -1` / re-upgrade where applicable) against an isolated PostgreSQL instance.

4. **Full Relevant Test Suites**:
   - Run `uv run pytest tests/unit tests/contract tests/security`.
   - Run `uv run pytest tests/integration` against isolated PostgreSQL/MCP test services.
   - Run `uv run pytest tests/regression` when dependency analysis, attribution, or benchmark logic changed, comparing selective vs. full-suite runs.

5. **Packaging, Container & Health-Check Verification**:
   - Verify wheel/sdist build (`uv build`) without errors.
   - Validate `docker compose config`, non-root container builds, `/health` endpoints, and end-to-end smoke checks.
   - Verify `.github/workflows/` permissions are least-privilege, actions are SHA-pinned, and CI passes cleanly without paid API keys.

6. **Independent Code & Security Validation**:
   - Obtain `code-reviewer` sign-off (zero unresolved `P0`/`P1` findings).
   - Invoke `security-reviewer` on the milestone/release diff and resolve or document all findings.

7. **Operational Documentation & Rollback Readiness**:
   - Verify `README.md`, `docs/architecture/`, ADRs, `docs/implementation/DEVELOPMENT_GUIDE.md`, and `docs/implementation/IMPLEMENTATION_LEDGER.md` match implemented behavior.
   - Document database migration rollback steps, release tag/revert procedure, and environment variable changes.
