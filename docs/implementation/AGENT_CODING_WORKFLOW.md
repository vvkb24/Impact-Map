# Impact Map - End-to-End Agent Coding Workflow

## 1. Workflow Pipeline

Every bounded engineering task follows this sequential gate-driven lifecycle:

```text
TASK -> PLAN -> ARCHITECTURE REVIEW -> TEST DESIGN -> IMPLEMENTATION
  -> LOCAL VERIFICATION -> INDEPENDENT REVIEW -> SECURITY REVIEW (WHEN REQUIRED)
  -> CORRECTION -> INTEGRATION VALIDATION -> DOCUMENTATION -> HUMAN APPROVAL
```

## 2. Stage Responsibilities & Gate Criteria

| Stage | Primary Owner | Supporting / Reviewer | Gate / Exit Criteria |
|---|---|---|---|
| 1. `TASK` | Coordinator + Human | `python-platform-engineer` / domain owner | Completed `FEATURE_TASK_TEMPLATE.md` or `BUG_REPORT_TEMPLATE.md` on a dedicated branch |
| 2. `PLAN` | Coordinator | Single Implementation Owner | Interfaces, affected packages, file ownership table, and out-of-scope boundaries locked |
| 3. `ARCHITECTURE REVIEW` | `system-architect` | Coordinator | Approved when touching package boundaries, schemas, ADRs, or dependencies |
| 4. `TEST DESIGN` | `test-engineer` | Implementation Owner | Test matrix + failing contract/unit tests created in `tests/` (never editing `src/`) |
| 5. `IMPLEMENTATION` | Single Implementation Owner | `system-architect` (consult) | Incremental, ASCII-clean, typed code within assigned file paths only |
| 6. `LOCAL VERIFICATION` | Implementation Owner | `test-engineer` | `ruff check`, `ruff format --check`, `mypy`, and targeted `pytest` pass offline |
| 7. `INDEPENDENT REVIEW` | `code-reviewer` (read-only) | Coordinator | Structured findings (`P0`-`P3`); zero `P0`/`P1` findings |
| 8. `SECURITY REVIEW` | `security-reviewer` (read-only) | Coordinator | Mandatory for security-sensitive tasks; zero unresolved High/Medium blockers |
| 9. `CORRECTION` | Implementation Owner (code) / `test-engineer` (tests) | `code-reviewer` / `security-reviewer` | Minimal fix + re-run verification + reviewer confirmation |
| 10. `INTEGRATION VALIDATION` | `test-engineer` / `devops-ci-engineer` | Implementation Owner | Genuine integration checks (live MCP, Postgres, LangGraph, Docker, CI) pass |
| 11. `DOCUMENTATION` | Implementation Owner / Coordinator | `system-architect` | `docs/`, `IMPLEMENTATION_LEDGER.md`, and `IMPLEMENTATION_REPORT_TEMPLATE.md` updated |
| 12. `HUMAN APPROVAL` | Human Maintainer | Coordinator | Explicit human review and approval before merge to `main` |

## 3. File Ownership Boundaries

Never assign two agents to modify the same file concurrently. Prefer **one implementation owner per bounded feature**:

| Agent | Exclusive Write Scope | Must NOT Modify |
|---|---|---|
| `python-platform-engineer` | `packages/core/`, `packages/interfaces/`, Alembic migrations | `reference_app/`, `dashboard/`, `tests/` (except small unit smoke during local dev if `test-engineer` owns suite) |
| `framework-integration-engineer` | `packages/integrations/`, `reference_app/acmecloud_ops_agent/` | `packages/core/`, `packages/analysis/`, `packages/evaluation/` |
| `dependency-analysis-engineer` | `packages/analysis/` | `packages/core/`, `packages/integrations/`, `reference_app/` |
| `evaluation-benchmark-engineer` | `packages/evaluation/`, `benchmark/` | `packages/core/`, `packages/integrations/`, `reference_app/` |
| `frontend-engineer` | `dashboard/` | Any Python backend, `packages/`, `reference_app/` |
| `devops-ci-engineer` | `docker/`, `.github/workflows/`, `docker-compose.yml`, packaging/lockfiles | Application domain code |
| `test-engineer` | `tests/`, approved test fixtures, test docs | Production implementation files (`packages/`, `reference_app/*/src/`) |
| `system-architect` | `docs/architecture/`, `docs/architecture/decisions/` | Application or test implementation code |
| `code-reviewer` | **NONE (Read-Only)** | All files |
| `security-reviewer` | **NONE (Read-Only)** | All files |

## 4. Mandatory Review Triggers

### 4.1 When Architecture Approval (`system-architect`) Is Required
- Adding, removing, or changing package dependencies or `pyproject.toml` extras.
- Crossing boundaries between `packages/*` layers or between `packages/` and `reference_app/`.
- Modifying `DATA_MODEL.md` tables, edge types, provenance rules, or `INTEGRATION_CONTRACTS.md` API/adapter contracts.
- Introducing new external infrastructure or changing milestone sequencing.

### 4.2 When Security Review (`security-reviewer`) Is Required
- Touching MCP authentication, JWT/HMAC approval receipts, authorization policies, or `incident_mcp` write paths.
- Modifying static repository scanners, `GitAdapter`, `OntologyScanner`, `RAGConfigScanner`, or `impactmap.yaml` parsing.
- Modifying OpenTelemetry/failure-report redaction, HTML report escaping/CSP, or FastAPI auth/CORS/rate limits.
- Modifying Dockerfiles, `docker-compose.yml`, `.github/workflows/`, `.env.example`, or `.gitignore`.
- Before declaring any milestone complete (`release-readiness`).

## 5. Resolving `code-reviewer` Findings (`P0` / `P1` / `P2` / `P3`)

- **`P0` (Critical Blocker)** & **`P1` (High Blocker)**:
  - Block merge and milestone acceptance unconditionally.
  - Coordinator assigns remediation to the owning engineer (or `test-engineer` if test gap).
  - After fixing, re-run `ruff`, `mypy`, affected tests, and re-invoke `code-reviewer` on the updated diff to verify closure.
- **`P2` (Medium)**:
  - Fix in the current branch unless explicitly deferred with owner sign-off and tracked in `IMPLEMENTATION_LEDGER.md`.
- **`P3` (Low / Recommendation)**:
  - Address if trivial and inside task scope; otherwise log as follow-up without blocking merge.

## 6. Conditions Triggering Full-Suite Validation

Run the full relevant suite (`tests/unit`, `tests/contract`, `tests/security`, `tests/integration`, and `tests/regression` where applicable) whenever:
1. Shared core models, database schemas, Alembic migrations, `pyproject.toml`, or `uv.lock` change.
2. Impact analysis detects `PARTIAL` / `UNVERIFIED` coverage or unmapped shared config (`FULL_SUITE_FALLBACK`).
3. Preparing a milestone completion or release candidate (`release-readiness`).
4. Resolving a `P0`/`P1` security or cross-package defect.

## 7. Recording Test and Benchmark Evidence

- Every completed task must submit a filled `IMPLEMENTATION_REPORT_TEMPLATE.md` containing exact commands run, pass/fail/skip counts, and `ruff`/`mypy` results observed **after the final edit**.
- Benchmark runs (RAG experiments, impact precision/recall, selective vs. full-suite tests, failure attribution) must save raw JSON/metadata outputs with commit SHA, hardware info, software versions, seed, and `deterministic_stub` vs. real model mode, then summarize only verified figures in `IMPLEMENTATION_LEDGER.md`.

## 8. Parallel vs. Sequential Execution Policy

- **Prefer sequential execution** for a single bounded feature (`test-engineer` writes contract/failing tests -> single owner implements -> `code-reviewer` / `security-reviewer` audit).
- **Parallelize ONLY when**:
  1. File ownership is strictly disjoint (e.g., `framework-integration-engineer` builds `service_registry_mcp` while `test-engineer` builds unit tests against frozen schemas, or `code-reviewer` and `security-reviewer` audit the same finished diff concurrently in read-only mode).
  2. Shared Pydantic/protocol interfaces are already frozen and reviewed by `system-architect`.
  3. For parallel write work, use isolated Git worktrees (`git worktree`) and require an integration verification pass after merging branches.
