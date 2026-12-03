---
name: engineering-task-execution
description: >-
  Default engineering execution protocol for every non-trivial coding, bugfix,
  refactor, integration, evaluation, security, or CI/CD request in Impact Map.
  Automatically classifies task risk, orchestrates specialist agents, enforces
  testing and read-only reviews, and reports verified results.
---

# Impact Map - Engineering Task Execution Protocol

Apply this protocol automatically to every non-trivial engineering request without requiring the user to coordinate individual phases.

## 1. Automatic Task Classification & Proportionality

Classify every request by **Type** (`FEATURE`, `BUGFIX`, `REFACTOR`, `ARCHITECTURE`, `INTEGRATION`, `TESTING`, `SECURITY`, `DEVOPS`, `DOCUMENTATION`, `RESEARCH`, `RELEASE`) and **Complexity Tier**:

- **Tier 1 -- Small Isolated Task** (small bug fix, utility helper, doc fix, isolated validation):
  - Inspect relevant code -> implement -> run relevant tests/lint -> inspect diff -> report results. Avoid unnecessary multi-agent ceremony.
- **Tier 2 -- Normal Feature** (new API endpoint, registry op, CLI command, eval feature):
  - Plan -> assign single implementation owner -> `test-engineer` coverage -> implement -> developer verification -> read-only `code-reviewer` audit -> fix findings -> update docs -> report.
- **Tier 3 -- Complex or High-Risk Feature** (DB/schema change, dependency graph, MCP auth, framework adapter, cross-package change, concurrency/persistence, security-sensitive or public API change):
  - `system-architect` review & explicit interface lock -> independent `test-engineer` design -> single implementation owner per bounded component -> `security-reviewer` audit -> read-only `code-reviewer` audit -> genuine integration verification -> regression testing -> docs/ADR updates -> report.

## 2. Twelve-Phase Lifecycle

1. **Repository & Context Inspection**: Check `git status`, current branch, recent commits, `AGENTS.md`, `docs/architecture/`, `DATA_MODEL.md`, `INTEGRATION_CONTRACTS.md`, `ROADMAP.md`, `IMPLEMENTATION_LEDGER.md`, existing code/tests, and active Antigravity agent registry (never assume an agent is invocable without checking; use best available fallback and record any limitation).
2. **Task Specification**: Define bounded objective, requirements, affected packages, file ownership, interfaces, acceptance criteria, failure scenarios, test strategy, security implications, doc impact, and out-of-scope boundaries (`docs/implementation/FEATURE_TASK_TEMPLATE.md` or `BUG_REPORT_TEMPLATE.md`). Proceed autonomously on reversible decisions; ask user only for material architectural, security, external-cost, or irreversible ambiguities.
3. **Architecture Review**: Invoke `system-architect` when crossing package boundaries, changing public interfaces/data models, adding dependencies, or changing framework integrations. Record material decisions in ADRs (`docs/architecture/decisions/`).
4. **Test Design**: Involve `test-engineer` (Tier 2/3) covering positive, negative, boundary, invalid-input, failure/recovery, regression, and integration cases (`tests/`). Verify new tests fail for the intended reason before/alongside implementation when practical; never weaken assertions.
5. **Implementation**: Assign **one primary implementation owner per bounded component** (`python-platform-engineer`, `framework-integration-engineer`, `dependency-analysis-engineer`, `evaluation-benchmark-engineer`, `frontend-engineer`, `devops-ci-engineer`). Never assign two agents to the same file concurrently. Enforce strict typing, ASCII-only source/output, and two-plane isolation (`packages/` never imports `reference_app/`).
6. **Developer Verification**: Run configured checks (`ruff check .`, `ruff format --check .`, `mypy`, `pytest` subsets, TypeScript/build/Docker checks as applicable). Fix failures before requesting final review.
7. **Independent Code Review**: Invoke read-only `code-reviewer` on the actual `git diff`. Require structured findings (`P0` critical blocker, `P1` major blocker, `P2` moderate, `P3` optional) with file/line, evidence, impact, fix, and verification method. `P0`/`P1` MUST be resolved before completion.
8. **Security Verification**: Invoke read-only `security-reviewer` whenever touching auth, authorization, MCP interactions, external calls, secrets, untrusted repo/doc/prompt input, trace redaction, DB access, CI credentials, or deployment.
9. **Correction & Re-Review**: Return findings to the original implementation owner, apply minimal fixes, re-run verification, inspect diff, and re-verify with reviewers until blocking findings are closed.
10. **Integration Verification**: Validate real interactions (LangGraph checkpoint/interrupt, live MCP servers & auth rejection, OTel redaction, PostgreSQL/migrations, RAG, RDFLib/SHACL) using `.agents/skills/integration-verification/SKILL.md`. Explicitly distinguish unit, mocked, integration, E2E, and manual checks. Trigger `FULL_SUITE_FALLBACK` when dependency coverage is uncertain.
11. **Documentation & Project State**: Update `docs/`, contracts, ADRs, `README.md`, `DEVELOPMENT_GUIDE.md`, and `IMPLEMENTATION_LEDGER.md` (and `ROADMAP.md` only if milestone status/scope changed). Never mark planned items complete or fabricate benchmark results.
12. **Git & Final Integration**: Inspect branch, changed/untracked files, full diff, test edits, and secret hygiene.

## 3. Autonomous Execution Policy

- **Proceed Autonomously**: creating/editing source, tests, and docs; creating feature branches or isolated worktrees; running local `ruff`/`mypy`/`pytest`; fixing bugs; updating justified ADRs.
- **Require Explicit Human Approval**: deploying to production/public infra, destructive DB ops, external production writes, publishing packages, pushing to remote branches, merging into `main`, discarding/amending existing user work, introducing external costs, or irreversible security/access changes.

## 4. Quality Gates (Never Convert `NOT VERIFIED` to `PASS`)

Verify all applicable gates before reporting completion:
1. Requirements satisfied
2. Architectural boundaries respected
3. Relevant tests implemented and executed
4. Static checks passed (`ruff`, `mypy`)
5. Independent `code-reviewer` completed (`0` unresolved `P0`/`P1`)
6. `security-reviewer` completed (when applicable)
7. Integration verified (distinguishing mocked vs. live)
8. Documentation & `IMPLEMENTATION_LEDGER.md` updated
9. Git diff inspected for secrets, regressions, and unintended changes

## 5. Required Final Report Format

Always conclude coding tasks with these exact sections:
- **Task**
- **Implementation**
- **Architecture**
- **Files**
- **Agents** (which specialists participated and what they verified, or registry limitations)
- **Testing** (exact commands and observed outputs)
- **Code review** (`P0`/`P1`/`P2`/`P3` status)
- **Security** (whether required and completed)
- **Git** (branch, changed-file summary, commit status)
- **Documentation**
- **Remaining work** (limitations, unverified checks, known risks)
- **Completion status**: exactly one of `COMPLETED AND VERIFIED`, `IMPLEMENTED, VERIFICATION INCOMPLETE`, `BLOCKED`, or `PARTIALLY COMPLETED`, backed by evidence.
