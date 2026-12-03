---
name: feature-implementation
description: >-
  Use this skill when implementing any bounded feature across Impact Map or
  AcmeCloud from task specification through review, verification, and docs.
---

# Feature Implementation Procedure

## Steps

1. **Understand the Task**:
   - Load or fill `docs/implementation/FEATURE_TASK_TEMPLATE.md`.
   - Confirm scope, out-of-scope boundaries, and acceptance criteria.

2. **Read Relevant Architecture and Code**:
   - Inspect `docs/architecture/` (`SYSTEM_ARCHITECTURE.md`, `DATA_MODEL.md`, `INTEGRATION_CONTRACTS.md`, relevant ADRs) and existing affected modules.

3. **Identify Affected Components & Assign Ownership**:
   - List affected packages (`packages/*` vs. `reference_app/*`) and verify one-way layer boundaries.
   - Assign a single implementation owner per bounded feature/file set; obtain `system-architect` review if interfaces or boundaries change.

4. **Define Interfaces & Invoke Test Design**:
   - Lock Pydantic/protocol interfaces first.
   - Delegate test matrix and failing/contract tests to `test-engineer` via `.agents/skills/test-driven-development/SKILL.md` before or alongside implementation.

5. **Implement Incrementally**:
   - Create a dedicated feature branch (`feat/<scope>-<description>`).
   - Keep changes strictly within task scope; maintain ASCII-only Python source and output.

6. **Run Developer Verification**:
   - Execute `uv run ruff check .`, `uv run ruff format --check .`, `uv run mypy packages reference_app`, and targeted `pytest`.

7. **Independent Code & Security Review**:
   - Request read-only audit from `code-reviewer` (`.agents/skills/code-review/SKILL.md`), plus `security-reviewer` when touching auth, redaction, untrusted inputs, MCP boundaries, or CI/Docker.
   - Resolve all `P0` and `P1` findings; re-verify after fixes.

8. **Integration Verification & Documentation**:
   - Run genuine integration verification (`.agents/skills/integration-verification/SKILL.md`).
   - Update `docs/` and `docs/implementation/IMPLEMENTATION_LEDGER.md`, then produce an implementation report (`docs/implementation/IMPLEMENTATION_REPORT_TEMPLATE.md`) with exact observed command results.
