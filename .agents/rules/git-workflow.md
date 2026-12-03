---
trigger: always_on
description: Enforces branch isolation, commit discipline, diff inspection, verification gates, and human merge approval.
---

# Git Engineering Workflow Rules

1. **Branch Isolation**:
   - Never casually develop directly on `main`.
   - Create one dedicated branch per bounded engineering task using these naming conventions:
     - `feat/<scope>-<description>`
     - `fix/<scope>-<description>`
     - `test/<scope>-<description>`
     - `docs/<scope>-<description>`
     - `refactor/<scope>-<description>`
2. **Diff Hygiene & Preservation**:
   - Preserve unrelated working-tree modifications; never revert or discard files you do not own.
   - Avoid unrelated formatting or whitespace churn outside touched lines.
   - Inspect `git status` and `git diff` completely before proposing any commit.
3. **Commit & History Safety**:
   - Never force-push (`git push --force` / `--force-with-lease`) without explicit human authorization.
   - Never silently amend existing commits (`git commit --amend`) once shared or without explicit authorization.
   - Keep commit history atomic, scoped, and clear.
4. **Verification & Merge Gates**:
   - Run relevant verification (`ruff`, `mypy`, `pytest`) after final edits before proposing a commit.
   - Require independent `code-reviewer` sign-off (zero `P0`/`P1`), `security-reviewer` sign-off when required, and explicit **human approval** before merging any branch into `main`.
5. **Parallel Worktrees**:
   - Use isolated Git worktrees (`git worktree` or Antigravity `Workspace: "branch"`/`"share"`) for genuinely parallel implementation tasks, followed by integration verification after branch consolidation.
