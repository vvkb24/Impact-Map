# Impact Map - Antigravity & CI Automation Strategy

## 1. Platform Capability Assessment (Verified Against Antigravity Docs & Session)

| Capability | Support Status | Verified Mechanism | Governance Policy |
|---|---|---|---|
| **Custom Subagent Delegation** | Supported (`invoke_subagent`) | `.agents/agents/<name>/agent.md` (`name`, `description`, `tools`, `subagent`, `model`, `commandExecutionPolicy`) | Requires session start/workspace reload to discover newly added `agent.md` files; use disjoint ownership |
| **Skill Invocation** | Supported | Progressive disclosure of `.agents/skills/<name>/SKILL.md` | Keep skills focused and procedure-oriented; read `SKILL.md` before executing covered workflows |
| **Dynamic Workflows** | Supported (`run_workflow`) | Python script using `agent()`, `parallel()`, `pipeline()`, `phase()`, JSON `schema`, `workspace` | Use for repeatable fan-out/aggregate or reviewer-fixer loops across disjoint tasks |
| **Git Worktrees** | Supported | `git worktree` and subagent/`run_workflow` `workspace="branch"` or `"share"` | Use ONLY when parallel agents must edit files concurrently without colliding |
| **Lifecycle Hooks** | Supported (`.agents/hooks.json`) | Synchronous `type: "command"` (`SessionStart`, `PreToolUse`, `PostToolUse`, `PreInvocation`, `PostInvocation`, `Stop`) | **Deferred / Minimal**: do NOT add synchronous hooks per file edit (adds Windows `cmd /c` latency & bypassable locally) |
| **GitHub Actions CI** | Supported | `.github/workflows/*.yml` (40-char pinned SHAs, `contents: read`) | **Authoritative merge-quality gate**; local hooks or agent checks never replace CI |

## 2. Repeatable Reviewer / Fixer Dynamic Workflow (`run_workflow`)

When a feature branch is ready for pre-merge audit, Antigravity's `run_workflow` tool can orchestrate a bounded, deterministic review-and-fix cycle:

```python
# Conceptual dynamic workflow pattern using run_workflow primitives
# (See Antigravity built-in run-workflow SKILL.md for exact API contract)

phase("Independent Review")
review_schema = {
    "type": "object",
    "properties": {
        "has_blockers": {"type": "boolean"},
        "findings": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["has_blockers", "findings"],
}

code_audit, sec_audit = await parallel(
    ["code", "security"],
    lambda kind: agent(
        f"Perform read-only {kind} review on current git diff and report P0/P1/P2/P3 findings.",
        schema=review_schema,
        type_name="code-reviewer" if kind == "code" else "security-reviewer",
        role=f"{kind.title()} Reviewer",
        workspace="inherit",
    ),
)

if code_audit["has_blockers"] or sec_audit["has_blockers"]:
    phase("Targeted Fix & Re-Verify")
    # Hand off bounded blocker list to the single implementation owner (max 2 rounds),
    # then re-run ruff/mypy/pytest and re-audit before escalating to human approval.
```

### Guardrails for Dynamic Workflows
1. Reviewers (`code-reviewer`, `security-reviewer`) run read-only (`workspace="inherit"`).
2. Parallel implementation workers MUST use `workspace="branch"` or `"share"` with strictly disjoint file targets.
3. Cap automated review-fix iterations (max 2 rounds); escalate remaining `P0`/`P1` issues to the human maintainer.
4. Require fresh `ruff`, `mypy`, and `pytest` verification after the final fix round.

## 3. Hook Policy (Why No `hooks.json` Yet)

- Antigravity hooks execute synchronously via `cmd /c` on Windows and block every matched tool call.
- Running `ruff`/`pytest` on every `write_file` or `edit_file` slows incremental multi-file edits and provides false confidence because local hooks do not run in GitHub PR CI.
- Local verification is invoked explicitly at Stage 6 (`LOCAL VERIFICATION`) and Stage 10 (`INTEGRATION VALIDATION`) of `AGENT_CODING_WORKFLOW.md`, while **GitHub Actions CI** serves as the authoritative, non-bypassable merge gate.
- Optional future `.agents/hooks.json` additions should be limited to narrow `PreToolUse` safety guards (e.g., rejecting `git push --force`).
