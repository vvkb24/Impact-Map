# Implementation Report Template

- **Task / Bug ID**: `TASK-XXX` / `BUG-XXX`
- **Owner Agent**: `<agent>`
- **Date**: `YYYY-MM-DD`

## 1. Work Completed
<Concise summary of implemented behavior strictly matching verified code.>

## 2. Files Modified
| File | Change Type | Purpose |
|---|---|---|
| `<path>` | `created | modified` | `<summary>` |

## 3. Tests Executed
- Unit: `<scope>`
- Contract: `<scope>`
- Integration (mocked vs. live): `<scope>`
- Security: `<scope>`

## 4. Exact Command Results
```text
$ uv run ruff check .
<exact output / exit code>

$ uv run mypy packages reference_app
<exact output / exit code>

$ uv run pytest ...
<exact passed/failed/skipped counts and duration>
```

## 5. Review Findings
- `code-reviewer`: `<Finding IDs, severities, resolution status>`
- `security-reviewer`: `<Findings or N/A with reason>`

## 6. Unresolved Issues
- `<Any deferred P2/P3 items or known limitations; "None" if zero>`

## 7. Documentation Changes
- `<Updated docs/, ADRs, IMPLEMENTATION_LEDGER.md>`

## 8. Git Branch and Commit Information
- Branch: `<feat/...>`
- Base commit SHA: `<sha>`
- Head commit SHA(s): `<sha>`
- Ready for Human Merge Approval: `Yes | No`
