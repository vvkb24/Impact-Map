# Feature Task Specification Template

- **Task ID**: `TASK-XXX`
- **Branch Name**: `feat/<scope>-<description>`
- **Implementation Owner**: `<single specialist agent>`
- **Test Owner**: `test-engineer`
- **Requires Architecture Review**: `Yes | No`
- **Requires Security Review**: `Yes | No`

## 1. Objective
<One-paragraph summary of what this task delivers.>

## 2. Problem
<Concrete engineering problem or milestone requirement addressed.>

## 3. Requirements
- [ ] Requirement 1
- [ ] Requirement 2

## 4. Affected Packages
- `<packages/... or reference_app/...>`

## 5. File Ownership
| File / Directory | Owner Agent | Action (`create` / `modify`) |
|---|---|---|
| `<path>` | `<agent>` | `<action>` |

## 6. Proposed Interface
<Exact Pydantic models, protocols, CLI flags, or API endpoints.>

## 7. Acceptance Criteria
- [ ] Criterion 1 (observable, testable)
- [ ] Criterion 2

## 8. Out-of-Scope Requirements
- Explicitly excluded items to prevent scope creep.

## 9. Expected Failure Scenarios
- Invalid input / schema violation
- Auth or approval failure
- Timeout / transient dependency error

## 10. Test Strategy
- Unit tests (`tests/unit/`):
- Contract tests (`tests/contract/`):
- Integration tests (`tests/integration/`, genuine vs. stubbed):
- Security tests (`tests/security/`):

## 11. Security Considerations
<Untrusted inputs, credentials, redaction, permissions, write gates.>

## 12. Documentation Impact
<Which `docs/`, ADRs, or `IMPLEMENTATION_LEDGER.md` entries must be updated.>

## 13. Definition of Done
- [ ] Tests designed and verified (`ruff`, `mypy`, `pytest` passing offline)
- [ ] `code-reviewer` audit complete (`0` unresolved `P0`/`P1`)
- [ ] `security-reviewer` audit complete (if required)
- [ ] Integration validation passed
- [ ] Documentation & `IMPLEMENTATION_LEDGER.md` updated
- [ ] `IMPLEMENTATION_REPORT_TEMPLATE.md` completed and ready for human approval
