# Bug Report & Fix Template

- **Bug ID**: `BUG-XXX`
- **Branch Name**: `fix/<scope>-<description>`
- **Assigned Owner**: `<specialist agent>`
- **Severity**: `P0 | P1 | P2 | P3`

## 1. Reproduction Steps
1. Exact command / API call / workflow input
2. Configuration / seed

## 2. Expected Behaviour
<What should happen according to specs/contracts.>

## 3. Actual Behaviour
<Exact observed failure, exception, or incorrect output.>

## 4. Logs and Traces
<Redacted log/OTel/pytest traceback excerpt.>

## 5. Environment
- OS / Python / `uv.lock` commit SHA
- Database / Docker / LLM provider mode (`deterministic_stub` vs. other)

## 6. Root-Cause Hypothesis
<Verified root cause supported by code/trace evidence.>

## 7. Regression Test
- Test file & node ID: `<tests/...::test_...>`
- Observed failing before fix: `Yes (exact output summary)`

## 8. Resolution Evidence
- Minimal fix diff summary:
- Regression + affected suite command & exact pass counts:
- `ruff` / `mypy` results:
- Independent `code-reviewer` sign-off:
