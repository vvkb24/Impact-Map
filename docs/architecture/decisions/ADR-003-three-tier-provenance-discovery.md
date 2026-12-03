# ADR-003: Three-Tier Provenance Combining Declarations, Static Discovery, and Runtime Observation

Date: 2026-12-03
Status: Accepted

## Context
Agentic applications have dependencies across Python code, YAML/Markdown prompts, JSON MCP schemas, Turtle ontologies, and dynamic runtime routing. Neither static AST analysis nor runtime tracing alone captures 100% of dependencies safely and completely.

## Options Considered
1. **Static analysis only** (misses dynamic tool routing and actual retrieved sources; unsafe if importing untrusted code).
2. **Runtime tracing only** (misses unexecuted branches and requires running the app before knowing impact).
3. **Combined `DECLARED`, `DISCOVERED`, and `OBSERVED` provenance model**

## Decision
Represent every artifact and dependency edge with explicit provenance (`DECLARED`, `DISCOVERED`, `OBSERVED`), certainty (`CERTAIN`, `UNCERTAIN`), and structured evidence. Static discovery uses untrusted-safe AST/config parsing (`DISCOVERED`), explicit `impactmap.yaml` fills dynamic gaps (`DECLARED`), and OpenTelemetry spans validate executed edges (`OBSERVED`).

## Consequences
- Preserves security when scanning untrusted PR code (no `import` execution during static scan).
- Makes dependency uncertainty transparent to engineers and downstream impact calculators.
- Increases data model complexity slightly by storing provenance and evidence per edge.

## Reversal Conditions
Not expected to reverse; specific discovery heuristics may evolve while retaining the three provenance categories.
