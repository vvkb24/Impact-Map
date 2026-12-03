---
name: adapter-development
description: >-
  Use this skill when adding or modifying a LangGraph, LangChain, MCP,
  OpenTelemetry, or Git adapter in packages/integrations.
---

# Adapter Development Procedure

## Steps

1. **Verify Official Framework Docs and Versions**:
   - Check the target library's current stable version, public APIs, and breaking changes (e.g., `mcp` v2 `MCPServer` / `input_schema` vs. v1 `FastMCP` / `inputSchema`, `langgraph` `StateGraph` / `interrupt` / `Command`, OpenTelemetry `gen_ai.*` semantic conventions).
   - Record the URL, verified version, compatibility assumptions, and date in `docs/architecture/INTEGRATION_CONTRACTS.md`.

2. **Define the Normalized Core Contract First**:
   - Ensure the adapter outputs only normalized `impactmap.core` models (`ArtifactRecord`, `DependencyEdge`, `ChangeEvent`, `NormalizedTraceSpan`).
   - Do not leak framework-specific objects outside `packages/integrations/<adapter>/`.

3. **Enforce Untrusted-Safe Discovery**:
   - Static discovery (`scan_static`) MUST parse Python AST, YAML, Markdown, or Turtle without importing or executing target repository code.
   - Runtime discovery (`inspect_runtime` or trace ingestion) runs only in isolated test/execution contexts.

4. **Handle Incomplete Coverage Gracefully**:
   - Emit explicit `DiscoveryWarning` records when dynamic routing, factory builders, or unsupported versions prevent complete extraction.
   - Never fabricate `DISCOVERED` or `OBSERVED` edges without recorded evidence.

5. **Write Contract and Compatibility Tests**:
   - Add positive, negative, malformed-input, and version-drift tests under `tests/contract/`.
   - Run `ruff`, `mypy`, and `pytest tests/contract/` to verify.
