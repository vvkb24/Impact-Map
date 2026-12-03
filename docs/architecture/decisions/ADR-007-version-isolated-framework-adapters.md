# ADR-007: Version-Isolated Framework Adapters with Schema Normalization

Date: 2026-12-03
Status: Accepted

## Context
LangGraph (`1.2.25`), LangChain Core (`1.8.5`), official MCP Python SDK (`2.3.0`), and OpenTelemetry GenAI semantic conventions (`0.66b3`) evolve rapidly with breaking renames (for example, `mcp` v2 renaming `FastMCP` -> `MCPServer` and `inputSchema` -> `input_schema`).

## Options Considered
1. **Couple Impact Map core directly to framework types and schemas**
2. **Isolate each framework behind normalized `packages/integrations/` adapters with optional extras**

## Decision
Keep `impactmap.core` free of LangGraph, LangChain, MCP, and OpenTelemetry SDK types. Each integration adapter lives in its own module under `packages/integrations/`, guards optional imports cleanly, normalizes framework payloads (including MCP v1 `camelCase` vs. v2 `snake_case` schemas), and is verified via dedicated `tests/contract/` suites.

## Consequences
- External repositories using Impact Map without all optional frameworks only install needed extras.
- Upstream breaking framework changes are absorbed inside one adapter module without cascading into `analysis` or `evaluation`.

## Reversal Conditions
None; adapter isolation is permanent for supported external frameworks.
