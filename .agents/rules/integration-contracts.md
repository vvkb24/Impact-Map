---
trigger: model_decision
description: Apply when building or modifying LangGraph, LangChain, MCP, OpenTelemetry, or Git framework adapters and schemas.
---

# Framework Integration Contract Rules

1. **Public APIs Only**:
   - Use documented, supported public APIs of `langgraph`, `langchain-core`, `mcp` (`MCPServer` / `ClientSession`), and `opentelemetry`.
   - If a private or experimental API is unavoidable, isolate it behind an adapter boundary and document the compatibility risk in `docs/architecture/INTEGRATION_CONTRACTS.md`.
2. **Version Verification**:
   - Verify exact library versions and current docs before writing adapter code; record verification date and API assumptions.
3. **Untrusted-Safe Discovery**:
   - Static repo scanning (`impactmap scan`) MUST inspect Python AST/YAML/Turtle/Markdown statically without importing or executing candidate repository code, launching repo-declared MCP `stdio` commands, or sending auth tokens to repo-declared URLs.
   - Runtime graph introspection (`get_graph()`) and OTel trace capture run only in explicitly isolated execution/test contexts.
4. **Schema Normalization & Graceful Degradation**:
   - Normalize MCP tool definitions across v2 (`input_schema`) and JSON-Schema wire (`inputSchema`) representations.
   - When framework versions or structures are unsupported, emit an explicit partial-discovery warning and `PARTIAL` or `UNVERIFIED` coverage status rather than crashing or inventing edges.
