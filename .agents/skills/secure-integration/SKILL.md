---
name: secure-integration
description: >-
  Use this skill when integrating MCP servers, authentication, trace redaction,
  repository scanning, or external data sources across Impact Map and AcmeCloud.
---

# Secure Integration Procedure

## Steps

1. **Establish Credential Boundaries**:
   - Load tokens, DB URLs, and API keys exclusively from environment variables or secrets managers.
   - Verify `.env.example` contains only placeholder values and `.gitignore` excludes `.env` and local credential files.

2. **Enforce Auth, Timeouts, and Bounded Retries**:
   - Validate explicit auth tokens and role/scope claims on every MCP server endpoint.
   - Wrap outbound MCP, HTTP, DB, and subprocess calls with strict timeouts, bounded exponential backoff (for transient read errors only), and idempotency keys where state mutates.

3. **Gate Consequential Operations**:
   - Route reference-agent write actions through deterministic policy authorization AND LangGraph `interrupt()` human approval before execution.
   - Block production-mutating calls in CI and test environments.

4. **Apply Default Data Minimization and Redaction**:
   - Redact authorization headers, tokens, PII, and raw prompt/tool payloads by default in OpenTelemetry spans and failure reports.

5. **Add Security Regression Tests**:
   - Write negative tests under `tests/security/` verifying auth rejection, schema injection rejection, path traversal prevention, and trace redaction.
