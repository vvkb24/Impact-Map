---
name: integration-verification
description: >-
  Use this skill when verifying live cross-component integrations across
  LangGraph, LangChain, MCP, OpenTelemetry, PostgreSQL, RAG, RDF/OWL, Docker, or FastAPI.
---

# Integration Verification Procedure

## Principles

- Explicitly distinguish **mocked/unit checks** from **genuine integration verification** (live subprocess MCP servers, real PostgreSQL/pgvector, real RDFLib/pySHACL graphs, real LangGraph checkpointers, real HTTP APIs, real containers).
- Run all default CI integration suites offline using `deterministic_stub` LLM/embedding providers while exercising real transport, serialization, database, and protocol boundaries.

## Verification Targets

1. **LangGraph**: `StateGraph` compilation, `MemorySaver` / `PostgresSaver` checkpoint persistence, `interrupt()` pause, and validated `Command(resume=...)` execution.
2. **LangChain**: callback handler event emission and tool/retriever metadata normalization under supported versions.
3. **MCP**: live ephemeral `MCPServer` (`mcp>=2.3`) stdio/Streamable HTTP servers, `ClientSession` `list_tools()`, schema normalization, bearer auth rejection, bounded timeouts/retries, idempotency key checks, and approval-receipt verification.
4. **OpenTelemetry**: span emission, parent-child trace correlation, `gen_ai.*`/`impactmap.*` normalization, and default credential/payload redaction.
5. **PostgreSQL & pgvector**: Alembic migrations (`upgrade head` / `downgrade`), recursive CTE reverse traversal parity with SQLite, and `pgvector` similarity queries.
6. **RAG & RDF/OWL**: document chunking/ingestion, `pyshacl` validation, and `rdflib` SPARQL competency queries.
7. **FastAPI & Docker**: fail-closed auth when non-local, health checks (`/health`), non-root container startup, and `docker compose` smoke tests.
