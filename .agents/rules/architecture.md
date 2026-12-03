---
trigger: always_on
description: Enforces Impact Map package layering, reference-app isolation, and modular monolith boundaries.
---

# Architecture Boundaries

1. **Product vs. Reference App Isolation**:
   - Code under `packages/` (Impact Map platform) MUST NEVER import from `reference_app/`.
   - `reference_app/acmecloud_ops_agent/` may use `impactmap` interfaces or OpenTelemetry emission, never internal private DB/engine modules.
2. **Strict One-Way Package Dependencies**:
   - `impactmap.core` depends on standard library, Pydantic, SQLAlchemy/Alembic, Typer/logging/config primitives only; zero imports from `integrations`, `analysis`, `evaluation`, `interfaces`, or LLM SDKs.
   - `impactmap.integrations` depends only on `impactmap.core`.
   - `impactmap.analysis` depends only on `impactmap.core`.
   - `impactmap.evaluation` depends only on `impactmap.core` and `impactmap.analysis` (and pytest interfaces).
   - `impactmap.interfaces` depends on `core`, `integrations`, `analysis`, `evaluation`.
3. **Graph Separation**:
   - Never conflate a customer's LangGraph control-flow graph with Impact Map's cross-artifact Dependency Graph.
4. **No Premature Infrastructure**:
   - Start as a modular monolith + PostgreSQL (with pgvector for `reference_app`) + three standalone AcmeCloud MCP servers.
   - Do not add Redis, Kafka, Kubernetes, Neo4j, or additional microservices without an approved ADR.
5. **No Empty Layers**:
   - Do not create stub packages or abstractions without concrete callers or documented contracts.
