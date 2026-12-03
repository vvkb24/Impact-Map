# ADR-009: Observability Platform Interoperability and Customer Knowledge Neutrality

Date: 2026-12-03
Status: Accepted

## Context
Early design iterations risked coupling Impact Map's core platform to specific vector databases (Chroma or `pgvector`), specific ontology engines, or rebuilding a full-featured LLM tracing UI competing with Arize Phoenix, Langfuse, or LangSmith. External engineering teams already run heterogeneous vector stores and OTel-compatible observability backends.

## Options Considered
1. **Require customers to adopt `pgvector` + Impact Map's own tracing backend**
2. **Keep Impact Map core storage- and observability-neutral via OpenTelemetry and metadata-only knowledge adapters**

## Decision
1. **Knowledge Store Neutrality**: Impact Map core (`packages/`) NEVER stores bulk proprietary documents or vectors and NEVER requires customers to migrate from Chroma, Milvus, Pinecone, Elasticsearch, `pgvector`, or relational databases. Core stores only content hashes, source pointers, chunking/embedding config metadata, and dependency edges (`Hash-First Metadata Storage`). `pgvector` and `rdflib` live inside `reference_app/acmecloud_ops_agent/` (and optional adapter extras).
2. **Observability Interoperability**: Impact Map consumes and emits standard OpenTelemetry traces (`gen_ai.*` + `impactmap.*` attributes), enabling seamless interoperability with Arize Phoenix, Langfuse, or any OTLP collector without duplicating general LLM observability dashboards.

## Consequences
- External repositories integrate Impact Map without migrating their vector database or tracing stack.
- Minimizes sensitive customer data duplication inside Impact Map's PostgreSQL registry.
- Requires maintaining clean adapter interfaces (`KnowledgeSourceAdapter`, `OTelAdapter`).

## Reversal Conditions
Optional read-only connectors to query trace spans from Langfuse/Phoenix APIs may be added in Milestone 6 without changing core's hash-first metadata contract.
