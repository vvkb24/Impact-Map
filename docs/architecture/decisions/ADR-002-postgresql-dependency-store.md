# ADR-002: PostgreSQL as Canonical Registry and Dependency Graph Store

Date: 2026-12-03
Status: Accepted

## Context
Impact Map stores versioned artifact snapshots, directed dependency edges, provenance metadata, change events, evaluation runs, and failure records. We must decide whether to deploy a dedicated graph database (Neo4j) alongside a relational DB or store the dependency graph in PostgreSQL.

## Options Considered
1. **Neo4j for dependency graph + PostgreSQL for relational metadata/pgvector**
2. **PostgreSQL alone using indexed adjacency tables and `WITH RECURSIVE` CTEs (plus SQLAlchemy `RegistryRepository` protocol allowing SQLite for zero-infra unit tests)**

## Decision
Use **PostgreSQL** (`SQLAlchemy 2.x` + `Alembic`) as the canonical persistent registry and dependency graph store. Implement reverse traversal via indexed `WITH RECURSIVE` CTEs with cycle guards. Keep an abstract `RegistryRepository` interface so fast unit tests and lightweight local CLI scans can run against SQLite when PostgreSQL is not running.

## Consequences
- Single database technology for Impact Map registry, AcmeCloud checkpoints (`PostgresSaver`), and AcmeCloud `pgvector` embeddings.
- Strong ACID transactions across snapshots, edges, and evaluation runs without dual-write synchronization bugs.
- Avoids Neo4j licensing, JVM memory footprint, and extra CI service containers.

## Reversal Conditions
Reintroduce a specialized graph engine only if measured recursive CTE traversal latency on realistic multi-thousand-node snapshots exceeds 500 ms after indexing and query tuning.
