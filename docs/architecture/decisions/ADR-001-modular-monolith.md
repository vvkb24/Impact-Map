# ADR-001: Modular Monolith for Impact Map Core Platform

Date: 2026-12-03
Status: Accepted

## Context
Impact Map requires ingestion adapters, an artifact registry, dependency graph traversal, change impact analysis, test orchestration, failure attribution, a CLI, and a FastAPI backend. Splitting these into separate microservices with Redis/Kafka brokers early would add deployment, IPC serialization, and local development overhead.

## Options Considered
1. **Microservices with message queues (Kafka/Redis + separate services)**
2. **Modular monolith (`packages/{core,integrations,analysis,evaluation,interfaces}`) with strict import boundaries + separate MCP reference servers**

## Decision
Build Impact Map as a **modular monolith** packaged via `uv` workspace layers enforcing one-way dependency rules (`core` <- `integrations`/`analysis` <- `evaluation` <- `interfaces`). Keep only the three AcmeCloud reference MCP servers as independently executable processes because cross-process MCP transport is part of what the reference app demonstrates.

## Consequences
- Single-command local CLI execution and simple Docker Compose deployment.
- Zero distributed-transaction or message-broker operational overhead during Milestones 1-4.
- Enforced package boundaries make future extraction of evaluation workers straightforward if needed.

## Reversal Conditions
Revisit if benchmarked multi-tenant CI evaluation throughput requires asynchronous distributed test-runner workers across multiple hosts.
