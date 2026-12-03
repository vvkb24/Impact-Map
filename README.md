# Impact Map

**Change-impact intelligence for agentic applications.**

> Status: Lean MVP Steps 1 & 2 implemented and verified on branch `feat/m1-acmecloud-domain-foundation` (AcmeCloud Executable Agent Slice + Impact Map Core Engine & CLI). Step 3 (Selective Pytest Execution, Mutation Benchmark & HTML Reporting) is next. See [ROADMAP.md](docs/implementation/ROADMAP.md) and [IMPLEMENTATION_LEDGER.md](docs/implementation/IMPLEMENTATION_LEDGER.md).

## Overview

Impact Map is an open-source, self-hostable developer platform that helps engineering teams understand, track, analyze, and validate changes across agentic applications built with LangGraph, LangChain, MCP, RAG pipelines, and OWL/RDF ontologies.

This repository contains two strictly separated components:
1. **Impact Map Platform** (`packages/`): reusable artifact registry, framework adapters, dependency graph engine, change-impact analyzer, selective pytest evaluation planner, deterministic failure attribution engine, CLI (`impactmap`), and FastAPI backend.
2. **AcmeCloud Incident Operations Agent** (`reference_app/acmecloud_ops_agent/`): a standalone fictional enterprise reference agent featuring a stateful LangGraph workflow, three independent MCP servers (`mcp` v2 `MCPServer`), hybrid RAG (`pgvector`) + RDF/OWL (`rdflib` / `pyshacl`) knowledge, and deterministic policy gates.

## Documentation Map

- Product Specification: [docs/product/PRODUCT_SPEC.md](docs/product/PRODUCT_SPEC.md)
- System Architecture: [docs/architecture/SYSTEM_ARCHITECTURE.md](docs/architecture/SYSTEM_ARCHITECTURE.md)
- Workflow Archetypes: [docs/architecture/WORKFLOW_ARCHETYPES.md](docs/architecture/WORKFLOW_ARCHETYPES.md)
- Initial Architecture Review: [docs/architecture/INITIAL_ARCHITECTURE_REVIEW.md](docs/architecture/INITIAL_ARCHITECTURE_REVIEW.md)
- Data Model: [docs/architecture/DATA_MODEL.md](docs/architecture/DATA_MODEL.md)
- Integration Contracts: [docs/architecture/INTEGRATION_CONTRACTS.md](docs/architecture/INTEGRATION_CONTRACTS.md)
- Architecture Decision Records: [docs/architecture/decisions/](docs/architecture/decisions/)
- Benchmark Specification: [docs/evaluation/BENCHMARK_SPEC.md](docs/evaluation/BENCHMARK_SPEC.md)
- Evaluation Methodology: [docs/evaluation/EVALUATION_METHODOLOGY.md](docs/evaluation/EVALUATION_METHODOLOGY.md)
- Threat Model: [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md)
- Roadmap & Ledger: [docs/implementation/ROADMAP.md](docs/implementation/ROADMAP.md), [docs/implementation/IMPLEMENTATION_LEDGER.md](docs/implementation/IMPLEMENTATION_LEDGER.md)
