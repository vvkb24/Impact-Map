# Impact Map

**Change-impact intelligence for agentic applications.**

> Status: Lean MVP Steps 1, 2 & 3 implemented and verified on branch `feat/m1-acmecloud-domain-foundation` (AcmeCloud Executable Agent Slice, Impact Map Core Engine & CLI, and Selective Pytest Evaluation, Mutation Benchmark & HTML Reporting). All offline deterministic verification passes without paid API keys. See [ROADMAP.md](docs/implementation/ROADMAP.md) and [IMPLEMENTATION_LEDGER.md](docs/implementation/IMPLEMENTATION_LEDGER.md).

## Overview

Impact Map is an open-source, self-hostable developer platform that helps engineering teams understand, track, analyze, and validate changes across agentic applications built with LangGraph, LangChain, MCP, RAG pipelines, and OWL/RDF ontologies.

This repository contains two strictly separated components:
1. **Impact Map Platform** (`packages/`): reusable artifact registry, framework adapters, dependency graph engine, change-impact analyzer, selective pytest evaluation planner, deterministic failure attribution engine, CLI (`impactmap`), and FastAPI backend.
2. **AcmeCloud Incident Operations Agent** (`reference_app/acmecloud_ops_agent/`): a standalone fictional enterprise reference agent featuring a stateful LangGraph workflow, three independent MCP servers (`mcp` v2 `MCPServer`), hybrid RAG (`pgvector`) + RDF/OWL (`rdflib` / `pyshacl`) knowledge, and deterministic policy gates.

## Quickstart (Offline Lean MVP Demo)

Requires Python `3.11-3.13` and [`uv`](https://docs.astral.sh/uv/).

```bash
# 1. Sync locked dependencies
uv sync --locked

# 2. Inspect AcmeCloud Agent CLI & FastAPI server (`--help` or configure `.env` from `.env.example` for MCP tokens)
uv run acmecloud --help
uv run acmecloud run-incident --query "High latency on payment-api checkout" --service payment-api --approve

# 3. Scan the repository into the Impact Map SQLite registry and run selective analysis + HTML reporting
uv run impactmap init
uv run impactmap scan --ref base-head
uv run impactmap scan --ref cand-head
uv run impactmap snapshot list
uv run impactmap impact
uv run impactmap test --affected
uv run impactmap report --format html --output .impactmap/report.html

# 4. Run the full verification & AcmeCloud mutation benchmark suite offline
uv run pytest tests/regression/test_acmecloud_benchmark_suite.py --basetemp=.pytest_tmp -v -s
uv run pytest tests/ --basetemp=.pytest_tmp -v
uv run ruff check .
uv run mypy packages reference_app tests
```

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
