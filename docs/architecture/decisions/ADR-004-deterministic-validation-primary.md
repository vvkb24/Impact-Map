# ADR-004: Deterministic Validation and Failure Attribution as Primary Execution Model

Date: 2026-12-03
Status: Accepted

## Context
Validation gates, authorization checks, contract compatibility checks, and failure root-cause classification could be delegated to an LLM judge, or implemented deterministically via schemas, AST/contract rules, SHACL/SPARQL, and rule-based evidence correlation.

## Options Considered
1. **LLM-first validation and attribution**
2. **Deterministic validation and attribution first, with optional LLM summaries deferred**

## Decision
All CI release gates, MCP schema compatibility classifications, AcmeCloud authorization policies, SHACL/SPARQL ontology checks, and the 11-category failure attribution engine MUST run deterministically offline without requiring LLM API calls. When deterministic evidence is insufficient or contradictory, attribution MUST report `UNDETERMINED`.

## Consequences
- Reproducible CI execution with zero API key cost or non-deterministic judge drift.
- Honors the security rule against relying on LLM prompts for authorization enforcement.
- Requires explicit rule maintenance for new failure patterns and disciplined `UNDETERMINED` reporting.

## Reversal Conditions
Optional LLM-assisted natural-language explanations may be layered on top in Milestone 6, strictly read-only and non-gating, never replacing deterministic verdicts.
