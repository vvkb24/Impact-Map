# ADR-008: Knowledge Placement Strategy (Ontology vs. RAG vs. Policy vs. Prompt)

Date: 2026-12-03
Status: Accepted

## Context
Agentic applications frequently fail or drift when facts are stored in the wrong knowledge layer -- for example, encoding access-control rules inside an open-world OWL ontology or natural-language prompt, or burying volatile service-ownership edges inside unstructured Markdown runbooks. Furthermore, Impact Map tracks knowledge placement decisions as first-class versioned metadata (`KnowledgePlacementRecord`) so teams know what must be validated via SHACL/SPARQL, retrieval metrics, deterministic policy matrices, or behavioral assertions.

## Options Considered
1. **Store all domain knowledge in RAG vectors + system prompts**
2. **Store all rules and domain relationships in OWL/RDF**
3. **Explicit four-tier placement across Ontology, RAG, Deterministic Policy, and Prompts**

## Decision
Partition enterprise knowledge strictly by operational semantics and validation guarantees:

| Fact Category | Placement Tier | Rationale | Validation Method |
|---|---|---|---|
| Service ownership, team hierarchies, service dependency DAG, tier classifications | **RDF/OWL Ontology** (`rdflib` + Turtle) | Structured, relational, multi-hop graph queries (SPARQL) and structural integrity checks (SHACL) | `pyshacl` shape conformance + SPARQL competency queries |
| Operational runbooks, troubleshooting steps, mitigation commands, historical postmortems | **RAG Vector Index** (`pgvector` in AcmeCloud) | Narrative, evolving procedural text requiring semantic + keyword chunk retrieval | `Recall@5`, `MRR`, latency, grounded-citation checks |
| Authorization rules, escalation thresholds, SLA limits, write-approval preconditions | **Deterministic Python Policy Rules** | Requires closed-world deny-by-default guarantees; OWL open-world semantics cannot safely prove absence of permission | Deterministic policy matrix unit & security tests |
| Output formatting, synthesis tone, persona framing, citation style | **Prompts** | Controls presentation and synthesis without acting as an authoritative data store or security gate | Behavioral regression assertions |

Every registered knowledge artifact in Impact Map may attach an optional `KnowledgePlacementRecord` (`fact_domain`, `placement_tier`, `rationale`, `owner`, `validation_strategy`) so changes trigger the matching validator.

## Consequences
- Prevents authorization bypasses from OWL open-world assumptions or prompt injection.
- Makes retrieval benchmarks, ontology checks, and policy tests cleanly separable in `EvaluationPlanner`.
- Requires contributors to document placement rationale when adding new enterprise knowledge assets.

## Reversal Conditions
None for closed-world policy separation; specific ontology vs. RAG boundaries may be adjusted per workflow if backed by empirical retrieval/accuracy measurements.
