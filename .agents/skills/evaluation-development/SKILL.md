---
name: evaluation-development
description: >-
  Use this skill when creating synthetic AcmeCloud fixtures, golden evaluation
  cases, controlled mutations, test-selection plans, or failure attribution rules.
---

# Evaluation and Benchmark Development Procedure

## Steps

1. **Maintain Deterministic Seeded Generation**:
   - Generate AcmeCloud synthetic entities, documents, ontology triples, and golden cases from explicit fixed seeds documented in `docs/evaluation/BENCHMARK_SPEC.md`.
   - Separate tuning scenarios from the held-out mutation subset.

2. **Author Grounded Golden Cases**:
   - Each golden case in `benchmark/golden_cases/` specifies inputs, expected workflow path, expected MCP tool calls, expected knowledge/ontology grounding, and expected policy/approval outcome.
   - Ensure every golden case executes cleanly offline using `deterministic_stub` LLM/embedding providers.

3. **Author Controlled Mutations**:
   - Each mutation in `benchmark/mutations/` records `mutation_id`, `changed_artifact`, `mutation_type`, `base_version`, `candidate_version`, `expected_affected_workflows`, `expected_unaffected_workflows`, `expected_relevant_tests`, and `expected_failure_categories`.
   - Manually review ground-truth expectations before adding to benchmark baselines.

4. **Run Selective vs. Full-Suite Comparison**:
   - Execute `impactmap test --affected` and compare against full-suite `pytest` execution.
   - Record seeded regression detection rate, test reduction, runtime, and false-negative count.

5. **Verify Deterministic Failure Attribution**:
   - Map deterministic evidence to the 11-category taxonomy (and Agent / Tool / Data / Evaluator rollups).
   - Output `UNDETERMINED` whenever recorded evidence is insufficient; never invent unsupported root causes.
