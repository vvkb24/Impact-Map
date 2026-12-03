# Impact Map - Evaluation Methodology

## 1. Two Complementary Evaluation Tracks

Impact Map evaluates both:
1. **AcmeCloud Reference Agent Quality** (RAG retrieval experiments, ontology validation, end-to-end workflow correctness).
2. **Impact Map Platform Effectiveness** (change-impact precision/recall, selective testing efficiency vs. full suite, deterministic failure attribution accuracy).

## 2. Reference Agent RAG & Ontology Experiments

### 2.1 RAG Experiment Matrix
Planned retrieval experiment compares:
- **Chunking Strategies**:
  1. Fixed-size token/word chunking (e.g., 256 tokens, overlap 0 and 64).
  2. Recursive character/paragraph chunking (e.g., 512 chars, overlap 64).
  3. Markdown section-aware chunking (splitting on runbook headings with section header retention).
- **Embedding Models**:
  - Compare at least two open-weights embedding models (e.g., `BAAI/bge-small-en-v1.5` and `sentence-transformers/all-MiniLM-L6-v2`) plus a `deterministic_stub` baseline for CI speed checks.
- **Metrics Reported**:
  - `Recall@5`
  - `MRR` (Mean Reciprocal Rank)
  - Retrieval latency (p50 / p95 ms)
  - Downstream relevant-answer quality on golden queries (measured deterministically via required-fact/citation checks, plus optional rubric scoring).

### 2.2 Ontology Validation
- Run `pyshacl` validation on every ontology snapshot against SHACL shapes (`ServiceShape`, `TeamShape`, `RoleShape`).
- Run deterministic SPARQL competency queries verifying transitive service dependencies and role-to-team ownership paths.

## 3. Impact Analysis Metrics

Evaluated across `benchmark/mutations/` (`dev` and `held_out` splits reported separately):
- **Affected-Workflow Precision**: `|PredictedAffected & TrueAffected| / |PredictedAffected|`
- **Affected-Workflow Recall**: `|PredictedAffected & TrueAffected| / |TrueAffected|`
- **False-Positive Rate (FPR)** and **False-Negative Rate (FNR)**
- **Direct vs. Transitive Accuracy**: Fraction of true affected workflows correctly classified as `DIRECT` vs. `TRANSITIVE`.
- **Fallback Trigger Rate**: Frequency of `FULL_SUITE_FALLBACK` activations and whether any silent false negatives occur when fallback is NOT triggered.

## 4. Selective Regression Testing vs. Full Suite

Every selective run (`impactmap test --affected`) MUST be benchmarked against a paired full-suite baseline (`impactmap test --full`):
- **Seeded Regression Detection Rate**: Fraction of regression-inducing mutations caught by selected tests.
- **Test Reduction Ratio**: `1 - (selected_test_count / full_suite_test_count)`. MUST be reported BOTH overall (across all runs, where `FULL_SUITE_FALLBACK` contributes 0% reduction) AND conditioned on non-fallback runs (and must never be optimized by tolerating missed regressions).
- **Execution Duration Delta**: Wall-clock speedup vs. full suite.

## 5. Failure Attribution Taxonomy & Metrics

### 5.1 11-Category Taxonomy and Rollup

| Fine-Grained Category | Broad Category | Primary Deterministic Evidence Signal |
|---|---|---|
| `AGENT_LOGIC_FAILURE` | `AGENT` | Wrong LangGraph node sequence, invalid state transition, missed interrupt |
| `MCP_CONTRACT_FAILURE` | `TOOL` | Pydantic/JSON-Schema validation error, missing required field, unexpected tool output schema |
| `TOOL_RUNTIME_FAILURE` | `TOOL` | MCP server timeout, HTTP/transport error, exhausted bounded retries |
| `AUTHORIZATION_FAILURE` | `TOOL` / Policy | Policy MCP or deterministic auth gate denied an expected-allowed or allowed an expected-denied op |
| `RETRIEVAL_FAILURE` | `DATA` | Expected runbook doc absent from top-k retrieved chunks |
| `KNOWLEDGE_CONFLICT` | `DATA` | Contradiction between ontology owner/tier and retrieved runbook or state |
| `ONTOLOGY_FAILURE` | `DATA` | SHACL constraint violation or SPARQL competency query failure |
| `PROMPT_REGRESSION` | `AGENT` | Schema/tool args and retrieval succeeded, but model/stub output deviated after prompt change |
| `DATASET_FAILURE` | `DATA` | Golden case fixture invalid or missing required schema fields |
| `EVALUATOR_FAILURE` | `EVALUATOR` | Exception inside evaluator assertion/harness rather than system under test |
| `UNDETERMINED` | `UNDETERMINED` | Insufficient or conflicting deterministic evidence |

### 5.2 Attribution Metrics & Multi-Cause Scoring
- Support simultaneous contributing causes (`primary_root_cause` + `contributing_causes[]` list) rather than forcing compound failures into one mutually exclusive label.
- Measure primary-cause accuracy, multi-label contributing-cause F1, per-category precision & recall, `UNDETERMINED` rate, and evidence-completeness score.
- Evaluated separately on `dev` vs. `held_out` mutations.
