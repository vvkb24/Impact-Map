# AcmeCloud Incident Operations Agent (`acmecloud-ops-agent`)

Owner: `python-platform-engineer` (domain/providers/policy), `framework-integration-engineer` (MCP servers/client/LangGraph/FastAPI/CLI), `evaluation-benchmark-engineer` (synthetic data & evals).
Status: **Lean MVP Step 1 Implemented and Verified (M1.1 Domain Foundation + Executable MCP & LangGraph Slice)**.

## 1. Domain Model Structure (`domain/`)

Strict Pydantic v2 (`ConfigDict(extra="forbid", str_strip_whitespace=True)`) models isolated from LangGraph and Impact Map core:

- `enums.py`: `IncidentSeverity` (`SEV1`..`SEV4`), `IncidentStatus` (`OPEN`, `INVESTIGATING`, `MITIGATING`, `RESOLVED`, `CLOSED`), `ServiceCriticality` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), `ActionType` (`READ_INCIDENT`, `CREATE_INCIDENT`, `UPDATE_INCIDENT`, `READ_SERVICE`, `EVALUATE_POLICY`, `ESCALATE_INCIDENT`), `OperationalRoleName` (`oncall_engineer`, `incident_commander`, `service_owner`, `read_only_auditor`).
- `models.py`: `Team`, `Role`, `Service`, `ServiceOwnership`, `ServiceDependency` (rejects self-dependencies), `Incident` (`^INC-[0-9]{4,8}$`), `Runbook` (semver `X.Y.Z`, min content 20 chars), `OperationalPolicy`. All slug identifiers enforce `^[a-z0-9]+(?:-[a-z0-9]+)*$` (2-64 chars).
- `errors.py`: `AcmeCloudError`, `ProviderInputError`, `UntrustedOntologyError`, `OntologyValidationError`.

## 2. Deterministic Providers & Limitations (`providers/`)

- `DeterministicLLMProvider`: offline fixture-backed lookup stub (`is_test_stub = True`) with zero network calls or randomness. Raises `ProviderInputError` on empty/whitespace prompts.
- `DeterministicEmbeddingProvider`: SHA-256 projection into L2-normalized vectors (`dimensions >= 4`, `is_test_stub = True`, `is_semantic = False`). **Limitation**: Hash vectors provide deterministic reproducibility for unit tests ONLY and carry zero semantic retrieval capability.

## 3. Deterministic Policy Rules (`policies/evaluator.py`)

`DeterministicPolicyEvaluator` enforces closed-world deny-by-default authorization:
- Unknown `actor_role` values or unauthorized role-action pairs are denied.
- Write/escalation actions (`CREATE_INCIDENT`, `UPDATE_INCIDENT`, `ESCALATE_INCIDENT`) require `human_approved=True` and a non-empty `approval_ticket_id`.
- `SEV1` incidents and `CRITICAL`-service `SEV2` incidents set `requires_escalation=True`.

## 4. RDF/OWL Ontology, SHACL & SPARQL (`knowledge/ontology/`)

- **Classes & Relationships** (`acmecloud.ttl`): `acme:Service`, `acme:Team`, `acme:Role`, `acme:SeverityLevel`; `acme:ownedBy`, `acme:dependsOn`, `acme:hasPrimaryRole`, `acme:hasEscalationRole`, `acme:hasCriticality`, `acme:serviceId`, `acme:teamId`, `acme:roleId`.
- **SHACL Shapes** (`shapes.ttl`): `ServiceShape`, `TeamShape`, `RoleShape` enforce required identifiers (`minCount 1`, `maxCount 1`), valid `hasCriticality` enum values (`CRITICAL|HIGH|MEDIUM|LOW`), and `ownedBy` / `hasPrimaryRole` / `hasEscalationRole` types.
- **Security Guardrails** (`loader.py`): `load_ontology_graph` enforces `allowed_root` containment (blocking path traversal and symlink escapes), `max_bytes` caps, offline-only parsing (`inference="none"`), and rejects any `owl:imports` directive with `UntrustedOntologyError`.
- **SPARQL Queries**: `query_service_owner`, `query_service_dependencies`, and `query_team_services` use parameterized `initBindings`.

## 5. Synthetic Dataset & Runbooks (`data/`)

`load_acmecloud_dataset()` provides 3 services (`payment-api`, `checkout-api`, `ledger-db`), 2 teams (`payments-team`, `platform-team`), 4 roles, 3 ownership records (1-to-1 with `acmecloud.ttl`), 3 service dependencies, 3 sample incidents, 1 operational policy, and 3 Markdown runbooks under `data/runbooks/`.

## 6. Executable Agent & Running Tests (`Step 1`)

- **MCP Servers (`mcp_servers/`)**: `service_registry_mcp` (port `8102`) and `incident_mcp` (port `8101`), bearer-authenticated via `StaticTokenVerifier` with `incident:write` scope enforcement, token subject role binding, closed-world policy validation, single-use HMAC `ApprovalReceipt` verification, and payload-locked `idempotency_key` enforcement.
- **MCP Client (`mcp_client/client.py`)**: `AcmeMCPClient` using `httpx2` with `trust_env=False`, `connect <= 5.0s`, `read <= 15.0s`, bounded retries (`<= 2`) for safe read tools only (zero automatic retries on writes).
- **LangGraph Workflow (`agent/workflow.py`)**: 7-node `StateGraph` backed by non-durable `MemorySaver` (`intake -> classify_intent -> retrieve_knowledge -> evaluate_policy -> human_approval [interrupt()] -> execute_mcp_action -> record_result`) with `action_digest` verification on `Command(resume=...)`.
- **FastAPI & CLI (`api/app.py`, `cli.py`)**: `/health`, `/run`, `/approve`, Swagger `/docs` (disabled in `production`), and `acmecloud run-incident` / `acmecloud serve`.

```powershell
uv sync --locked --all-packages --link-mode=copy
uv run ruff check .
uv run ruff format --check .
uv run mypy packages reference_app tests
uv run pytest tests/ --basetemp=.pytest_tmp -v
```
