from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from acmecloud_ops_agent.data.fixtures import (
    get_default_ontology_paths,
    load_acmecloud_dataset,
)
from acmecloud_ops_agent.domain.enums import ActionType, IncidentSeverity, OperationalRoleName
from acmecloud_ops_agent.domain.errors import AuthorizationError
from acmecloud_ops_agent.knowledge.ontology.loader import (
    load_ontology_graph,
    query_service_dependencies,
    query_service_owner,
    validate_ontology_conformance,
)
from acmecloud_ops_agent.knowledge.rag import DeterministicRunbookRetriever
from acmecloud_ops_agent.policies.evaluator import (
    DeterministicPolicyEvaluator,
    PolicyEvaluationRequest,
)
from acmecloud_ops_agent.security.auth import issue_approval_receipt, verify_approval_receipt
from impactmap.core.enums import (
    ArtifactType,
    Certainty,
    CoverageStatus,
    Provenance,
    RelationshipType,
)
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    DiscoveredArtifact,
    DiscoveredEdge,
    DiscoveryWarning,
)
from impactmap.core.security import canonical_sha256
from impactmap.evaluation.benchmark import (
    GoldenCaseSpec,
    MutationScenarioSpec,
    SplitMetricsSummary,
    evaluate_mutation_scenarios,
)

pytestmark = pytest.mark.regression

_REPO_ROOT = Path(__file__).resolve().parents[2]
_GOLDEN_PATH = _REPO_ROOT / "benchmark" / "golden_cases" / "acmecloud_golden_cases.json"
_DEV_MUTATIONS_PATH = (
    _REPO_ROOT / "benchmark" / "mutations" / "dev" / "acmecloud_mutations_dev.json"
)
_HELD_OUT_MUTATIONS_PATH = (
    _REPO_ROOT / "benchmark" / "mutations" / "held_out" / "acmecloud_mutations_held_out.json"
)
_SIGNING_KEY = "benchmark-regression-signing-key-32c"


def _load_golden_cases() -> list[GoldenCaseSpec]:
    raw: dict[str, Any] = json.loads(_GOLDEN_PATH.read_text(encoding="utf-8"))
    cases = [GoldenCaseSpec.model_validate(item) for item in raw["golden_cases"]]
    assert len(cases) == 16
    assert [c.case_id for c in cases] == [f"GC-{idx:02d}" for idx in range(1, 17)]
    return cases


def _load_mutations(
    path: Path, expected_split: str, expected_count: int
) -> list[MutationScenarioSpec]:
    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    assert raw["split"] == expected_split
    specs = [MutationScenarioSpec.model_validate(item) for item in raw["mutations"]]
    assert len(specs) == expected_count
    assert all(s.split == expected_split for s in specs)
    return specs


def test_acmecloud_golden_cases_offline_execution() -> None:
    golden_cases = _load_golden_cases()
    dataset = load_acmecloud_dataset()
    policy = dataset.policies[0]
    evaluator = DeterministicPolicyEvaluator(policy)
    retriever = DeterministicRunbookRetriever(dataset.runbooks)

    ontology_path, shapes_path = get_default_ontology_paths()
    data_graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    shapes_graph = load_ontology_graph(shapes_path, allowed_root=shapes_path.parent)

    service_by_id = {svc.service_id: svc for svc in dataset.services}

    for case in golden_cases:
        svc = service_by_id[case.service_id]
        severity = IncidentSeverity(case.proposed_severity)

        # 1. Ontology / SPARQL / SHACL checks when ontology or SHACL is referenced
        if "ontology:acmecloud" in case.expected_knowledge_sources:
            owner = query_service_owner(data_graph, case.service_id)
            assert owner is not None, f"{case.case_id}: missing ontology owner"
            assert owner["team_id"] == svc.owner_team_id

        if "shacl_shape:shapes" in case.expected_knowledge_sources:
            conformance = validate_ontology_conformance(data_graph, shapes_graph=shapes_graph)
            assert conformance.conforms is True
            assert conformance.violation_count == 0
            assert case.expected_final_status == "SHACL_CONFORMS"

        if case.expected_final_status == "ROUTED_PAYMENTS_TEAM":
            owner = query_service_owner(data_graph, case.service_id)
            assert owner is not None and owner["team_id"] == "payments-team"

        if case.expected_final_status == "ROUTED_PLATFORM_TEAM":
            owner = query_service_owner(data_graph, case.service_id)
            assert owner is not None and owner["team_id"] == "platform-team"

        if case.expected_final_status == "DEPS_VERIFIED":
            checkout_deps = {
                item["service_id"]
                for item in query_service_dependencies(data_graph, "checkout-api")
            }
            payment_deps = {
                item["service_id"] for item in query_service_dependencies(data_graph, "payment-api")
            }
            assert "payment-api" in checkout_deps
            assert "ledger-db" in checkout_deps
            assert "ledger-db" in payment_deps

        # 2. Deterministic RAG retrieval checks
        doc_sources = [s for s in case.expected_knowledge_sources if s.startswith("document:")]
        if doc_sources:
            expected_doc_id = doc_sources[0].split(":", 1)[1]
            chunks = retriever.retrieve(
                case.incident_query,
                service_id=case.service_id,
                top_k=1,
            )
            assert len(chunks) == 1
            assert chunks[0].document_id == expected_doc_id

        # 3. Deterministic policy & approval receipt checks
        if case.case_id == "GC-10":
            denied_create = evaluator.evaluate(
                PolicyEvaluationRequest(
                    actor_role=case.actor_role,
                    action=ActionType.CREATE_INCIDENT,
                    severity=severity,
                    service_criticality=svc.criticality,
                    human_approved=True,
                    approval_ticket_id="APR-GC10",
                )
            )
            assert denied_create.allowed is False
            allowed_update = evaluator.evaluate(
                PolicyEvaluationRequest(
                    actor_role=case.actor_role,
                    action=ActionType.UPDATE_INCIDENT,
                    severity=severity,
                    service_criticality=svc.criticality,
                    human_approved=True,
                    approval_ticket_id="APR-GC10",
                )
            )
            assert allowed_update.allowed is True
            assert allowed_update.requires_human_approval is True
        elif case.case_id == "GC-16":
            orig_payload = {
                "service_id": case.service_id,
                "severity": case.proposed_severity,
                "title": "Payment outage",
                "idempotency_key": "idem-gc16",
            }
            receipt = issue_approval_receipt(
                tool_name="create_incident",
                payload=orig_payload,
                approver_id="cmd-1",
                approver_role=OperationalRoleName(case.approver_role),
                approval_ticket_id="APR-GC16",
                signing_key=_SIGNING_KEY,
                now_ts=1_700_000_000,
            )
            tampered_payload = dict(orig_payload, severity="SEV4")
            with pytest.raises(AuthorizationError):
                verify_approval_receipt(
                    receipt,
                    tool_name="create_incident",
                    payload=tampered_payload,
                    signing_key=_SIGNING_KEY,
                    now_ts=1_700_000_010,
                )
            rejected_decision = evaluator.evaluate(
                PolicyEvaluationRequest(
                    actor_role=case.actor_role,
                    action=ActionType.CREATE_INCIDENT,
                    severity=severity,
                    service_criticality=svc.criticality,
                    human_approved=False,
                )
            )
            assert rejected_decision.allowed is False
            assert rejected_decision.requires_human_approval is True
        elif case.expected_final_status == "COMPLETED":
            decision = evaluator.evaluate(
                PolicyEvaluationRequest(
                    actor_role=case.actor_role,
                    action=ActionType.CREATE_INCIDENT,
                    severity=severity,
                    service_criticality=svc.criticality,
                    human_approved=(case.approval_action == "APPROVE"),
                    approval_ticket_id=f"APR-{case.case_id}",
                )
            )
            assert decision.allowed is True
            assert decision.requires_human_approval is case.expected_approval_required
        elif case.expected_final_status == "REJECTED":
            decision = evaluator.evaluate(
                PolicyEvaluationRequest(
                    actor_role=case.actor_role,
                    action=ActionType.CREATE_INCIDENT,
                    severity=severity,
                    service_criticality=svc.criticality,
                    human_approved=False,
                )
            )
            assert decision.allowed is False
            assert decision.requires_human_approval is True
        elif case.expected_final_status == "DENIED_BY_POLICY":
            decision = evaluator.evaluate(
                PolicyEvaluationRequest(
                    actor_role=case.actor_role,
                    action=ActionType.CREATE_INCIDENT,
                    severity=severity,
                    service_criticality=svc.criticality,
                    human_approved=False,
                )
            )
            assert decision.allowed is False


def _mcp_tool_payload(
    *,
    description: str,
    required: list[str],
    properties: dict[str, Any],
    destructive_hint: bool = False,
    read_only_hint: bool = False,
) -> dict[str, Any]:
    return {
        "description": description,
        "annotations": {
            "readOnlyHint": read_only_hint,
            "destructiveHint": destructive_hint,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": required,
            "properties": properties,
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "status": {"type": "string"},
                "result": {"type": "string"},
            },
        },
    }


def _build_acmecloud_base_discovery(golden_cases: list[GoldenCaseSpec]) -> ArtifactDiscoveryResult:
    create_incident_payload = _mcp_tool_payload(
        description="Create an operational incident.",
        required=["service_id", "title", "severity"],
        properties={
            "service_id": {"type": "string"},
            "title": {"type": "string"},
            "severity": {"type": "string"},
        },
    )
    update_incident_payload = _mcp_tool_payload(
        description="Update an existing operational incident.",
        required=["incident_id", "status"],
        properties={
            "incident_id": {"type": "string"},
            "status": {"type": "string"},
        },
        destructive_hint=False,
    )
    get_service_payload = _mcp_tool_payload(
        description="Fetch AcmeCloud service metadata.",
        required=["service_id"],
        properties={"service_id": {"type": "string"}},
        read_only_hint=True,
    )
    get_service_owner_payload = _mcp_tool_payload(
        description="Lookup team ownership for a service.",
        required=["service_id"],
        properties={"service_id": {"type": "string"}},
        read_only_hint=True,
    )
    get_service_deps_payload = _mcp_tool_payload(
        description="Lookup service dependencies.",
        required=["service_id"],
        properties={"service_id": {"type": "string", "minLength": 2}},
        read_only_hint=True,
    )

    artifacts: list[DiscoveredArtifact] = [
        DiscoveredArtifact(
            artifact_key="workflow:incident_triage",
            artifact_type=ArtifactType.WORKFLOW,
            display_name="incident_triage",
            content_hash=canonical_sha256({"wf": "incident_triage", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/workflow.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow:escalation_routing",
            artifact_type=ArtifactType.WORKFLOW,
            display_name="escalation_routing",
            content_hash=canonical_sha256({"wf": "escalation_routing", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/escalation.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow:policy_audit",
            artifact_type=ArtifactType.WORKFLOW,
            display_name="policy_audit",
            content_hash=canonical_sha256({"wf": "policy_audit", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/policies/audit.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:workflow/retrieve_knowledge",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="retrieve_knowledge",
            content_hash=canonical_sha256({"node": "retrieve_knowledge", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/workflow.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:workflow/evaluate_policy",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="evaluate_policy",
            content_hash=canonical_sha256({"node": "evaluate_policy", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/workflow.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:workflow/human_approval",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="human_approval",
            content_hash=canonical_sha256({"node": "human_approval", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/workflow.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:workflow/execute_mcp_action",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="execute_mcp_action",
            content_hash=canonical_sha256({"node": "execute_mcp_action", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/workflow.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:workflow/record_result",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="record_result",
            content_hash=canonical_sha256({"node": "record_result", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/workflow.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:escalation_routing/route",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="route",
            content_hash=canonical_sha256({"node": "escalation_route", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/escalation.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:policy_audit/evaluate_policy_audit",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="evaluate_policy_audit",
            content_hash=canonical_sha256({"node": "evaluate_policy_audit", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/policies/audit.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="mcp_tool:incident_mcp/create_incident",
            artifact_type=ArtifactType.MCP_TOOL,
            display_name="create_incident",
            content_hash=canonical_sha256(create_incident_payload),
            source_path="reference_app/acmecloud_ops_agent/schemas/incident_mcp.json",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            structured_payload=create_incident_payload,
        ),
        DiscoveredArtifact(
            artifact_key="mcp_tool:incident_mcp/update_incident",
            artifact_type=ArtifactType.MCP_TOOL,
            display_name="update_incident",
            content_hash=canonical_sha256(update_incident_payload),
            source_path="reference_app/acmecloud_ops_agent/schemas/incident_mcp.json",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            structured_payload=update_incident_payload,
        ),
        DiscoveredArtifact(
            artifact_key="mcp_tool:service_registry_mcp/get_service",
            artifact_type=ArtifactType.MCP_TOOL,
            display_name="get_service",
            content_hash=canonical_sha256(get_service_payload),
            source_path="reference_app/acmecloud_ops_agent/schemas/service_registry_mcp.json",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            structured_payload=get_service_payload,
        ),
        DiscoveredArtifact(
            artifact_key="mcp_tool:service_registry_mcp/get_service_owner",
            artifact_type=ArtifactType.MCP_TOOL,
            display_name="get_service_owner",
            content_hash=canonical_sha256(get_service_owner_payload),
            source_path="reference_app/acmecloud_ops_agent/schemas/service_registry_mcp.json",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            structured_payload=get_service_owner_payload,
        ),
        DiscoveredArtifact(
            artifact_key="mcp_tool:service_registry_mcp/get_service_dependencies",
            artifact_type=ArtifactType.MCP_TOOL,
            display_name="get_service_dependencies",
            content_hash=canonical_sha256(get_service_deps_payload),
            source_path="reference_app/acmecloud_ops_agent/schemas/service_registry_mcp.json",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            structured_payload=get_service_deps_payload,
        ),
        DiscoveredArtifact(
            artifact_key="policy:default",
            artifact_type=ArtifactType.POLICY,
            display_name="default_policy",
            content_hash=canonical_sha256({"policy": "default", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/policies/evaluator.py",
            provenance=Provenance.DECLARED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="rag_source:runbooks_index",
            artifact_type=ArtifactType.RAG_SOURCE,
            display_name="runbooks_index",
            content_hash=canonical_sha256({"rag": "runbooks_index", "chunk_size": 512}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/knowledge/rag/retriever.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="document:rb-payment-api-001",
            artifact_type=ArtifactType.DOCUMENT,
            display_name="rb-payment-api-001.md",
            content_hash=canonical_sha256({"doc": "rb-payment-api-001", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/data/runbooks/rb-payment-api-001.md",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="document:rb-checkout-api-001",
            artifact_type=ArtifactType.DOCUMENT,
            display_name="rb-checkout-api-001.md",
            content_hash=canonical_sha256({"doc": "rb-checkout-api-001", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/data/runbooks/rb-checkout-api-001.md",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="document:rb-ledger-db-001",
            artifact_type=ArtifactType.DOCUMENT,
            display_name="rb-ledger-db-001.md",
            content_hash=canonical_sha256({"doc": "rb-ledger-db-001", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/data/runbooks/rb-ledger-db-001.md",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="ontology:acmecloud",
            artifact_type=ArtifactType.ONTOLOGY,
            display_name="acmecloud.ttl",
            content_hash=canonical_sha256({"ontology": "acmecloud", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/knowledge/ontology/acmecloud.ttl",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="shacl_shape:shapes",
            artifact_type=ArtifactType.SHACL_SHAPE,
            display_name="shapes.ttl",
            content_hash=canonical_sha256({"shacl": "shapes", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/knowledge/ontology/shapes.ttl",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredArtifact(
            artifact_key="prompt:triage_system_prompt",
            artifact_type=ArtifactType.PROMPT,
            display_name="triage_system_prompt",
            content_hash=canonical_sha256({"prompt": "triage_system_prompt", "v": 1}),
            source_path="reference_app/acmecloud_ops_agent/src/acmecloud_ops_agent/agent/prompts.py",
            provenance=Provenance.DECLARED,
            certainty=Certainty.CERTAIN,
        ),
    ]

    for gc in golden_cases:
        nodeid = f"tests/regression/test_acmecloud_benchmark_suite.py::test_{gc.case_id.lower()}"
        artifacts.append(
            DiscoveredArtifact(
                artifact_key=f"eval_case:{gc.case_id}",
                artifact_type=ArtifactType.EVALUATION_CASE,
                display_name=gc.case_id,
                content_hash=canonical_sha256({"eval": gc.case_id}),
                provenance=Provenance.DECLARED,
                certainty=Certainty.CERTAIN,
                structured_payload={"pytest_nodeid": nodeid},
            )
        )

    def _edge(src: str, rel: RelationshipType, tgt: str) -> DiscoveredEdge:
        return DiscoveredEdge(
            source_key=src,
            relationship_type=rel,
            target_key=tgt,
            provenance=Provenance.DECLARED,
            certainty=Certainty.CERTAIN,
        )

    edges: list[DiscoveredEdge] = [
        # workflow:incident_triage -> nodes
        _edge(
            "workflow:incident_triage",
            RelationshipType.HAS_NODE,
            "workflow_node:workflow/retrieve_knowledge",
        ),
        _edge(
            "workflow:incident_triage",
            RelationshipType.HAS_NODE,
            "workflow_node:workflow/evaluate_policy",
        ),
        _edge(
            "workflow:incident_triage",
            RelationshipType.HAS_NODE,
            "workflow_node:workflow/human_approval",
        ),
        _edge(
            "workflow:incident_triage",
            RelationshipType.HAS_NODE,
            "workflow_node:workflow/execute_mcp_action",
        ),
        _edge(
            "workflow:incident_triage",
            RelationshipType.HAS_NODE,
            "workflow_node:workflow/record_result",
        ),
        # incident_triage dependencies
        _edge(
            "workflow_node:workflow/retrieve_knowledge",
            RelationshipType.CALLS,
            "mcp_tool:service_registry_mcp/get_service",
        ),
        _edge(
            "workflow_node:workflow/retrieve_knowledge",
            RelationshipType.CALLS,
            "mcp_tool:service_registry_mcp/get_service_owner",
        ),
        _edge(
            "workflow_node:workflow/retrieve_knowledge",
            RelationshipType.CALLS,
            "mcp_tool:service_registry_mcp/get_service_dependencies",
        ),
        _edge(
            "workflow_node:workflow/retrieve_knowledge",
            RelationshipType.RETRIEVES_FROM,
            "rag_source:runbooks_index",
        ),
        _edge(
            "workflow_node:workflow/retrieve_knowledge",
            RelationshipType.RETRIEVES_FROM,
            "document:rb-payment-api-001",
        ),
        _edge(
            "workflow_node:workflow/retrieve_knowledge",
            RelationshipType.RETRIEVES_FROM,
            "document:rb-checkout-api-001",
        ),
        _edge(
            "workflow_node:workflow/retrieve_knowledge",
            RelationshipType.RETRIEVES_FROM,
            "document:rb-ledger-db-001",
        ),
        _edge(
            "workflow_node:workflow/retrieve_knowledge",
            RelationshipType.USES_ONTOLOGY,
            "ontology:acmecloud",
        ),
        _edge(
            "workflow_node:workflow/evaluate_policy",
            RelationshipType.USES_ONTOLOGY,
            "policy:default",
        ),
        _edge(
            "workflow_node:workflow/execute_mcp_action",
            RelationshipType.CALLS,
            "mcp_tool:incident_mcp/create_incident",
        ),
        _edge(
            "workflow_node:workflow/record_result",
            RelationshipType.USES_PROMPT,
            "prompt:triage_system_prompt",
        ),
        # workflow:escalation_routing -> node -> dependencies
        _edge(
            "workflow:escalation_routing",
            RelationshipType.HAS_NODE,
            "workflow_node:escalation_routing/route",
        ),
        _edge(
            "workflow_node:escalation_routing/route",
            RelationshipType.CALLS,
            "mcp_tool:service_registry_mcp/get_service_owner",
        ),
        _edge(
            "workflow_node:escalation_routing/route",
            RelationshipType.CALLS,
            "mcp_tool:service_registry_mcp/get_service_dependencies",
        ),
        _edge(
            "workflow_node:escalation_routing/route",
            RelationshipType.USES_ONTOLOGY,
            "ontology:acmecloud",
        ),
        # workflow:policy_audit -> node -> dependencies
        _edge(
            "workflow:policy_audit",
            RelationshipType.HAS_NODE,
            "workflow_node:policy_audit/evaluate_policy_audit",
        ),
        _edge(
            "workflow_node:policy_audit/evaluate_policy_audit",
            RelationshipType.CALLS,
            "mcp_tool:incident_mcp/update_incident",
        ),
        _edge(
            "workflow_node:policy_audit/evaluate_policy_audit",
            RelationshipType.USES_ONTOLOGY,
            "policy:default",
        ),
        _edge(
            "workflow_node:policy_audit/evaluate_policy_audit",
            RelationshipType.USES_ONTOLOGY,
            "ontology:acmecloud",
        ),
        _edge(
            "workflow_node:policy_audit/evaluate_policy_audit",
            RelationshipType.USES_ONTOLOGY,
            "shacl_shape:shapes",
        ),
        # Evaluation coverage edges (COVERED_BY)
        _edge("workflow:incident_triage", RelationshipType.COVERED_BY, "eval_case:GC-01"),
        _edge(
            "workflow_node:workflow/evaluate_policy", RelationshipType.COVERED_BY, "eval_case:GC-01"
        ),
        _edge(
            "workflow_node:workflow/evaluate_policy", RelationshipType.COVERED_BY, "eval_case:GC-05"
        ),
        _edge(
            "workflow_node:workflow/human_approval", RelationshipType.COVERED_BY, "eval_case:GC-01"
        ),
        _edge(
            "workflow_node:workflow/human_approval", RelationshipType.COVERED_BY, "eval_case:GC-05"
        ),
        _edge(
            "workflow_node:workflow/human_approval", RelationshipType.COVERED_BY, "eval_case:GC-16"
        ),
        _edge(
            "mcp_tool:incident_mcp/create_incident", RelationshipType.COVERED_BY, "eval_case:GC-01"
        ),
        _edge(
            "mcp_tool:incident_mcp/create_incident", RelationshipType.COVERED_BY, "eval_case:GC-02"
        ),
        _edge(
            "mcp_tool:service_registry_mcp/get_service_owner",
            RelationshipType.COVERED_BY,
            "eval_case:GC-08",
        ),
        _edge(
            "mcp_tool:incident_mcp/update_incident", RelationshipType.COVERED_BY, "eval_case:GC-10"
        ),
        _edge(
            "mcp_tool:service_registry_mcp/get_service",
            RelationshipType.COVERED_BY,
            "eval_case:GC-01",
        ),
        _edge(
            "mcp_tool:service_registry_mcp/get_service_dependencies",
            RelationshipType.COVERED_BY,
            "eval_case:GC-03",
        ),
        _edge(
            "mcp_tool:service_registry_mcp/get_service_dependencies",
            RelationshipType.COVERED_BY,
            "eval_case:GC-14",
        ),
        _edge("policy:default", RelationshipType.COVERED_BY, "eval_case:GC-06"),
        _edge("policy:default", RelationshipType.COVERED_BY, "eval_case:GC-07"),
        _edge("document:rb-payment-api-001", RelationshipType.COVERED_BY, "eval_case:GC-11"),
        _edge("document:rb-checkout-api-001", RelationshipType.COVERED_BY, "eval_case:GC-12"),
        _edge("document:rb-ledger-db-001", RelationshipType.COVERED_BY, "eval_case:GC-13"),
        _edge("rag_source:runbooks_index", RelationshipType.COVERED_BY, "eval_case:GC-11"),
        _edge("rag_source:runbooks_index", RelationshipType.COVERED_BY, "eval_case:GC-13"),
        _edge("ontology:acmecloud", RelationshipType.COVERED_BY, "eval_case:GC-08"),
        _edge("ontology:acmecloud", RelationshipType.COVERED_BY, "eval_case:GC-14"),
        _edge("ontology:acmecloud", RelationshipType.COVERED_BY, "eval_case:GC-15"),
        _edge("shacl_shape:shapes", RelationshipType.COVERED_BY, "eval_case:GC-15"),
        _edge("prompt:triage_system_prompt", RelationshipType.COVERED_BY, "eval_case:GC-01"),
    ]

    return ArtifactDiscoveryResult(artifacts=artifacts, edges=edges)


def _mutate_discovery_for_spec(
    base: ArtifactDiscoveryResult,
    spec: MutationScenarioSpec,
) -> tuple[ArtifactDiscoveryResult, list[str] | None]:
    cand = copy.deepcopy(base)
    if spec.changed_artifact_key == "pyproject.toml":
        return cand, ["pyproject.toml"]

    by_key = {a.artifact_key: a for a in cand.artifacts}
    target = by_key[spec.changed_artifact_key]

    if spec.mutation_id == "MUT-DEV-01":
        payload = copy.deepcopy(target.structured_payload)
        payload["input_schema"]["properties"]["escalation_channel"] = {"type": "string"}
        payload["input_schema"]["required"].append("escalation_channel")
        target.structured_payload = payload
        target.content_hash = canonical_sha256(payload)
    elif spec.mutation_id == "MUT-DEV-02":
        payload = copy.deepcopy(target.structured_payload)
        payload["description"] = "Clarified owner lookup description."
        target.structured_payload = payload
        target.content_hash = canonical_sha256(payload)
    elif spec.mutation_id == "MUT-DEV-03":
        payload = copy.deepcopy(target.structured_payload)
        payload["annotations"]["destructiveHint"] = True
        target.structured_payload = payload
        target.content_hash = canonical_sha256(payload)
    elif spec.mutation_id == "MUT-DEV-04":
        payload = copy.deepcopy(target.structured_payload)
        payload["input_schema"]["properties"]["include_tags"] = {"type": "boolean"}
        target.structured_payload = payload
        target.content_hash = canonical_sha256(payload)
    elif spec.mutation_id == "MUT-HO-01":
        payload = copy.deepcopy(target.structured_payload)
        payload["input_schema"]["properties"]["service_id"]["minLength"] = 12
        target.structured_payload = payload
        target.content_hash = canonical_sha256(payload)
    elif spec.mutation_id == "MUT-DEV-10":
        target.coverage_status = CoverageStatus.PARTIAL
        target.discovery_warnings = [
            DiscoveryWarning(
                code="DYNAMIC_COMMAND_GOTO",
                message="Dynamic Command(goto=...) routing requires full fallback",
                artifact_key=target.artifact_key,
            )
        ]
        target.content_hash = canonical_sha256({"mutated": spec.mutation_id})
        cand.warnings.append(target.discovery_warnings[0])
    else:
        target.content_hash = canonical_sha256({"mutated": spec.mutation_id})

    return cand, None


def _assert_split_metrics(split_name: str, summary: SplitMetricsSummary) -> None:
    print(
        f"[BENCHMARK {split_name}] count={summary.mutation_count} "
        f"precision={summary.affected_workflow_precision} "
        f"recall={summary.affected_workflow_recall} "
        f"depth_acc={summary.direct_vs_transitive_accuracy} "
        f"reg_detect={summary.seeded_regression_detection_rate} "
        f"attr_acc={summary.attribution_accuracy} "
        f"reduction_overall={summary.test_reduction_overall} "
        f"reduction_non_fb={summary.test_reduction_non_fallback}"
    )
    assert summary.affected_workflow_precision >= 0.9
    assert summary.affected_workflow_recall == 1.0
    assert summary.direct_vs_transitive_accuracy == 1.0
    assert summary.fallback_accuracy == 1.0
    assert summary.seeded_regression_detection_rate == 1.0
    assert summary.attribution_accuracy == 1.0
    assert summary.test_reduction_non_fallback > 0.0


def test_acmecloud_controlled_mutations_dev_and_held_out() -> None:
    golden_cases = _load_golden_cases()
    base_discovery = _build_acmecloud_base_discovery(golden_cases)

    dev_specs = _load_mutations(_DEV_MUTATIONS_PATH, "dev", 13)
    held_out_specs = _load_mutations(_HELD_OUT_MUTATIONS_PATH, "held_out", 5)

    dev_pairs = [(spec, *_mutate_discovery_for_spec(base_discovery, spec)) for spec in dev_specs]
    held_out_pairs = [
        (spec, *_mutate_discovery_for_spec(base_discovery, spec)) for spec in held_out_specs
    ]

    dev_summary = evaluate_mutation_scenarios(
        base_discovery=base_discovery,
        mutated_pairs=dev_pairs,
        total_golden_cases=len(golden_cases),
    )
    assert dev_summary.mutation_count == 13
    _assert_split_metrics("dev", dev_summary)

    held_out_summary = evaluate_mutation_scenarios(
        base_discovery=base_discovery,
        mutated_pairs=held_out_pairs,
        total_golden_cases=len(golden_cases),
    )
    assert held_out_summary.mutation_count == 5
    _assert_split_metrics("held_out", held_out_summary)
