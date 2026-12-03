from __future__ import annotations

import socket
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
from acmecloud_ops_agent.data.fixtures import get_default_ontology_paths
from acmecloud_ops_agent.domain.enums import (
    ActionType,
    IncidentSeverity,
    IncidentStatus,
    OperationalRoleName,
    ServiceCriticality,
)
from acmecloud_ops_agent.domain.errors import ProviderInputError, UntrustedOntologyError
from acmecloud_ops_agent.domain.models import Incident, OperationalPolicy, Runbook, Service
from acmecloud_ops_agent.knowledge.ontology.loader import (
    load_ontology_graph,
    validate_ontology_conformance,
)
from acmecloud_ops_agent.policies.evaluator import (
    DeterministicPolicyEvaluator,
    PolicyEvaluationRequest,
)
from acmecloud_ops_agent.providers.deterministic.stubs import (
    DeterministicEmbeddingProvider,
    DeterministicLLMProvider,
)
from pydantic import ValidationError
from rdflib import OWL, Graph, URIRef

pytestmark = pytest.mark.security


def _block_all_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Network call blocked by security test")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    monkeypatch.setattr(httpx, "Client", _deny)
    monkeypatch.setattr(httpx, "AsyncClient", _deny)
    monkeypatch.setattr(httpx, "get", _deny)
    monkeypatch.setattr(httpx, "post", _deny)


@pytest.mark.parametrize(
    "owl_import_uri",
    [
        "http://evil.example.com/payload.ttl",
        "https://evil.example.com/payload.owl",
        "file:///etc/passwd",
        "./relative-import.ttl",
    ],
)
def test_ontology_loader_blocks_owl_imports_and_makes_no_network_calls(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    owl_import_uri: str,
) -> None:
    _block_all_network(monkeypatch)
    ttl_payload = f"""
    @prefix owl: <http://www.w3.org/2002/07/owl#> .
    @prefix ex: <https://acmecloud.example/ns#> .
    <https://acmecloud.example/doc> a owl:Ontology ;
        owl:imports <{owl_import_uri}> .
    ex:svc a ex:Service .
    """
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(ttl_payload)

    ttl_path = tmp_path / "untrusted.ttl"
    ttl_path.write_text(ttl_payload, encoding="utf-8")
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(ttl_path, allowed_root=tmp_path)


def test_ontology_loader_blocks_path_traversal_outside_allowed_root(tmp_path: Path) -> None:
    allowed_dir = tmp_path / "allowed"
    outside_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    outside_dir.mkdir()

    outside_file = outside_dir / "outside.ttl"
    outside_file.write_text(
        "@prefix ex: <https://acmecloud.example/ns#> .\nex:a a ex:B .\n",
        encoding="utf-8",
    )

    escaped_path = allowed_dir / ".." / "outside" / "outside.ttl"
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(escaped_path, allowed_root=allowed_dir)


def test_ontology_loader_blocks_symlink_escape_outside_allowed_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allowed_dir = tmp_path / "allowed"
    outside_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    outside_dir.mkdir()

    outside_file = outside_dir / "secret.ttl"
    outside_file.write_text(
        "@prefix ex: <https://acmecloud.example/ns#> .\nex:a a ex:B .\n",
        encoding="utf-8",
    )
    symlink_path = allowed_dir / "escape.ttl"

    try:
        symlink_path.symlink_to(outside_file)
    except OSError:
        symlink_path.write_text(outside_file.read_text(encoding="utf-8"), encoding="utf-8")
        orig_is_symlink = Path.is_symlink
        orig_resolve = Path.resolve

        def _fake_is_symlink(self: Path) -> bool:
            if self == symlink_path:
                return True
            return orig_is_symlink(self)

        def _fake_resolve(self: Path, strict: bool = False) -> Path:
            if self == symlink_path:
                return outside_file
            return orig_resolve(self, strict=strict)

        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
        monkeypatch.setattr(Path, "resolve", _fake_resolve)

    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(symlink_path, allowed_root=allowed_dir)


def test_ontology_loader_enforces_byte_size_cap(tmp_path: Path) -> None:
    ttl_path = tmp_path / "oversize.ttl"
    ttl_path.write_text(
        "@prefix ex: <https://acmecloud.example/ns#> .\n"
        + "\n".join(f'ex:svc-{i} a ex:Service ; ex:serviceId "svc-{i}" .' for i in range(20)),
        encoding="utf-8",
    )
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(ttl_path, max_bytes=128, allowed_root=tmp_path)


def test_default_ontology_validation_uses_zero_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_all_network(monkeypatch)
    ontology_path, shapes_path = get_default_ontology_paths()
    data_graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    shapes_graph = load_ontology_graph(shapes_path, allowed_root=shapes_path.parent)
    result = validate_ontology_conformance(data_graph, shapes_graph=shapes_graph)
    assert result.conforms is True


def test_policy_evaluator_fails_closed_for_unknown_and_unauthorized_roles() -> None:
    policy = OperationalPolicy(
        policy_id="strict-sec-policy",
        name="Strict Security Policy",
        description="Deny by default for unknown or unauthorized roles.",
        escalation_severities=frozenset({IncidentSeverity.SEV1}),
        critical_service_escalation_severities=frozenset(
            {IncidentSeverity.SEV1, IncidentSeverity.SEV2}
        ),
        approval_required_actions=frozenset(
            {
                ActionType.CREATE_INCIDENT,
                ActionType.UPDATE_INCIDENT,
                ActionType.ESCALATE_INCIDENT,
            }
        ),
        role_permissions={
            OperationalRoleName.READ_ONLY_AUDITOR: frozenset(
                {ActionType.READ_INCIDENT, ActionType.READ_SERVICE}
            ),
            OperationalRoleName.ONCALL_ENGINEER: frozenset(
                {
                    ActionType.READ_INCIDENT,
                    ActionType.READ_SERVICE,
                    ActionType.CREATE_INCIDENT,
                }
            ),
        },
    )
    evaluator = DeterministicPolicyEvaluator(policy)

    for rogue_role in ("rogue_admin", "", "root", "incident_commander"):
        for action in ActionType:
            decision = evaluator.evaluate(
                PolicyEvaluationRequest(
                    actor_role=rogue_role,
                    action=action,
                    severity=IncidentSeverity.SEV1,
                    service_criticality=ServiceCriticality.CRITICAL,
                    human_approved=True,
                    approval_ticket_id="APR-999",
                )
            )
            assert decision.allowed is False

    for forbidden_action in (
        ActionType.CREATE_INCIDENT,
        ActionType.UPDATE_INCIDENT,
        ActionType.ESCALATE_INCIDENT,
    ):
        decision = evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role="read_only_auditor",
                action=forbidden_action,
                severity=IncidentSeverity.SEV1,
                service_criticality=ServiceCriticality.CRITICAL,
                human_approved=True,
                approval_ticket_id="APR-999",
            )
        )
        assert decision.allowed is False


def test_deterministic_providers_enforce_offline_stubs_and_fail_closed_inputs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_all_network(monkeypatch)
    llm = DeterministicLLMProvider()
    emb = DeterministicEmbeddingProvider()

    assert llm.is_test_stub is True
    assert emb.is_test_stub is True
    assert emb.is_semantic is False

    llm.generate("security check prompt")
    emb.embed_texts(["security check text"])

    with pytest.raises(ProviderInputError):
        llm.generate("   ")
    with pytest.raises(ProviderInputError):
        emb.embed_texts([])


@pytest.mark.parametrize(
    "malicious_id",
    [
        "../etc/passwd",
        "svc;drop-table",
        "svc\x00null",
        "svc/../../secret",
        "UPPERCASE-SVC",
    ],
)
def test_domain_models_reject_unsafe_slug_ids_and_extra_fields(malicious_id: str) -> None:
    with pytest.raises(ValidationError):
        Service(
            service_id=malicious_id,
            name="Unsafe Service",
            criticality=ServiceCriticality.HIGH,
            description="Should reject unsafe slug IDs.",
            owner_team_id="platform-core",
        )

    with pytest.raises(ValidationError):
        Incident.model_validate(
            {
                "incident_id": "INC-1001",
                "title": "Injected incident",
                "description": "Tests extra=forbid defense.",
                "service_id": "payments-api",
                "severity": IncidentSeverity.SEV2,
                "status": IncidentStatus.OPEN,
                "reported_by_role": "oncall_engineer",
                "created_at": datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC),
                "bypass_approval_gate": True,
            }
        )


def test_ontology_loader_requires_allowed_root_for_filesystem_paths(tmp_path: Path) -> None:
    ttl_path = tmp_path / "local.ttl"
    ttl_path.write_text(
        "@prefix ex: <https://acmecloud.example/ns#> .\nex:a a ex:B .\n",
        encoding="utf-8",
    )
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(ttl_path)


def test_validate_ontology_conformance_rejects_prebuilt_graphs_with_owl_imports() -> None:
    ontology_path, shapes_path = get_default_ontology_paths()
    clean_data = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    clean_shapes = load_ontology_graph(shapes_path, allowed_root=shapes_path.parent)

    evil_data = Graph()
    for triple in clean_data:
        evil_data.add(triple)
    evil_data.add(
        (
            URIRef("https://acmecloud.example/ontology/ops"),
            OWL.imports,
            URIRef("https://evil.example.com/injected.ttl"),
        )
    )
    with pytest.raises(UntrustedOntologyError):
        validate_ontology_conformance(evil_data, shapes_graph=clean_shapes)

    evil_shapes = Graph()
    for triple in clean_shapes:
        evil_shapes.add(triple)
    evil_shapes.add(
        (
            URIRef("https://acmecloud.example/ontology/shapes"),
            OWL.imports,
            URIRef("https://evil.example.com/injected-shapes.ttl"),
        )
    )
    with pytest.raises(UntrustedOntologyError):
        validate_ontology_conformance(clean_data, shapes_graph=evil_shapes)


def test_policy_rejects_malformed_control_char_and_oversized_ticket_ids() -> None:
    policy = OperationalPolicy(
        policy_id="ticket-sec-policy",
        name="Ticket Validation Policy",
        description="Ensures approval tickets reject control chars and excessive lengths.",
        escalation_severities=frozenset({IncidentSeverity.SEV1}),
        critical_service_escalation_severities=frozenset({IncidentSeverity.SEV1}),
        approval_required_actions=frozenset({ActionType.CREATE_INCIDENT}),
        role_permissions={
            OperationalRoleName.ONCALL_ENGINEER: frozenset({ActionType.CREATE_INCIDENT}),
        },
    )
    evaluator = DeterministicPolicyEvaluator(policy)

    with pytest.raises(ValidationError):
        PolicyEvaluationRequest(
            actor_role="oncall_engineer",
            action=ActionType.CREATE_INCIDENT,
            severity=IncidentSeverity.SEV2,
            service_criticality=ServiceCriticality.HIGH,
            human_approved=True,
            approval_ticket_id="A" * 65,
        )

    for bad_ticket in ("APR\n101", "APR\t101", "APR 101", "APR;101", "AB"):
        decision = evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role="oncall_engineer",
                action=ActionType.CREATE_INCIDENT,
                severity=IncidentSeverity.SEV2,
                service_criticality=ServiceCriticality.HIGH,
                human_approved=True,
                approval_ticket_id=bad_ticket,
            )
        )
        assert decision.allowed is False
        assert decision.requires_human_approval is True


def test_runbook_rejects_oversized_metadata_and_tags() -> None:
    base_kwargs: dict[str, Any] = {
        "document_id": "rb-bounds-check",
        "title": "Runbook Bounds Check",
        "version": "1.0.0",
        "service_id": "payments-api",
        "content": "Check downstream service health and verify recent deployments.",
    }

    with pytest.raises(ValidationError):
        Runbook(
            **base_kwargs,
            metadata={f"k{i}": "v" for i in range(33)},
            tags=[],
        )

    with pytest.raises(ValidationError):
        Runbook(
            **base_kwargs,
            metadata={"k" * 65: "v"},
            tags=[],
        )

    with pytest.raises(ValidationError):
        Runbook(
            **base_kwargs,
            metadata={"summary": "x" * 513},
            tags=[],
        )

    with pytest.raises(ValidationError):
        Runbook(
            **base_kwargs,
            metadata={},
            tags=[f"tag-{i}" for i in range(33)],
        )

    with pytest.raises(ValidationError):
        Runbook(
            **base_kwargs,
            metadata={},
            tags=["t" * 65],
        )


def test_deterministic_embedding_provider_rejects_dimensions_above_8192() -> None:
    upper_bound = DeterministicEmbeddingProvider(dimensions=8192)
    assert upper_bound.dimensions == 8192

    with pytest.raises(ProviderInputError):
        DeterministicEmbeddingProvider(dimensions=8193)
