from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest
from acmecloud_ops_agent.domain.enums import (
    ActionType,
    IncidentSeverity,
    IncidentStatus,
    OperationalRoleName,
    ServiceCriticality,
)
from acmecloud_ops_agent.domain.errors import (
    AcmeCloudError,
    OntologyValidationError,
    ProviderInputError,
    UntrustedOntologyError,
)
from acmecloud_ops_agent.domain.models import (
    Incident,
    OperationalPolicy,
    Role,
    Runbook,
    Service,
    ServiceDependency,
    ServiceOwnership,
    Team,
)
from pydantic import BaseModel, ValidationError

pytestmark = pytest.mark.unit


def _valid_model_payloads() -> list[tuple[type[BaseModel], dict[str, Any]]]:
    now = datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC)
    return [
        (
            Team,
            {
                "team_id": "payments-oncall",
                "name": "Payments Oncall",
                "oncall_channel": "#inc-payments",
                "lead_role": "incident_commander",
            },
        ),
        (
            Role,
            {
                "role_id": "oncall_engineer",
                "description": "Primary responder for service incidents.",
                "allowed_actions": [ActionType.READ_INCIDENT, ActionType.READ_SERVICE],
            },
        ),
        (
            Service,
            {
                "service_id": "payments-api",
                "name": "Payments API",
                "criticality": ServiceCriticality.CRITICAL,
                "description": "Handles external payment authorizations.",
                "owner_team_id": "payments-oncall",
            },
        ),
        (
            ServiceOwnership,
            {
                "service_id": "payments-api",
                "team_id": "payments-oncall",
                "primary_role": "oncall_engineer",
                "escalation_role": "incident_commander",
            },
        ),
        (
            ServiceDependency,
            {
                "source_service_id": "checkout-gateway",
                "target_service_id": "payments-api",
                "dependency_type": "sync_rpc",
                "critical": True,
            },
        ),
        (
            Incident,
            {
                "incident_id": "INC-1001",
                "title": "Elevated 503 rates on Payments API",
                "description": "Error budget burn detected across us-east ingress.",
                "service_id": "payments-api",
                "severity": IncidentSeverity.SEV1,
                "status": IncidentStatus.OPEN,
                "reported_by_role": "oncall_engineer",
                "requires_approval": False,
                "created_at": now,
            },
        ),
        (
            Runbook,
            {
                "document_id": "rb-payments-503",
                "title": "Payments API 503 Triage Runbook",
                "version": "1.0.0",
                "service_id": "payments-api",
                "content": "Verify downstream database pool saturation and failover status.",
                "metadata": {"source": "ops-wiki", "reviewed": True},
                "tags": ["payments", "503"],
            },
        ),
        (
            OperationalPolicy,
            {
                "policy_id": "default-ops-policy",
                "name": "Default Operations Policy",
                "description": "Governs incident mutations and escalations.",
                "escalation_severities": [IncidentSeverity.SEV1],
                "critical_service_escalation_severities": [
                    IncidentSeverity.SEV1,
                    IncidentSeverity.SEV2,
                ],
                "approval_required_actions": [
                    ActionType.CREATE_INCIDENT,
                    ActionType.UPDATE_INCIDENT,
                    ActionType.ESCALATE_INCIDENT,
                ],
                "role_permissions": {
                    "oncall_engineer": [
                        ActionType.READ_INCIDENT,
                        ActionType.READ_SERVICE,
                        ActionType.CREATE_INCIDENT,
                    ],
                    "read_only_auditor": [
                        ActionType.READ_INCIDENT,
                        ActionType.READ_SERVICE,
                    ],
                },
            },
        ),
    ]


def test_domain_enums_expose_expected_members_and_values() -> None:
    assert [m.value for m in IncidentSeverity] == ["SEV1", "SEV2", "SEV3", "SEV4"]
    assert [m.value for m in IncidentStatus] == [
        "OPEN",
        "INVESTIGATING",
        "MITIGATING",
        "RESOLVED",
        "CLOSED",
    ]
    assert [m.value for m in ServiceCriticality] == ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    assert {m.value for m in ActionType} == {
        "READ_INCIDENT",
        "CREATE_INCIDENT",
        "UPDATE_INCIDENT",
        "READ_SERVICE",
        "EVALUATE_POLICY",
        "ESCALATE_INCIDENT",
    }
    assert {m.value for m in OperationalRoleName} == {
        "oncall_engineer",
        "incident_commander",
        "service_owner",
        "read_only_auditor",
    }
    assert OperationalRoleName("oncall_engineer").value == "oncall_engineer"


def test_domain_error_hierarchy() -> None:
    assert issubclass(AcmeCloudError, Exception)
    for err_cls in (ProviderInputError, UntrustedOntologyError, OntologyValidationError):
        assert issubclass(err_cls, AcmeCloudError)
        instance = err_cls("test failure message")
        assert str(instance) == "test failure message"


@pytest.mark.parametrize(("model_cls", "payload"), _valid_model_payloads())
def test_all_domain_models_accept_valid_payloads_and_forbid_extra_fields(
    model_cls: type[BaseModel],
    payload: dict[str, Any],
) -> None:
    model = model_cls.model_validate(payload)
    assert isinstance(model, model_cls)

    extra_payload = dict(payload)
    extra_payload["unexpected_extra_field"] = "forbidden"
    with pytest.raises(ValidationError):
        model_cls.model_validate(extra_payload)


@pytest.mark.parametrize(
    "valid_slug",
    [
        "ab",
        "payments-api",
        "svc-01-core",
        "a" * 64,
    ],
)
def test_slug_ids_accept_valid_boundaries(valid_slug: str) -> None:
    team = Team(
        team_id=valid_slug,
        name="Team",
        oncall_channel="#oncall",
        lead_role=OperationalRoleName.SERVICE_OWNER,
    )
    service = Service(
        service_id=valid_slug,
        name="Service",
        criticality=ServiceCriticality.MEDIUM,
        description="Valid service description.",
        owner_team_id=valid_slug,
    )
    runbook = Runbook(
        document_id=valid_slug,
        title="Valid Runbook",
        version="0.1.0",
        service_id=valid_slug,
        content="Check metrics and inspect recent deployment logs.",
        metadata={},
        tags=[],
    )
    policy = OperationalPolicy(
        policy_id=valid_slug,
        name="Policy",
        description="Valid operational policy.",
        escalation_severities=frozenset({IncidentSeverity.SEV1}),
        critical_service_escalation_severities=frozenset({IncidentSeverity.SEV1}),
        approval_required_actions=frozenset({ActionType.CREATE_INCIDENT}),
        role_permissions={
            OperationalRoleName.ONCALL_ENGINEER: frozenset({ActionType.READ_INCIDENT})
        },
    )

    assert team.team_id == valid_slug
    assert service.service_id == valid_slug
    assert runbook.document_id == valid_slug
    assert policy.policy_id == valid_slug


@pytest.mark.parametrize(
    "invalid_slug",
    [
        "",
        "a",
        "a" * 65,
        "Payments-Api",
        "-payments",
        "payments-",
        "payments--api",
        "payments_api",
        "payments api",
        "../payments",
    ],
)
def test_slug_ids_reject_invalid_values(invalid_slug: str) -> None:
    with pytest.raises(ValidationError):
        Team(
            team_id=invalid_slug,
            name="Team",
            oncall_channel="#oncall",
            lead_role=OperationalRoleName.SERVICE_OWNER,
        )
    with pytest.raises(ValidationError):
        Service(
            service_id=invalid_slug,
            name="Service",
            criticality=ServiceCriticality.LOW,
            description="Service description.",
            owner_team_id="valid-team",
        )
    with pytest.raises(ValidationError):
        Runbook(
            document_id=invalid_slug,
            title="Runbook",
            version="1.0.0",
            service_id="valid-service",
            content="Sufficiently long runbook instructions for testing.",
            metadata={},
            tags=[],
        )
    with pytest.raises(ValidationError):
        OperationalPolicy(
            policy_id=invalid_slug,
            name="Policy",
            description="Policy description.",
            escalation_severities=frozenset(),
            critical_service_escalation_severities=frozenset(),
            approval_required_actions=frozenset(),
            role_permissions={},
        )


def test_service_dependency_defaults_and_rejects_self_dependency() -> None:
    dep = ServiceDependency(
        source_service_id="checkout-gateway",
        target_service_id="payments-api",
        dependency_type="http",
    )
    assert dep.critical is True

    with pytest.raises(ValidationError):
        ServiceDependency(
            source_service_id="payments-api",
            target_service_id="payments-api",
            dependency_type="http",
        )


@pytest.mark.parametrize("valid_id", ["INC-1000", "INC-9999", "INC-12345678"])
def test_incident_id_accepts_valid_format_and_defaults_requires_approval(valid_id: str) -> None:
    incident = Incident(
        incident_id=valid_id,
        title="Latency spike",
        description="p99 latency crossed threshold.",
        service_id="payments-api",
        severity=IncidentSeverity.SEV2,
        status=IncidentStatus.INVESTIGATING,
        reported_by_role=OperationalRoleName.ONCALL_ENGINEER,
        created_at=datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC),
    )
    assert incident.incident_id == valid_id
    assert incident.requires_approval is False


@pytest.mark.parametrize(
    "invalid_id",
    ["INC-123", "INC-123456789", "inc-1234", "INC-12AB", "INC1234", "INC-"],
)
def test_incident_id_rejects_invalid_format(invalid_id: str) -> None:
    with pytest.raises(ValidationError):
        Incident(
            incident_id=invalid_id,
            title="Latency spike",
            description="p99 latency crossed threshold.",
            service_id="payments-api",
            severity=IncidentSeverity.SEV2,
            status=IncidentStatus.OPEN,
            reported_by_role=OperationalRoleName.ONCALL_ENGINEER,
            created_at=datetime(2026, 12, 3, 12, 0, 0, tzinfo=UTC),
        )


@pytest.mark.parametrize("valid_version", ["0.0.1", "1.2.3", "10.20.30"])
def test_runbook_version_accepts_valid_semver(valid_version: str) -> None:
    runbook = Runbook(
        document_id="rb-valid",
        title="Valid Runbook",
        version=valid_version,
        service_id="payments-api",
        content="12345678901234567890",
        metadata={},
        tags=[],
    )
    assert runbook.version == valid_version
    assert len(runbook.content) == 20


@pytest.mark.parametrize("invalid_version", ["1.0", "v1.0.0", "1.0.0.1", "latest", ""])
def test_runbook_version_rejects_non_semver(invalid_version: str) -> None:
    with pytest.raises(ValidationError):
        Runbook(
            document_id="rb-invalid",
            title="Invalid Version Runbook",
            version=invalid_version,
            service_id="payments-api",
            content="Check metrics and restart healthy replicas safely.",
            metadata={},
            tags=[],
        )


def test_runbook_content_enforces_min_length_20() -> None:
    with pytest.raises(ValidationError):
        Runbook(
            document_id="rb-short",
            title="Short Runbook",
            version="1.0.0",
            service_id="payments-api",
            content="1234567890123456789",
            metadata={},
            tags=[],
        )
