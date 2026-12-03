"""Deterministic synthetic AcmeCloud enterprise fixtures for M1.1."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from acmecloud_ops_agent.domain.enums import (
    ActionType,
    IncidentSeverity,
    IncidentStatus,
    OperationalRoleName,
    ServiceCriticality,
)
from acmecloud_ops_agent.domain.models import (
    AcmeBaseModel,
    Incident,
    OperationalPolicy,
    Role,
    Runbook,
    Service,
    ServiceDependency,
    ServiceOwnership,
    Team,
)

_PACKAGE_ROOT = Path(__file__).resolve().parent.parent
_ONTOLOGY_DIR = _PACKAGE_ROOT / "knowledge" / "ontology"
_RUNBOOKS_DIR = Path(__file__).resolve().parent / "runbooks"


class AcmeCloudDataset(AcmeBaseModel):
    """Internally consistent synthetic AcmeCloud enterprise dataset."""

    teams: list[Team]
    roles: list[Role]
    services: list[Service]
    ownerships: list[ServiceOwnership]
    dependencies: list[ServiceDependency]
    incidents: list[Incident]
    policies: list[OperationalPolicy]
    runbooks: list[Runbook]


def get_default_ontology_paths() -> tuple[Path, Path]:
    """Return local filesystem paths to the bundled Turtle ontology and SHACL shapes."""
    return (_ONTOLOGY_DIR / "acmecloud.ttl", _ONTOLOGY_DIR / "shapes.ttl")


def _load_runbook_markdown(document_id: str) -> str:
    path = _RUNBOOKS_DIR / f"{document_id}.md"
    return path.read_text(encoding="utf-8")


def load_acmecloud_dataset() -> AcmeCloudDataset:
    """Construct the deterministic baseline AcmeCloud dataset matching acmecloud.ttl."""
    teams = [
        Team(
            team_id="payments-team",
            name="Payments Team",
            oncall_channel="#inc-payments",
            lead_role=OperationalRoleName.INCIDENT_COMMANDER,
        ),
        Team(
            team_id="platform-team",
            name="Platform Core Team",
            oncall_channel="#inc-platform",
            lead_role=OperationalRoleName.SERVICE_OWNER,
        ),
    ]

    roles = [
        Role(
            role_id=OperationalRoleName.ONCALL_ENGINEER,
            description="Primary responder diagnosing incidents and proposing actions.",
            allowed_actions=frozenset(
                {
                    ActionType.READ_INCIDENT,
                    ActionType.READ_SERVICE,
                    ActionType.EVALUATE_POLICY,
                    ActionType.CREATE_INCIDENT,
                    ActionType.UPDATE_INCIDENT,
                    ActionType.ESCALATE_INCIDENT,
                }
            ),
        ),
        Role(
            role_id=OperationalRoleName.INCIDENT_COMMANDER,
            description="Severity escalation authority and high-impact action approver.",
            allowed_actions=frozenset(
                {
                    ActionType.READ_INCIDENT,
                    ActionType.READ_SERVICE,
                    ActionType.EVALUATE_POLICY,
                    ActionType.CREATE_INCIDENT,
                    ActionType.UPDATE_INCIDENT,
                    ActionType.ESCALATE_INCIDENT,
                }
            ),
        ),
        Role(
            role_id=OperationalRoleName.SERVICE_OWNER,
            description="Owns service reliability, runbooks, and dependency updates.",
            allowed_actions=frozenset(
                {
                    ActionType.READ_INCIDENT,
                    ActionType.READ_SERVICE,
                    ActionType.EVALUATE_POLICY,
                    ActionType.UPDATE_INCIDENT,
                    ActionType.ESCALATE_INCIDENT,
                }
            ),
        ),
        Role(
            role_id=OperationalRoleName.READ_ONLY_AUDITOR,
            description="Audits incident records and policy decisions without mutation rights.",
            allowed_actions=frozenset(
                {
                    ActionType.READ_INCIDENT,
                    ActionType.READ_SERVICE,
                    ActionType.EVALUATE_POLICY,
                }
            ),
        ),
    ]

    services = [
        Service(
            service_id="payment-api",
            name="Payment API",
            criticality=ServiceCriticality.CRITICAL,
            description="Processes card and bank payment authorizations.",
            owner_team_id="payments-team",
        ),
        Service(
            service_id="checkout-api",
            name="Checkout API",
            criticality=ServiceCriticality.HIGH,
            description="Coordinates cart checkout and payment orchestration.",
            owner_team_id="payments-team",
        ),
        Service(
            service_id="ledger-db",
            name="Ledger DB",
            criticality=ServiceCriticality.CRITICAL,
            description="Authoritative transactional ledger datastore.",
            owner_team_id="platform-team",
        ),
    ]

    ownerships = [
        ServiceOwnership(
            service_id="payment-api",
            team_id="payments-team",
            primary_role=OperationalRoleName.ONCALL_ENGINEER,
            escalation_role=OperationalRoleName.INCIDENT_COMMANDER,
        ),
        ServiceOwnership(
            service_id="checkout-api",
            team_id="payments-team",
            primary_role=OperationalRoleName.ONCALL_ENGINEER,
            escalation_role=OperationalRoleName.SERVICE_OWNER,
        ),
        ServiceOwnership(
            service_id="ledger-db",
            team_id="platform-team",
            primary_role=OperationalRoleName.ONCALL_ENGINEER,
            escalation_role=OperationalRoleName.SERVICE_OWNER,
        ),
    ]

    dependencies = [
        ServiceDependency(
            source_service_id="checkout-api",
            target_service_id="payment-api",
            dependency_type="sync_rpc",
            critical=True,
        ),
        ServiceDependency(
            source_service_id="checkout-api",
            target_service_id="ledger-db",
            dependency_type="data_store",
            critical=True,
        ),
        ServiceDependency(
            source_service_id="payment-api",
            target_service_id="ledger-db",
            dependency_type="data_store",
            critical=True,
        ),
    ]

    incidents = [
        Incident(
            incident_id="INC-1001",
            title="Intermittent 503 failures on Payment API",
            description=(
                "Payment processing service is experiencing intermittent 503 failures "
                "affecting card authorizations."
            ),
            service_id="payment-api",
            severity=IncidentSeverity.SEV1,
            status=IncidentStatus.OPEN,
            reported_by_role=OperationalRoleName.ONCALL_ENGINEER,
            requires_approval=True,
            created_at=datetime(2026, 12, 1, 9, 30, 0, tzinfo=UTC),
        ),
        Incident(
            incident_id="INC-1002",
            title="Checkout API elevated p99 latency",
            description="Checkout submission latency exceeded 2000ms SLO threshold.",
            service_id="checkout-api",
            severity=IncidentSeverity.SEV2,
            status=IncidentStatus.INVESTIGATING,
            reported_by_role=OperationalRoleName.ONCALL_ENGINEER,
            requires_approval=False,
            created_at=datetime(2026, 12, 2, 14, 15, 0, tzinfo=UTC),
        ),
        Incident(
            incident_id="INC-1003",
            title="Ledger DB connection pool warning",
            description="Transient connection pool saturation cleared after batch pause.",
            service_id="ledger-db",
            severity=IncidentSeverity.SEV3,
            status=IncidentStatus.RESOLVED,
            reported_by_role=OperationalRoleName.SERVICE_OWNER,
            requires_approval=False,
            created_at=datetime(2026, 12, 2, 18, 0, 0, tzinfo=UTC),
        ),
    ]

    policies = [
        OperationalPolicy(
            policy_id="acmecloud-ops-policy",
            name="AcmeCloud Escalation and Action Authorization Policy",
            description=(
                "Closed-world RBAC, SEV1/CRITICAL-SEV2 escalation, and human approval policy."
            ),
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
            role_permissions={role.role_id: role.allowed_actions for role in roles},
        ),
    ]

    runbooks = [
        Runbook(
            document_id="rb-payment-api-001",
            title="Payment API Intermittent Failure Recovery",
            version="1.0.0",
            service_id="payment-api",
            content=_load_runbook_markdown("rb-payment-api-001"),
            metadata={"owner_team": "payments-team", "source": "acmecloud-ops-wiki"},
            tags=["payment-api", "503", "recovery"],
        ),
        Runbook(
            document_id="rb-checkout-api-001",
            title="Checkout API Latency and Downstream Timeout Runbook",
            version="1.0.0",
            service_id="checkout-api",
            content=_load_runbook_markdown("rb-checkout-api-001"),
            metadata={"owner_team": "payments-team", "source": "acmecloud-ops-wiki"},
            tags=["checkout-api", "latency", "timeout"],
        ),
        Runbook(
            document_id="rb-ledger-db-001",
            title="Ledger DB Connection Pool Exhaustion Runbook",
            version="1.0.0",
            service_id="ledger-db",
            content=_load_runbook_markdown("rb-ledger-db-001"),
            metadata={"owner_team": "platform-team", "source": "acmecloud-ops-wiki"},
            tags=["ledger-db", "postgres", "pool"],
        ),
    ]

    return AcmeCloudDataset(
        teams=teams,
        roles=roles,
        services=services,
        ownerships=ownerships,
        dependencies=dependencies,
        incidents=incidents,
        policies=policies,
        runbooks=runbooks,
    )
