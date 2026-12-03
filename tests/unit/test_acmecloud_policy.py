from __future__ import annotations

import pytest
from acmecloud_ops_agent.domain.enums import (
    ActionType,
    IncidentSeverity,
    OperationalRoleName,
    ServiceCriticality,
)
from acmecloud_ops_agent.domain.models import OperationalPolicy
from acmecloud_ops_agent.policies.evaluator import (
    DeterministicPolicyEvaluator,
    PolicyDecision,
    PolicyEvaluationRequest,
)
from pydantic import ValidationError

pytestmark = pytest.mark.unit


def _sample_policy() -> OperationalPolicy:
    return OperationalPolicy(
        policy_id="acmecloud-incident-policy",
        name="AcmeCloud Incident Operations Policy",
        description="Enforces RBAC, human approval gates, and escalation thresholds.",
        escalation_severities=frozenset({IncidentSeverity.SEV1}),
        critical_service_escalation_severities=frozenset(
            {
                IncidentSeverity.SEV1,
                IncidentSeverity.SEV2,
            }
        ),
        approval_required_actions=frozenset(
            {
                ActionType.CREATE_INCIDENT,
                ActionType.UPDATE_INCIDENT,
                ActionType.ESCALATE_INCIDENT,
            }
        ),
        role_permissions={
            OperationalRoleName.ONCALL_ENGINEER: frozenset(
                {
                    ActionType.READ_INCIDENT,
                    ActionType.READ_SERVICE,
                    ActionType.EVALUATE_POLICY,
                    ActionType.CREATE_INCIDENT,
                    ActionType.UPDATE_INCIDENT,
                    ActionType.ESCALATE_INCIDENT,
                }
            ),
            OperationalRoleName.INCIDENT_COMMANDER: frozenset(
                {
                    ActionType.READ_INCIDENT,
                    ActionType.READ_SERVICE,
                    ActionType.EVALUATE_POLICY,
                    ActionType.CREATE_INCIDENT,
                    ActionType.UPDATE_INCIDENT,
                    ActionType.ESCALATE_INCIDENT,
                }
            ),
            OperationalRoleName.READ_ONLY_AUDITOR: frozenset(
                {
                    ActionType.READ_INCIDENT,
                    ActionType.READ_SERVICE,
                    ActionType.EVALUATE_POLICY,
                }
            ),
        },
    )


def test_policy_evaluation_request_forbids_extra_fields_and_invalid_severity() -> None:
    req = PolicyEvaluationRequest(
        actor_role="oncall_engineer",
        action=ActionType.READ_INCIDENT,
        severity=IncidentSeverity.SEV3,
        service_criticality=ServiceCriticality.MEDIUM,
    )
    assert req.human_approved is False
    assert req.approval_ticket_id is None

    with pytest.raises(ValidationError):
        PolicyEvaluationRequest.model_validate(
            {
                "actor_role": "oncall_engineer",
                "action": ActionType.READ_INCIDENT,
                "severity": IncidentSeverity.SEV3,
                "service_criticality": ServiceCriticality.MEDIUM,
                "extra_flag": True,
            }
        )

    with pytest.raises(ValidationError):
        PolicyEvaluationRequest.model_validate(
            {
                "actor_role": "oncall_engineer",
                "action": ActionType.READ_INCIDENT,
                "severity": "SEV99",
                "service_criticality": ServiceCriticality.MEDIUM,
            }
        )


def test_authorized_read_action_is_allowed_without_approval() -> None:
    policy = _sample_policy()
    evaluator = DeterministicPolicyEvaluator(policy)

    decision = evaluator.evaluate(
        PolicyEvaluationRequest(
            actor_role="oncall_engineer",
            action=ActionType.READ_INCIDENT,
            severity=IncidentSeverity.SEV3,
            service_criticality=ServiceCriticality.LOW,
        )
    )

    assert isinstance(decision, PolicyDecision)
    assert decision.allowed is True
    assert decision.requires_human_approval is False
    assert decision.requires_escalation is False
    assert decision.matched_policy_id == policy.policy_id
    assert len(decision.reason.strip()) > 0


@pytest.mark.parametrize(
    "write_action",
    [
        ActionType.CREATE_INCIDENT,
        ActionType.UPDATE_INCIDENT,
        ActionType.ESCALATE_INCIDENT,
    ],
)
def test_authorized_write_requires_human_approval_and_ticket_id(
    write_action: ActionType,
) -> None:
    policy = _sample_policy()
    evaluator = DeterministicPolicyEvaluator(policy)

    approved = evaluator.evaluate(
        PolicyEvaluationRequest(
            actor_role="oncall_engineer",
            action=write_action,
            severity=IncidentSeverity.SEV3,
            service_criticality=ServiceCriticality.MEDIUM,
            human_approved=True,
            approval_ticket_id="APR-101",
        )
    )
    assert approved.allowed is True
    assert approved.requires_human_approval is True
    assert approved.matched_policy_id == policy.policy_id

    unapproved = evaluator.evaluate(
        PolicyEvaluationRequest(
            actor_role="oncall_engineer",
            action=write_action,
            severity=IncidentSeverity.SEV3,
            service_criticality=ServiceCriticality.MEDIUM,
            human_approved=False,
            approval_ticket_id="APR-101",
        )
    )
    assert unapproved.allowed is False
    assert unapproved.requires_human_approval is True

    for empty_ticket in (None, "", "   "):
        missing_ticket = evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role="oncall_engineer",
                action=write_action,
                severity=IncidentSeverity.SEV3,
                service_criticality=ServiceCriticality.MEDIUM,
                human_approved=True,
                approval_ticket_id=empty_ticket,
            )
        )
        assert missing_ticket.allowed is False
        assert missing_ticket.requires_human_approval is True


def test_unauthorized_and_unknown_roles_fail_closed() -> None:
    evaluator = DeterministicPolicyEvaluator(_sample_policy())

    auditor_write = evaluator.evaluate(
        PolicyEvaluationRequest(
            actor_role="read_only_auditor",
            action=ActionType.CREATE_INCIDENT,
            severity=IncidentSeverity.SEV2,
            service_criticality=ServiceCriticality.HIGH,
            human_approved=True,
            approval_ticket_id="APR-101",
        )
    )
    assert auditor_write.allowed is False

    rogue_read = evaluator.evaluate(
        PolicyEvaluationRequest(
            actor_role="rogue_admin",
            action=ActionType.READ_INCIDENT,
            severity=IncidentSeverity.SEV4,
            service_criticality=ServiceCriticality.LOW,
            human_approved=True,
            approval_ticket_id="APR-101",
        )
    )
    assert rogue_read.allowed is False


@pytest.mark.parametrize(
    ("severity", "criticality", "expected_escalation"),
    [
        (IncidentSeverity.SEV1, ServiceCriticality.LOW, True),
        (IncidentSeverity.SEV1, ServiceCriticality.MEDIUM, True),
        (IncidentSeverity.SEV1, ServiceCriticality.HIGH, True),
        (IncidentSeverity.SEV1, ServiceCriticality.CRITICAL, True),
        (IncidentSeverity.SEV2, ServiceCriticality.CRITICAL, True),
        (IncidentSeverity.SEV2, ServiceCriticality.HIGH, False),
        (IncidentSeverity.SEV2, ServiceCriticality.MEDIUM, False),
        (IncidentSeverity.SEV3, ServiceCriticality.CRITICAL, False),
        (IncidentSeverity.SEV4, ServiceCriticality.LOW, False),
    ],
)
def test_escalation_flags_for_sev1_and_critical_sev2(
    severity: IncidentSeverity,
    criticality: ServiceCriticality,
    expected_escalation: bool,
) -> None:
    evaluator = DeterministicPolicyEvaluator(_sample_policy())
    decision = evaluator.evaluate(
        PolicyEvaluationRequest(
            actor_role="oncall_engineer",
            action=ActionType.READ_INCIDENT,
            severity=severity,
            service_criticality=criticality,
        )
    )
    assert decision.allowed is True
    assert decision.requires_escalation is expected_escalation
