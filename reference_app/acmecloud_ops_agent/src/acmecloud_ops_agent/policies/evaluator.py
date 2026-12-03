"""Closed-world deterministic policy evaluator for AcmeCloud operations."""

from __future__ import annotations

import re

from pydantic import Field

from acmecloud_ops_agent.domain.enums import (
    ActionType,
    IncidentSeverity,
    OperationalRoleName,
    ServiceCriticality,
)
from acmecloud_ops_agent.domain.models import AcmeBaseModel, OperationalPolicy

_APPROVAL_TICKET_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{2,63}\Z")


class PolicyEvaluationRequest(AcmeBaseModel):
    """Input boundary for deterministic policy authorization & escalation checks."""

    actor_role: str = Field(max_length=64)
    action: ActionType
    severity: IncidentSeverity
    service_criticality: ServiceCriticality
    human_approved: bool = False
    approval_ticket_id: str | None = Field(default=None, max_length=64)


class PolicyDecision(AcmeBaseModel):
    """Deterministic decision returned by DeterministicPolicyEvaluator."""

    allowed: bool
    requires_escalation: bool
    requires_human_approval: bool
    reason: str = Field(min_length=1, max_length=512)
    matched_policy_id: str = Field(min_length=1, max_length=64)


class DeterministicPolicyEvaluator:
    """Closed-world deny-by-default operational policy evaluator."""

    def __init__(self, policy: OperationalPolicy) -> None:
        self._policy = policy

    def evaluate(self, request: PolicyEvaluationRequest) -> PolicyDecision:
        """Evaluate authorization, escalation, and human-approval preconditions."""
        requires_escalation = request.severity in self._policy.escalation_severities or (
            request.service_criticality == ServiceCriticality.CRITICAL
            and request.severity in self._policy.critical_service_escalation_severities
        )
        requires_human_approval = request.action in self._policy.approval_required_actions

        try:
            role_enum = OperationalRoleName(request.actor_role)
        except ValueError:
            return PolicyDecision(
                allowed=False,
                requires_escalation=requires_escalation,
                requires_human_approval=requires_human_approval,
                reason="Denied: unknown or invalid operational role.",
                matched_policy_id=self._policy.policy_id,
            )

        permitted_actions = self._policy.role_permissions.get(role_enum)
        if not permitted_actions or request.action not in permitted_actions:
            return PolicyDecision(
                allowed=False,
                requires_escalation=requires_escalation,
                requires_human_approval=requires_human_approval,
                reason=(
                    f"Denied: role '{role_enum.value}' is not authorized for "
                    f"action '{request.action.value}'."
                ),
                matched_policy_id=self._policy.policy_id,
            )

        ticket = request.approval_ticket_id.strip() if request.approval_ticket_id else ""
        if requires_human_approval and (
            not request.human_approved or not _APPROVAL_TICKET_RE.fullmatch(ticket)
        ):
            return PolicyDecision(
                allowed=False,
                requires_escalation=requires_escalation,
                requires_human_approval=True,
                reason=(
                    f"Denied: action '{request.action.value}' requires explicit "
                    "human approval and a valid approval_ticket_id."
                ),
                matched_policy_id=self._policy.policy_id,
            )

        return PolicyDecision(
            allowed=True,
            requires_escalation=requires_escalation,
            requires_human_approval=requires_human_approval,
            reason=(
                f"Allowed: role '{role_enum.value}' authorized for action '{request.action.value}'."
            ),
            matched_policy_id=self._policy.policy_id,
        )
