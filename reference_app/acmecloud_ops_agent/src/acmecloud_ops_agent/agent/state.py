"""Typed LangGraph state and request schemas for AcmeCloud Incident Operations."""

from __future__ import annotations

from typing import Any, TypedDict

from pydantic import Field

from acmecloud_ops_agent.domain.enums import IncidentSeverity, OperationalRoleName
from acmecloud_ops_agent.domain.models import AcmeBaseModel, SlugId


class IncidentRunRequest(AcmeBaseModel):
    """Validated input boundary for starting an AcmeCloud incident workflow."""

    thread_id: str | None = Field(default=None, min_length=4, max_length=64)
    service_id: SlugId
    incident_query: str = Field(min_length=5, max_length=2000)
    actor_role: str = Field(min_length=1, max_length=64)
    proposed_severity: IncidentSeverity = IncidentSeverity.SEV2


class HumanApprovalInput(AcmeBaseModel):
    """Strict schema validated on Command(resume=...) human approval."""

    approved: bool
    approver_id: str = Field(min_length=2, max_length=64)
    approver_role: OperationalRoleName
    approval_ticket_id: str | None = Field(default=None, max_length=64)
    action_digest: str | None = Field(default=None, min_length=64, max_length=64)
    reason: str = Field(default="", max_length=500)


class AgentState(TypedDict, total=False):
    """Typed LangGraph state for the AcmeCloud incident triage workflow."""

    thread_id: str
    correlation_id: str
    service_id: str
    incident_query: str
    actor_role: str
    proposed_severity: str
    classified_intent: str
    retrieved_runbooks: list[dict[str, Any]]
    service_info: dict[str, Any]
    ownership_info: dict[str, Any]
    dependencies: list[dict[str, Any]]
    policy_decision: dict[str, Any]
    proposed_action: dict[str, Any]
    idempotency_key: str
    approval_payload: dict[str, Any] | None
    approval_receipt: dict[str, Any] | None
    approved: bool
    execution_result: dict[str, Any] | None
    trace_events: list[dict[str, Any]]
    final_summary: str
    status: str
