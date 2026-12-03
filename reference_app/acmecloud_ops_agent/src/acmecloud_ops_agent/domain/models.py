"""Pydantic v2 domain models for AcmeCloud Incident Operations."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, model_validator

from acmecloud_ops_agent.domain.enums import (
    ActionType,
    IncidentSeverity,
    IncidentStatus,
    OperationalRoleName,
    ServiceCriticality,
)

_SLUG_RE = re.compile(r"\A[a-z0-9]+(?:-[a-z0-9]+)*\Z")
_INCIDENT_ID_RE = re.compile(r"\AINC-[0-9]{4,8}\Z")
_SEMVER_RE = re.compile(r"\A[0-9]+\.[0-9]+\.[0-9]+\Z")

SlugId = Annotated[str, Field(min_length=2, max_length=64, pattern=_SLUG_RE)]
MetadataKey = Annotated[str, Field(min_length=1, max_length=64)]
MetadataScalar = Annotated[str, Field(max_length=512)] | bool | int | float
RunbookTag = Annotated[str, Field(min_length=1, max_length=64)]


class AcmeBaseModel(BaseModel):
    """Strict base model rejecting undeclared input fields."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Team(AcmeBaseModel):
    """Operational team responsible for one or more enterprise services."""

    team_id: SlugId
    name: str = Field(min_length=2, max_length=120)
    oncall_channel: str = Field(min_length=2, max_length=120)
    lead_role: OperationalRoleName


class Role(AcmeBaseModel):
    """Operational role and its permitted action set."""

    role_id: OperationalRoleName
    description: str = Field(min_length=4, max_length=300)
    allowed_actions: frozenset[ActionType]


class Service(AcmeBaseModel):
    """Enterprise microservice or data platform component."""

    service_id: SlugId
    name: str = Field(min_length=2, max_length=120)
    criticality: ServiceCriticality
    description: str = Field(min_length=4, max_length=500)
    owner_team_id: SlugId


class ServiceOwnership(AcmeBaseModel):
    """Explicit ownership and escalation mapping for a service."""

    service_id: SlugId
    team_id: SlugId
    primary_role: OperationalRoleName
    escalation_role: OperationalRoleName


class ServiceDependency(AcmeBaseModel):
    """Directed dependency from source_service_id to target_service_id."""

    source_service_id: SlugId
    target_service_id: SlugId
    dependency_type: str = Field(min_length=2, max_length=32)
    critical: bool = True

    @model_validator(mode="after")
    def _reject_self_dependency(self) -> ServiceDependency:
        if self.source_service_id == self.target_service_id:
            raise ValueError("source_service_id and target_service_id must differ")
        return self


class Incident(AcmeBaseModel):
    """Operational incident tracked by AcmeCloud."""

    incident_id: str = Field(min_length=8, max_length=12, pattern=_INCIDENT_ID_RE)
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=5, max_length=2000)
    service_id: SlugId
    severity: IncidentSeverity
    status: IncidentStatus
    reported_by_role: OperationalRoleName
    requires_approval: bool = False
    created_at: datetime


class Runbook(AcmeBaseModel):
    """Operational recovery or triage document linked to a service."""

    document_id: SlugId
    title: str = Field(min_length=3, max_length=200)
    version: str = Field(min_length=5, max_length=32, pattern=_SEMVER_RE)
    service_id: SlugId
    content: str = Field(min_length=20, max_length=20000)
    metadata: dict[MetadataKey, MetadataScalar] = Field(default_factory=dict, max_length=32)
    tags: list[RunbookTag] = Field(default_factory=list, max_length=32)


class OperationalPolicy(AcmeBaseModel):
    """Deterministic escalation and action-authorization policy."""

    policy_id: SlugId
    name: str = Field(min_length=3, max_length=150)
    description: str = Field(min_length=5, max_length=500)
    escalation_severities: frozenset[IncidentSeverity]
    critical_service_escalation_severities: frozenset[IncidentSeverity]
    approval_required_actions: frozenset[ActionType]
    role_permissions: dict[OperationalRoleName, frozenset[ActionType]]
