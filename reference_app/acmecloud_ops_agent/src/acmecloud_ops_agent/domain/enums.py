"""Domain enumerations for AcmeCloud Incident Operations."""

from enum import StrEnum


class IncidentSeverity(StrEnum):
    """Incident severity levels ordered from highest to lowest impact."""

    SEV1 = "SEV1"
    SEV2 = "SEV2"
    SEV3 = "SEV3"
    SEV4 = "SEV4"


class IncidentStatus(StrEnum):
    """Lifecycle status of an operational incident."""

    OPEN = "OPEN"
    INVESTIGATING = "INVESTIGATING"
    MITIGATING = "MITIGATING"
    RESOLVED = "RESOLVED"
    CLOSED = "CLOSED"


class ServiceCriticality(StrEnum):
    """Business criticality tier of an enterprise service."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ActionType(StrEnum):
    """Controlled operations subject to deterministic policy evaluation."""

    READ_INCIDENT = "READ_INCIDENT"
    CREATE_INCIDENT = "CREATE_INCIDENT"
    UPDATE_INCIDENT = "UPDATE_INCIDENT"
    READ_SERVICE = "READ_SERVICE"
    EVALUATE_POLICY = "EVALUATE_POLICY"
    ESCALATE_INCIDENT = "ESCALATE_INCIDENT"


class OperationalRoleName(StrEnum):
    """Enterprise operational roles recognized by AcmeCloud policies."""

    ONCALL_ENGINEER = "oncall_engineer"
    INCIDENT_COMMANDER = "incident_commander"
    SERVICE_OWNER = "service_owner"
    READ_ONLY_AUDITOR = "read_only_auditor"
