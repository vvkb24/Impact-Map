"""Independent Incident MCP server with bearer auth, approval receipts, and idempotency."""

from __future__ import annotations

import re
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import uvicorn
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl, Field, ValidationError

from acmecloud_ops_agent.data.fixtures import AcmeCloudDataset, load_acmecloud_dataset
from acmecloud_ops_agent.domain.enums import (
    ActionType,
    IncidentSeverity,
    IncidentStatus,
    OperationalRoleName,
)
from acmecloud_ops_agent.domain.errors import AuthorizationError
from acmecloud_ops_agent.domain.models import AcmeBaseModel, Incident, SlugId
from acmecloud_ops_agent.policies.evaluator import (
    DeterministicPolicyEvaluator,
    PolicyEvaluationRequest,
)
from acmecloud_ops_agent.security.auth import (
    AcmeCloudSettings,
    ApprovalReceipt,
    StaticTokenVerifier,
    TokenRecord,
    canonical_args_hash,
    verify_approval_receipt,
)

_DEFAULT_RESOURCE_URL = "http://127.0.0.1:8101/mcp"
_DEFAULT_ISSUER_URL = "https://acmecloud.example/auth"
_INCIDENT_ID_RE = re.compile(r"\AINC-[0-9]{4,8}\Z")
_IDEMPOTENCY_KEY_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{7,127}\Z")


class IncidentIdInput(AcmeBaseModel):
    """Validated incident_id input."""

    incident_id: str = Field(min_length=8, max_length=12, pattern=_INCIDENT_ID_RE)


class ListIncidentsInput(AcmeBaseModel):
    """Validated filter input for list_incidents."""

    service_id: SlugId | None = None


class CreateIncidentInput(AcmeBaseModel):
    """Validated write payload for create_incident."""

    service_id: SlugId
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(min_length=5, max_length=2000)
    severity: IncidentSeverity
    reported_by_role: str = Field(min_length=1, max_length=64)
    idempotency_key: str = Field(
        min_length=8,
        max_length=128,
        pattern=_IDEMPOTENCY_KEY_RE,
    )
    approval_receipt: ApprovalReceipt


class UpdateIncidentInput(AcmeBaseModel):
    """Validated write payload for update_incident."""

    incident_id: str = Field(min_length=8, max_length=12, pattern=_INCIDENT_ID_RE)
    status: IncidentStatus
    actor_role: str = Field(min_length=1, max_length=64)
    idempotency_key: str = Field(
        min_length=8,
        max_length=128,
        pattern=_IDEMPOTENCY_KEY_RE,
    )
    approval_receipt: ApprovalReceipt
    resolution_note: str | None = Field(default=None, max_length=1000)


class IncidentStore:
    """Thread-safe in-memory incident and idempotency ledger for the MVP."""

    def __init__(self, incidents: Sequence[Incident] | None = None) -> None:
        self._lock = threading.Lock()
        self._incidents: dict[str, Incident] = {}
        self._idempotency: dict[str, tuple[str, dict[str, Any]]] = {}
        self._consumed_receipts: dict[str, str] = {}
        self._next_seq = 2000
        for inc in incidents or ():
            self._incidents[inc.incident_id] = inc

    def get(self, incident_id: str) -> Incident | None:
        with self._lock:
            return self._incidents.get(incident_id)

    def list_all(self, *, service_id: str | None = None) -> list[Incident]:
        with self._lock:
            items = list(self._incidents.values())
        if service_id is not None:
            items = [inc for inc in items if inc.service_id == service_id]
        items.sort(key=lambda inc: inc.incident_id)
        return items

    def create_idempotent(
        self,
        *,
        idempotency_key: str,
        receipt_id: str,
        args_hash: str,
        service_id: str,
        title: str,
        description: str,
        severity: IncidentSeverity,
        reported_by_role: OperationalRoleName,
    ) -> tuple[dict[str, Any], bool]:
        with self._lock:
            receipt_owner = self._consumed_receipts.get(receipt_id)
            if receipt_owner is not None and receipt_owner != idempotency_key:
                raise ToolError(
                    "Approval receipt reuse across distinct idempotency keys is forbidden"
                )
            existing = self._idempotency.get(idempotency_key)
            if existing is not None:
                prev_hash, prev_result = existing
                if prev_hash != args_hash:
                    raise ToolError(
                        "Idempotency key reuse rejected: payload does not match original request"
                    )
                replay = dict(prev_result)
                replay["idempotent_replay"] = True
                return replay, True

            self._next_seq += 1
            inc_id = f"INC-{self._next_seq}"
            while inc_id in self._incidents:
                self._next_seq += 1
                inc_id = f"INC-{self._next_seq}"

            incident = Incident(
                incident_id=inc_id,
                title=title,
                description=description,
                service_id=service_id,
                severity=severity,
                status=IncidentStatus.OPEN,
                reported_by_role=reported_by_role,
                requires_approval=True,
                created_at=datetime.now(tz=UTC),
            )
            self._incidents[inc_id] = incident
            result = {
                "incident": incident.model_dump(mode="json"),
                "idempotent_replay": False,
            }
            self._idempotency[idempotency_key] = (args_hash, dict(result))
            self._consumed_receipts[receipt_id] = idempotency_key
            return result, False

    def update_idempotent(
        self,
        *,
        idempotency_key: str,
        receipt_id: str,
        args_hash: str,
        incident_id: str,
        status: IncidentStatus,
        resolution_note: str | None,
    ) -> tuple[dict[str, Any], bool]:
        with self._lock:
            receipt_owner = self._consumed_receipts.get(receipt_id)
            if receipt_owner is not None and receipt_owner != idempotency_key:
                raise ToolError(
                    "Approval receipt reuse across distinct idempotency keys is forbidden"
                )
            existing = self._idempotency.get(idempotency_key)
            if existing is not None:
                prev_hash, prev_result = existing
                if prev_hash != args_hash:
                    raise ToolError(
                        "Idempotency key reuse rejected: payload does not match original request"
                    )
                replay = dict(prev_result)
                replay["idempotent_replay"] = True
                return replay, True

            current = self._incidents.get(incident_id)
            if current is None:
                raise ToolError(f"Unknown incident_id: '{incident_id}'")

            updated = current.model_copy(update={"status": status})
            self._incidents[incident_id] = updated
            result: dict[str, Any] = {
                "incident": updated.model_dump(mode="json"),
                "resolution_note": resolution_note,
                "idempotent_replay": False,
            }
            self._idempotency[idempotency_key] = (args_hash, dict(result))
            self._consumed_receipts[receipt_id] = idempotency_key
            return result, False


def _require_write_scope(declared_role: str) -> None:
    token = get_access_token()
    if token is None:
        raise ToolError("Authorization denied: missing authenticated bearer context")
    if "incident:write" not in token.scopes:
        raise ToolError("Authorization denied: missing 'incident:write' scope")
    if not token.subject or token.subject != declared_role:
        raise ToolError(
            "Authorization denied: declared actor role does not match verified token identity"
        )


def create_incident_server(
    store: IncidentStore | None = None,
    *,
    dataset: AcmeCloudDataset | None = None,
    signing_key: str | None = None,
    token_verifier: TokenVerifier | None = None,
    resource_url: str = _DEFAULT_RESOURCE_URL,
) -> MCPServer:
    """Create a bearer-authenticated Incident MCPServer enforcing receipts and idempotency."""
    resolved_data = dataset if dataset is not None else load_acmecloud_dataset()
    resolved_store = store if store is not None else IncidentStore(resolved_data.incidents)
    services_by_id = {svc.service_id: svc for svc in resolved_data.services}
    policy_evaluator = DeterministicPolicyEvaluator(resolved_data.policies[0])

    settings: AcmeCloudSettings | None = None
    if signing_key is not None:
        resolved_signing_key = signing_key
    else:
        settings = AcmeCloudSettings()
        resolved_signing_key = settings.require_approval_signing_key()

    if token_verifier is None:
        settings = settings if settings is not None else AcmeCloudSettings()
        verifier: TokenVerifier = StaticTokenVerifier(
            {
                settings.require_incident_mcp_token(): TokenRecord(
                    client_id="acmecloud-agent",
                    scopes=["incident:read", "incident:write"],
                    subject="oncall_engineer",
                )
            },
            resource_server_url=resource_url,
        )
    else:
        verifier = token_verifier

    server = MCPServer(
        name="acmecloud-incident-mcp",
        title="AcmeCloud Incident MCP",
        description="Incident lookup and approval-gated write operations.",
        version="0.1.0",
        token_verifier=verifier,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(_DEFAULT_ISSUER_URL),
            resource_server_url=AnyHttpUrl(resource_url),
            required_scopes=["incident:read"],
            validate_token_resource=True,
        ),
    )

    read_annotations = ToolAnnotations(
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )
    write_annotations = ToolAnnotations(
        read_only_hint=False,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )

    @server.tool(
        name="get_incident",
        description="Retrieve an incident record by incident_id.",
        annotations=read_annotations,
    )
    def get_incident(incident_id: str) -> dict[str, Any]:
        try:
            validated = IncidentIdInput(incident_id=incident_id)
        except ValidationError as exc:
            raise ToolError(f"Invalid incident_id: {exc}") from exc
        inc = resolved_store.get(validated.incident_id)
        if inc is None:
            raise ToolError(f"Unknown incident_id: '{validated.incident_id}'")
        return inc.model_dump(mode="json")

    @server.tool(
        name="list_incidents",
        description="List incidents, optionally filtered by service_id.",
        annotations=read_annotations,
    )
    def list_incidents(service_id: str | None = None) -> list[dict[str, Any]]:
        try:
            validated = ListIncidentsInput(service_id=service_id)
        except ValidationError as exc:
            raise ToolError(f"Invalid service_id filter: {exc}") from exc
        return [
            inc.model_dump(mode="json")
            for inc in resolved_store.list_all(service_id=validated.service_id)
        ]

    @server.tool(
        name="create_incident",
        description="Create incident after auth scope, policy, approval receipt, and idempotency.",
        annotations=write_annotations,
    )
    def create_incident(
        service_id: str,
        title: str,
        description: str,
        severity: str,
        reported_by_role: str,
        idempotency_key: str,
        approval_receipt: dict[str, Any],
    ) -> dict[str, Any]:
        _require_write_scope(reported_by_role)
        try:
            validated = CreateIncidentInput.model_validate(
                {
                    "service_id": service_id,
                    "title": title,
                    "description": description,
                    "severity": severity,
                    "reported_by_role": reported_by_role,
                    "idempotency_key": idempotency_key,
                    "approval_receipt": approval_receipt,
                }
            )
        except ValidationError as exc:
            raise ToolError(f"Invalid create_incident payload: {exc}") from exc

        service = services_by_id.get(validated.service_id)
        if service is None:
            raise ToolError(f"Unknown service_id: '{validated.service_id}'")

        decision = policy_evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role=validated.reported_by_role,
                action=ActionType.CREATE_INCIDENT,
                severity=validated.severity,
                service_criticality=service.criticality,
                human_approved=True,
                approval_ticket_id=validated.approval_receipt.approval_ticket_id,
            )
        )
        if not decision.allowed:
            raise ToolError(f"Policy denied create_incident: {decision.reason}")

        approver_decision = policy_evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role=validated.approval_receipt.approver_role.value,
                action=ActionType.CREATE_INCIDENT,
                severity=validated.severity,
                service_criticality=service.criticality,
                human_approved=True,
                approval_ticket_id=validated.approval_receipt.approval_ticket_id,
            )
        )
        if not approver_decision.allowed:
            raise ToolError(
                f"Policy denied approver for create_incident: {approver_decision.reason}"
            )

        canonical_payload = {
            "service_id": validated.service_id,
            "title": validated.title,
            "description": validated.description,
            "severity": validated.severity.value,
            "reported_by_role": validated.reported_by_role,
        }
        try:
            verify_approval_receipt(
                validated.approval_receipt,
                tool_name="create_incident",
                payload=canonical_payload,
                signing_key=resolved_signing_key,
            )
        except AuthorizationError as exc:
            raise ToolError(f"Approval receipt rejected: {exc}") from exc

        args_hash = canonical_args_hash("create_incident", canonical_payload)
        result, _ = resolved_store.create_idempotent(
            idempotency_key=validated.idempotency_key,
            receipt_id=validated.approval_receipt.receipt_id,
            args_hash=args_hash,
            service_id=validated.service_id,
            title=validated.title,
            description=validated.description,
            severity=validated.severity,
            reported_by_role=OperationalRoleName(validated.reported_by_role),
        )
        return result

    @server.tool(
        name="update_incident",
        description="Update incident after auth scope, policy, approval receipt, and idempotency.",
        annotations=write_annotations,
    )
    def update_incident(
        incident_id: str,
        status: str,
        actor_role: str,
        idempotency_key: str,
        approval_receipt: dict[str, Any],
        resolution_note: str | None = None,
    ) -> dict[str, Any]:
        _require_write_scope(actor_role)
        try:
            validated = UpdateIncidentInput.model_validate(
                {
                    "incident_id": incident_id,
                    "status": status,
                    "actor_role": actor_role,
                    "idempotency_key": idempotency_key,
                    "approval_receipt": approval_receipt,
                    "resolution_note": resolution_note,
                }
            )
        except ValidationError as exc:
            raise ToolError(f"Invalid update_incident payload: {exc}") from exc

        existing = resolved_store.get(validated.incident_id)
        if existing is None:
            raise ToolError(f"Unknown incident_id: '{validated.incident_id}'")
        service = services_by_id.get(existing.service_id)
        if service is None:
            raise ToolError(f"Unknown service_id for incident: '{existing.service_id}'")

        decision = policy_evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role=validated.actor_role,
                action=ActionType.UPDATE_INCIDENT,
                severity=existing.severity,
                service_criticality=service.criticality,
                human_approved=True,
                approval_ticket_id=validated.approval_receipt.approval_ticket_id,
            )
        )
        if not decision.allowed:
            raise ToolError(f"Policy denied update_incident: {decision.reason}")

        approver_decision = policy_evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role=validated.approval_receipt.approver_role.value,
                action=ActionType.UPDATE_INCIDENT,
                severity=existing.severity,
                service_criticality=service.criticality,
                human_approved=True,
                approval_ticket_id=validated.approval_receipt.approval_ticket_id,
            )
        )
        if not approver_decision.allowed:
            raise ToolError(
                f"Policy denied approver for update_incident: {approver_decision.reason}"
            )

        canonical_payload = {
            "incident_id": validated.incident_id,
            "status": validated.status.value,
            "actor_role": validated.actor_role,
            "resolution_note": validated.resolution_note,
        }
        try:
            verify_approval_receipt(
                validated.approval_receipt,
                tool_name="update_incident",
                payload=canonical_payload,
                signing_key=resolved_signing_key,
            )
        except AuthorizationError as exc:
            raise ToolError(f"Approval receipt rejected: {exc}") from exc

        args_hash = canonical_args_hash("update_incident", canonical_payload)
        result, _ = resolved_store.update_idempotent(
            idempotency_key=validated.idempotency_key,
            receipt_id=validated.approval_receipt.receipt_id,
            args_hash=args_hash,
            incident_id=validated.incident_id,
            status=validated.status,
            resolution_note=validated.resolution_note,
        )
        return result

    return server


def main() -> None:
    """Run Incident MCP server over Streamable HTTP on localhost:8101."""
    settings = AcmeCloudSettings()
    server = create_incident_server(resource_url=settings.incident_mcp_url)
    app = server.streamable_http_app(stateless_http=True, host="127.0.0.1")
    uvicorn.run(app, host="127.0.0.1", port=8101, log_level="info")


if __name__ == "__main__":
    main()
