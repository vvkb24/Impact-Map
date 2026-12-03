"""Independent Service Registry MCP server (official MCP v2 MCPServer)."""

from __future__ import annotations

from typing import Any

import uvicorn
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl, ValidationError

from acmecloud_ops_agent.data.fixtures import AcmeCloudDataset, load_acmecloud_dataset
from acmecloud_ops_agent.domain.models import AcmeBaseModel, SlugId
from acmecloud_ops_agent.security.auth import AcmeCloudSettings, StaticTokenVerifier, TokenRecord

_DEFAULT_RESOURCE_URL = "http://127.0.0.1:8102/mcp"
_DEFAULT_ISSUER_URL = "https://acmecloud.example/auth"


class ServiceIdInput(AcmeBaseModel):
    """Validated service_id input for registry MCP lookups."""

    service_id: SlugId


def create_service_registry_server(
    dataset: AcmeCloudDataset | None = None,
    *,
    token_verifier: TokenVerifier | None = None,
    resource_url: str = _DEFAULT_RESOURCE_URL,
) -> MCPServer:
    """Create a bearer-authenticated Service Registry MCPServer instance."""
    resolved_data = dataset if dataset is not None else load_acmecloud_dataset()
    services_by_id = {svc.service_id: svc for svc in resolved_data.services}
    teams_by_id = {team.team_id: team for team in resolved_data.teams}
    ownerships_by_service = {own.service_id: own for own in resolved_data.ownerships}

    if token_verifier is None:
        settings = AcmeCloudSettings()
        verifier: TokenVerifier = StaticTokenVerifier(
            {
                settings.require_registry_mcp_token(): TokenRecord(
                    client_id="acmecloud-agent",
                    scopes=["registry:read"],
                    subject="oncall_engineer",
                )
            },
            resource_server_url=resource_url,
        )
    else:
        verifier = token_verifier

    server = MCPServer(
        name="acmecloud-service-registry-mcp",
        title="AcmeCloud Service Registry MCP",
        description="Read-only service, ownership, and dependency lookup tools.",
        version="0.1.0",
        token_verifier=verifier,
        auth=AuthSettings(
            issuer_url=AnyHttpUrl(_DEFAULT_ISSUER_URL),
            resource_server_url=AnyHttpUrl(resource_url),
            required_scopes=["registry:read"],
            validate_token_resource=True,
        ),
    )

    read_annotations = ToolAnnotations(
        read_only_hint=True,
        destructive_hint=False,
        idempotent_hint=True,
        open_world_hint=False,
    )

    @server.tool(
        name="get_service",
        description="Fetch service metadata by service_id.",
        annotations=read_annotations,
    )
    def get_service(service_id: str) -> dict[str, Any]:
        """Return service details for a validated service_id."""
        try:
            validated = ServiceIdInput(service_id=service_id)
        except ValidationError as exc:
            raise ToolError(f"Invalid service_id: {exc}") from exc
        service = services_by_id.get(validated.service_id)
        if service is None:
            raise ToolError(f"Unknown service_id: '{validated.service_id}'")
        return service.model_dump(mode="json")

    @server.tool(
        name="get_service_owner",
        description="Fetch owning team and escalation roles for a service.",
        annotations=read_annotations,
    )
    def get_service_owner(service_id: str) -> dict[str, Any]:
        """Return ownership and team channel metadata for a service."""
        try:
            validated = ServiceIdInput(service_id=service_id)
        except ValidationError as exc:
            raise ToolError(f"Invalid service_id: {exc}") from exc
        ownership = ownerships_by_service.get(validated.service_id)
        if ownership is None:
            raise ToolError(f"Unknown service_id: '{validated.service_id}'")
        team = teams_by_id[ownership.team_id]
        return {
            "service_id": ownership.service_id,
            "team_id": team.team_id,
            "team_name": team.name,
            "oncall_channel": team.oncall_channel,
            "primary_role": ownership.primary_role.value,
            "escalation_role": ownership.escalation_role.value,
        }

    @server.tool(
        name="get_service_dependencies",
        description="List direct downstream dependencies for a service.",
        annotations=read_annotations,
    )
    def get_service_dependencies(service_id: str) -> list[dict[str, Any]]:
        """Return direct downstream service dependencies."""
        try:
            validated = ServiceIdInput(service_id=service_id)
        except ValidationError as exc:
            raise ToolError(f"Invalid service_id: {exc}") from exc
        if validated.service_id not in services_by_id:
            raise ToolError(f"Unknown service_id: '{validated.service_id}'")
        deps: list[dict[str, Any]] = []
        for dep in resolved_data.dependencies:
            if dep.source_service_id == validated.service_id:
                target = services_by_id[dep.target_service_id]
                deps.append(
                    {
                        "service_id": target.service_id,
                        "name": target.name,
                        "criticality": target.criticality.value,
                        "dependency_type": dep.dependency_type,
                        "critical": dep.critical,
                    }
                )
        deps.sort(key=lambda item: str(item["service_id"]))
        return deps

    @server.tool(
        name="list_services",
        description="List all registered AcmeCloud services.",
        annotations=read_annotations,
    )
    def list_services() -> list[dict[str, Any]]:
        """Return all registered enterprise services sorted by service_id."""
        return [
            svc.model_dump(mode="json")
            for svc in sorted(resolved_data.services, key=lambda s: s.service_id)
        ]

    return server


def main() -> None:
    """Run Service Registry MCP server over Streamable HTTP on localhost:8102."""
    settings = AcmeCloudSettings()
    server = create_service_registry_server(resource_url=settings.registry_mcp_url)
    app = server.streamable_http_app(stateless_http=True, host="127.0.0.1")
    uvicorn.run(app, host="127.0.0.1", port=8102, log_level="info")


if __name__ == "__main__":
    main()
