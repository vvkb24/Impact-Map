"""Typer CLI for executing the AcmeCloud reference agent and API server."""

from __future__ import annotations

import asyncio
import json
from typing import Annotated

import typer
import uvicorn

from acmecloud_ops_agent.agent.state import HumanApprovalInput
from acmecloud_ops_agent.agent.workflow import IncidentWorkflowRunner
from acmecloud_ops_agent.api.app import create_app
from acmecloud_ops_agent.domain.enums import IncidentSeverity, OperationalRoleName
from acmecloud_ops_agent.mcp_client.client import AcmeMCPClient
from acmecloud_ops_agent.security.auth import AcmeCloudSettings

app = typer.Typer(
    name="acmecloud",
    help="AcmeCloud Incident Operations reference agent CLI (MVP).",
    no_args_is_help=True,
)


@app.command("run-incident")
def run_incident(
    query: Annotated[
        str,
        typer.Option("--query", help="Incident symptom description."),
    ],
    service_id: Annotated[
        str,
        typer.Option("--service", help="Target AcmeCloud service_id."),
    ] = "payment-api",
    actor_role: Annotated[
        str,
        typer.Option("--role", help="Caller operational role."),
    ] = "oncall_engineer",
    severity: Annotated[
        IncidentSeverity,
        typer.Option("--severity"),
    ] = IncidentSeverity.SEV1,
    approve: Annotated[
        bool,
        typer.Option("--approve", help="Approve pending action after pause."),
    ] = False,
    approver_id: Annotated[
        str,
        typer.Option("--approver-id"),
    ] = "cli-operator",
    approval_ticket: Annotated[
        str,
        typer.Option("--ticket-id"),
    ] = "APR-1001",
) -> None:
    """Execute one incident triage workflow against configured MCP servers."""
    settings = AcmeCloudSettings()
    registry_client = AcmeMCPClient(
        settings.registry_mcp_url,
        bearer_token=settings.require_registry_mcp_token(),
    )
    incident_client = AcmeMCPClient(
        settings.incident_mcp_url,
        bearer_token=settings.require_incident_mcp_token(),
    )
    runner = IncidentWorkflowRunner(
        registry_client,
        incident_client,
        signing_key=settings.require_approval_signing_key(),
    )

    async def _execute() -> dict[str, object]:
        started = await runner.start_incident_workflow(
            service_id=service_id,
            incident_query=query,
            actor_role=actor_role,
            proposed_severity=severity,
        )
        if started.get("status") != "AWAITING_APPROVAL":
            return started
        if not approve:
            return started
        interrupt_payload = started.get("interrupt_payload", {})
        digest = (
            str(interrupt_payload.get("action_digest", ""))
            if isinstance(interrupt_payload, dict)
            else ""
        )
        return await runner.resume_incident_workflow(
            thread_id=str(started["thread_id"]),
            approval=HumanApprovalInput(
                approved=True,
                approver_id=approver_id,
                approver_role=OperationalRoleName.INCIDENT_COMMANDER,
                approval_ticket_id=approval_ticket,
                action_digest=digest or None,
                reason="Approved via AcmeCloud CLI",
            ),
        )

    result = asyncio.run(_execute())
    typer.echo(json.dumps(result, indent=2, ensure_ascii=True))


@app.command("serve")
def serve(
    host: Annotated[
        str,
        typer.Option("--host", help="Bind host (defaults to localhost)."),
    ] = "127.0.0.1",
    port: Annotated[
        int,
        typer.Option("--port", help="HTTP port."),
    ] = 8000,
) -> None:
    """Start the AcmeCloud FastAPI server with Swagger UI at /docs."""
    settings = AcmeCloudSettings()
    fastapi_app = create_app(
        env=settings.env,
        api_auth_token=settings.api_auth_token,
        host=host,
    )
    uvicorn.run(fastapi_app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    app()
