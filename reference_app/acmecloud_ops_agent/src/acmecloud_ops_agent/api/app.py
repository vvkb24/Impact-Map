"""FastAPI backend exposing /health, /run, /approve, and Swagger /docs."""

from __future__ import annotations

import hmac
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import Field

from acmecloud_ops_agent.agent.state import HumanApprovalInput, IncidentRunRequest
from acmecloud_ops_agent.agent.workflow import IncidentWorkflowRunner
from acmecloud_ops_agent.domain.enums import OperationalRoleName
from acmecloud_ops_agent.domain.errors import AcmeCloudError, WorkflowResumeError
from acmecloud_ops_agent.domain.models import AcmeBaseModel
from acmecloud_ops_agent.mcp_client.client import AcmeMCPClient
from acmecloud_ops_agent.security.auth import AcmeCloudSettings, redact_sensitive_value

_BEARER_SCHEME = HTTPBearer(auto_error=False)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_weak_api_token(token: str | None) -> bool:
    if not token or not token.strip() or len(token.strip()) < 8:
        return True
    lower = token.lower()
    return "replace-" in lower or "local-dev-" in lower


class ApproveRequest(AcmeBaseModel):
    """Validated human-approval resume request bound to a thread_id."""

    thread_id: str = Field(min_length=4, max_length=64)
    approved: bool
    approver_id: str = Field(min_length=2, max_length=64)
    approver_role: OperationalRoleName
    approval_ticket_id: str | None = Field(default=None, max_length=64)
    action_digest: str | None = Field(default=None, min_length=64, max_length=64)
    reason: str = Field(default="", max_length=500)


def create_app(
    runner: IncidentWorkflowRunner | None = None,
    *,
    api_auth_token: str | None = None,
    env: str | None = None,
    host: str = "127.0.0.1",
) -> FastAPI:
    """Build the AcmeCloud MVP FastAPI application."""
    settings = AcmeCloudSettings()
    resolved_env = env if env is not None else settings.env
    resolved_host = host if host else settings.api_host
    resolved_token = api_auth_token if api_auth_token is not None else settings.api_auth_token

    if (resolved_env != "local" or resolved_host not in _LOOPBACK_HOSTS) and _is_weak_api_token(
        resolved_token
    ):
        raise ValueError(
            "api_auth_token must be configured (>=8 chars, non-placeholder) "
            "outside env='local' or when bound to a non-loopback host"
        )

    if runner is None:
        registry_client = AcmeMCPClient(
            settings.registry_mcp_url,
            bearer_token=settings.require_registry_mcp_token(),
        )
        incident_client = AcmeMCPClient(
            settings.incident_mcp_url,
            bearer_token=settings.require_incident_mcp_token(),
        )
        resolved_runner = IncidentWorkflowRunner(
            registry_client,
            incident_client,
            signing_key=settings.require_approval_signing_key(),
        )
    else:
        resolved_runner = runner

    app = FastAPI(
        title="AcmeCloud Incident Operations Agent",
        version="0.1.0",
        description=(
            "MVP FastAPI interface for AcmeCloud LangGraph triage and human-approval resume. "
            "Uses non-durable MemorySaver checkpointing."
        ),
        docs_url="/docs" if resolved_env != "production" else None,
        redoc_url="/redoc" if resolved_env != "production" else None,
        openapi_url="/openapi.json" if resolved_env != "production" else None,
    )

    def _verify_api_auth(
        credentials: Annotated[
            HTTPAuthorizationCredentials | None,
            Security(_BEARER_SCHEME),
        ] = None,
    ) -> None:
        require_auth = resolved_token is not None or resolved_env != "local"
        if not require_auth:
            return
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer authorization token",
            )
        assert resolved_token is not None
        if not hmac.compare_digest(credentials.credentials, resolved_token):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Bearer authorization token",
            )

    @app.get("/health")
    def health() -> dict[str, str]:
        """Unauthenticated health check reporting MemorySaver non-durability."""
        return {
            "status": "ok",
            "mode": f"mvp_{resolved_env}",
            "checkpointer": "MemorySaver (non-durable across process restarts)",
        }

    @app.post("/run", dependencies=[Depends(_verify_api_auth)])
    async def run_workflow(req: IncidentRunRequest) -> dict[str, Any]:
        """Start an AcmeCloud incident workflow until completion or human approval interrupt."""
        try:
            return await resolved_runner.start_incident_workflow(
                thread_id=req.thread_id,
                service_id=req.service_id,
                incident_query=req.incident_query,
                actor_role=req.actor_role,
                proposed_severity=req.proposed_severity,
            )
        except AcmeCloudError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(redact_sensitive_value(str(exc))),
            ) from exc

    @app.post("/approve", dependencies=[Depends(_verify_api_auth)])
    async def approve_workflow(req: ApproveRequest) -> dict[str, Any]:
        """Resume an interrupted workflow on the exact same thread_id."""
        approval = HumanApprovalInput(
            approved=req.approved,
            approver_id=req.approver_id,
            approver_role=req.approver_role,
            approval_ticket_id=req.approval_ticket_id,
            action_digest=req.action_digest,
            reason=req.reason,
        )
        try:
            return await resolved_runner.resume_incident_workflow(
                thread_id=req.thread_id,
                approval=approval,
            )
        except WorkflowResumeError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(redact_sensitive_value(str(exc))),
            ) from exc
        except AcmeCloudError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(redact_sensitive_value(str(exc))),
            ) from exc

    return app
