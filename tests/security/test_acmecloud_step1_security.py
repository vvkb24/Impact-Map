from __future__ import annotations

import asyncio
import json
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
import uvicorn
from acmecloud_ops_agent.agent.state import HumanApprovalInput
from acmecloud_ops_agent.agent.workflow import IncidentWorkflowRunner
from acmecloud_ops_agent.api.app import create_app
from acmecloud_ops_agent.data.fixtures import load_acmecloud_dataset
from acmecloud_ops_agent.domain.enums import IncidentSeverity, OperationalRoleName
from acmecloud_ops_agent.domain.errors import MCPClientError
from acmecloud_ops_agent.mcp_client.client import AcmeMCPClient
from acmecloud_ops_agent.mcp_servers.incident_mcp import (
    IncidentStore,
    create_incident_server,
)
from acmecloud_ops_agent.mcp_servers.service_registry_mcp import (
    create_service_registry_server,
)
from acmecloud_ops_agent.security.auth import (
    StaticTokenVerifier,
    TokenRecord,
    issue_approval_receipt,
)
from fastapi.testclient import TestClient
from mcp.server.mcpserver import MCPServer

pytestmark = pytest.mark.security

_REGISTRY_TOKEN = "sec-secret-registry-bearer-token-991"
_INCIDENT_TOKEN = "sec-secret-incident-bearer-token-992"
_READONLY_INCIDENT_TOKEN = "sec-readonly-incident-token-993"
_SIGNING_KEY = "sec-super-secret-hmac-signing-key-994"
_API_TOKEN = "sec-fastapi-bearer-token-995"

_MCP_INIT_BODY: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "security-probe", "version": "0.1.0"},
    },
}


class _NoSignalServer(uvicorn.Server):
    def install_signal_handlers(self) -> None:
        return None


def _bind_ephemeral_port() -> tuple[socket.socket, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(128)
    port = int(sock.getsockname()[1])
    return sock, port


@asynccontextmanager
async def _run_ephemeral_mcp_app(
    server_factory: Any,
) -> AsyncIterator[str]:
    sock, port = _bind_ephemeral_port()
    resource_url = f"http://127.0.0.1:{port}/mcp"
    mcp_server: MCPServer = server_factory(resource_url)
    app = mcp_server.streamable_http_app(stateless_http=True, host="127.0.0.1")
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    uvi_server = _NoSignalServer(config)
    serve_task = asyncio.create_task(uvi_server.serve(sockets=[sock]))
    try:
        for _ in range(100):
            if uvi_server.started:
                break
            await asyncio.sleep(0.02)
        else:
            raise TimeoutError(f"Ephemeral MCP server did not start on {resource_url}")
        yield resource_url
    finally:
        uvi_server.should_exit = True
        try:
            await asyncio.wait_for(serve_task, timeout=5.0)
        finally:
            sock.close()


def _bypass_localhost_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


@pytest.mark.asyncio
async def test_mcp_servers_reject_missing_wrong_and_insufficient_scope_tokens(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _bypass_localhost_proxy(monkeypatch)
    monkeypatch.setenv("ACMECLOUD_REGISTRY_MCP_TOKEN", _REGISTRY_TOKEN)
    monkeypatch.setenv("ACMECLOUD_INCIDENT_MCP_TOKEN", _INCIDENT_TOKEN)
    monkeypatch.setenv("ACMECLOUD_APPROVAL_SIGNING_KEY", _SIGNING_KEY)

    dataset = load_acmecloud_dataset()
    store = IncidentStore(dataset.incidents)
    initial_count = len(dataset.incidents)

    async with (
        _run_ephemeral_mcp_app(
            lambda url: create_service_registry_server(dataset=dataset, resource_url=url)
        ) as registry_url,
        _run_ephemeral_mcp_app(
            lambda url: create_incident_server(
                store=store,
                dataset=dataset,
                signing_key=_SIGNING_KEY,
                token_verifier=StaticTokenVerifier(
                    {
                        _INCIDENT_TOKEN: TokenRecord(
                            client_id="acme-writer",
                            scopes=["incident:read", "incident:write"],
                            subject="oncall_engineer",
                        ),
                        _READONLY_INCIDENT_TOKEN: TokenRecord(
                            client_id="acme-reader",
                            scopes=["incident:read"],
                            subject="read_only_auditor",
                        ),
                    },
                    resource_server_url=url,
                ),
                resource_url=url,
            )
        ) as incident_url,
    ):
        headers_json = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        async with httpx.AsyncClient(timeout=5.0) as raw_client:
            for target_url in (registry_url, incident_url):
                unauth = await raw_client.post(
                    target_url,
                    json=_MCP_INIT_BODY,
                    headers=headers_json,
                )
                assert unauth.status_code in (401, 403)

                wrong = await raw_client.post(
                    target_url,
                    json=_MCP_INIT_BODY,
                    headers={**headers_json, "Authorization": "Bearer wrong-token-123"},
                )
                assert wrong.status_code in (401, 403)

        readonly_client = AcmeMCPClient(incident_url, bearer_token=_READONLY_INCIDENT_TOKEN)
        listed = await readonly_client.call_read_tool("list_incidents")
        assert len(listed) == initial_count

        payload: dict[str, Any] = {
            "service_id": "payment-api",
            "title": "Scope escalation attempt",
            "description": "Read-only scoped token attempting create_incident.",
            "severity": "SEV1",
            "reported_by_role": "oncall_engineer",
        }
        valid_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=payload,
            approver_id="alice-oncall",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-9001",
            signing_key=_SIGNING_KEY,
        )
        with pytest.raises(MCPClientError):
            await readonly_client.call_write_tool(
                "create_incident",
                {
                    **payload,
                    "idempotency_key": "idem-sec-scope-001",
                    "approval_receipt": valid_receipt.model_dump(mode="json"),
                },
            )
        assert len(store.list_all()) == initial_count


@pytest.mark.asyncio
async def test_incident_mcp_rejects_missing_forged_expired_and_mismatched_receipts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _bypass_localhost_proxy(monkeypatch)
    monkeypatch.setenv("ACMECLOUD_INCIDENT_MCP_TOKEN", _INCIDENT_TOKEN)
    monkeypatch.setenv("ACMECLOUD_APPROVAL_SIGNING_KEY", _SIGNING_KEY)

    dataset = load_acmecloud_dataset()
    store = IncidentStore(dataset.incidents)
    initial_count = len(dataset.incidents)

    async with _run_ephemeral_mcp_app(
        lambda url: create_incident_server(
            store=store,
            dataset=dataset,
            signing_key=_SIGNING_KEY,
            resource_url=url,
        )
    ) as incident_url:
        client = AcmeMCPClient(incident_url, bearer_token=_INCIDENT_TOKEN)
        base_payload: dict[str, Any] = {
            "service_id": "payment-api",
            "title": "Direct write bypass attempt",
            "description": (
                "Attempt to call create_incident without valid workflow interrupt receipt."
            ),
            "severity": "SEV1",
            "reported_by_role": "oncall_engineer",
        }

        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **base_payload,
                    "idempotency_key": "idem-sec-missing-001",
                },
            )

        valid_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=base_payload,
            approver_id="alice-oncall",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-9002",
            signing_key=_SIGNING_KEY,
        )
        forged_receipt = valid_receipt.model_copy(update={"signature": "f" * 64})
        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **base_payload,
                    "idempotency_key": "idem-sec-forged-001",
                    "approval_receipt": forged_receipt.model_dump(mode="json"),
                },
            )

        expired_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=base_payload,
            approver_id="alice-oncall",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-9003",
            signing_key=_SIGNING_KEY,
            ttl_seconds=1,
            now_ts=1_000_000_000,
        )
        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **base_payload,
                    "idempotency_key": "idem-sec-expired-001",
                    "approval_receipt": expired_receipt.model_dump(mode="json"),
                },
            )

        mismatched_payload_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload={**base_payload, "title": "Approved for a completely different incident"},
            approver_id="alice-oncall",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-9004",
            signing_key=_SIGNING_KEY,
        )
        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **base_payload,
                    "idempotency_key": "idem-sec-mismatch-001",
                    "approval_receipt": mismatched_payload_receipt.model_dump(mode="json"),
                },
            )

        wrong_tool_receipt = issue_approval_receipt(
            tool_name="update_incident",
            payload=base_payload,
            approver_id="alice-oncall",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-9005",
            signing_key=_SIGNING_KEY,
        )
        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **base_payload,
                    "idempotency_key": "idem-sec-tool-001",
                    "approval_receipt": wrong_tool_receipt.model_dump(mode="json"),
                },
            )

        spoofed_role_payload = {
            **base_payload,
            "reported_by_role": OperationalRoleName.INCIDENT_COMMANDER.value,
        }
        spoofed_role_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=spoofed_role_payload,
            approver_id="bob-cmd",
            approver_role=OperationalRoleName.INCIDENT_COMMANDER,
            approval_ticket_id="APR-9006",
            signing_key=_SIGNING_KEY,
        )
        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **spoofed_role_payload,
                    "idempotency_key": "idem-sec-spoof-001",
                    "approval_receipt": spoofed_role_receipt.model_dump(mode="json"),
                },
            )

        service_owner_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=base_payload,
            approver_id="carol-owner",
            approver_role=OperationalRoleName.SERVICE_OWNER,
            approval_ticket_id="APR-9007",
            signing_key=_SIGNING_KEY,
        )
        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **base_payload,
                    "idempotency_key": "idem-sec-owner-001",
                    "approval_receipt": service_owner_receipt.model_dump(mode="json"),
                },
            )

        assert len(store.list_all()) == initial_count

        consumed_ok = await client.call_write_tool(
            "create_incident",
            {
                **base_payload,
                "idempotency_key": "idem-sec-consume-001",
                "approval_receipt": valid_receipt.model_dump(mode="json"),
            },
        )
        assert consumed_ok["idempotent_replay"] is False
        assert len(store.list_all()) == initial_count + 1

        replayed_same_key = await client.call_write_tool(
            "create_incident",
            {
                **base_payload,
                "idempotency_key": "idem-sec-consume-001",
                "approval_receipt": valid_receipt.model_dump(mode="json"),
            },
        )
        assert replayed_same_key["idempotent_replay"] is True
        assert len(store.list_all()) == initial_count + 1

        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **base_payload,
                    "idempotency_key": "idem-sec-consume-002-diff",
                    "approval_receipt": valid_receipt.model_dump(mode="json"),
                },
            )
        assert len(store.list_all()) == initial_count + 1


def test_fastapi_auth_rejects_unauthenticated_and_fails_closed_outside_local(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in (
        "ACMECLOUD_ENV",
        "ACMECLOUD_LLM_PROVIDER",
        "ACMECLOUD_REGISTRY_MCP_TOKEN",
        "ACMECLOUD_INCIDENT_MCP_TOKEN",
        "ACMECLOUD_APPROVAL_SIGNING_KEY",
        "ACMECLOUD_API_AUTH_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)

    with pytest.raises(ValueError):
        create_app(env="production", api_auth_token=None)

    with pytest.raises(ValueError):
        create_app(env="production", api_auth_token="replace-with-token")

    with pytest.raises(ValueError):
        create_app(env="production", api_auth_token="local-dev-api-token")

    with pytest.raises(ValueError):
        create_app(env="local", host="0.0.0.0", api_auth_token=None)

    with pytest.raises(ValueError):
        create_app(env="local", host="0.0.0.0", api_auth_token="local-dev-api-token")

    dataset = load_acmecloud_dataset()
    dummy_registry = AcmeMCPClient("http://127.0.0.1:8102/mcp", bearer_token=_REGISTRY_TOKEN)
    dummy_incident = AcmeMCPClient("http://127.0.0.1:8101/mcp", bearer_token=_INCIDENT_TOKEN)
    runner = IncidentWorkflowRunner(
        dummy_registry,
        dummy_incident,
        signing_key=_SIGNING_KEY,
        dataset=dataset,
    )

    monkeypatch.setenv("ACMECLOUD_ENV", "production")
    monkeypatch.setenv("ACMECLOUD_LLM_PROVIDER", "openai")
    monkeypatch.setenv("ACMECLOUD_REGISTRY_MCP_TOKEN", _REGISTRY_TOKEN)
    monkeypatch.setenv("ACMECLOUD_INCIDENT_MCP_TOKEN", _INCIDENT_TOKEN)
    monkeypatch.setenv("ACMECLOUD_APPROVAL_SIGNING_KEY", _SIGNING_KEY)
    with pytest.raises(ValueError):
        create_app(runner=runner)

    monkeypatch.setenv("ACMECLOUD_API_AUTH_TOKEN", _API_TOKEN)
    env_default_prod_app = create_app(runner=runner)
    with TestClient(env_default_prod_app) as env_prod_client:
        assert env_prod_client.get("/health").status_code == 200
        assert env_prod_client.get("/docs").status_code == 404
        assert env_prod_client.get("/redoc").status_code == 404
        assert env_prod_client.get("/openapi.json").status_code == 404
    monkeypatch.delenv("ACMECLOUD_ENV", raising=False)
    monkeypatch.delenv("ACMECLOUD_LLM_PROVIDER", raising=False)
    monkeypatch.delenv("ACMECLOUD_API_AUTH_TOKEN", raising=False)

    local_protected_app = create_app(runner=runner, api_auth_token=_API_TOKEN, env="local")
    with TestClient(local_protected_app) as client:
        assert client.get("/health").status_code == 200

        run_payload = {
            "service_id": "payment-api",
            "incident_query": "Payment API auth protection test",
            "actor_role": "oncall_engineer",
            "proposed_severity": "SEV2",
        }
        approve_payload = {
            "thread_id": "thr-sec-auth-001",
            "approved": True,
            "approver_id": "alice",
            "approver_role": "oncall_engineer",
            "approval_ticket_id": "APR-9100",
        }

        assert client.post("/run", json=run_payload).status_code == 401
        assert (
            client.post(
                "/run",
                json=run_payload,
                headers={"Authorization": "Bearer wrong-api-token"},
            ).status_code
            == 401
        )
        assert client.post("/approve", json=approve_payload).status_code == 401
        assert (
            client.post(
                "/approve",
                json=approve_payload,
                headers={"Authorization": "Bearer wrong-api-token"},
            ).status_code
            == 401
        )

    prod_app = create_app(runner=runner, api_auth_token=_API_TOKEN, env="production")
    with TestClient(prod_app) as prod_client:
        assert prod_client.get("/health").status_code == 200
        assert prod_client.get("/docs").status_code == 404
        assert prod_client.get("/redoc").status_code == 404
        assert prod_client.get("/openapi.json").status_code == 404
        assert prod_client.post("/run", json={"service_id": "payment-api"}).status_code == 401
        assert (
            prod_client.post(
                "/approve",
                json={
                    "thread_id": "thr-prod-001",
                    "approved": True,
                    "approver_id": "alice",
                    "approver_role": "oncall_engineer",
                },
            ).status_code
            == 401
        )


@pytest.mark.asyncio
async def test_workflow_trace_events_contain_zero_raw_tokens_or_hmac_signatures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _bypass_localhost_proxy(monkeypatch)
    monkeypatch.setenv("ACMECLOUD_REGISTRY_MCP_TOKEN", _REGISTRY_TOKEN)
    monkeypatch.setenv("ACMECLOUD_INCIDENT_MCP_TOKEN", _INCIDENT_TOKEN)
    monkeypatch.setenv("ACMECLOUD_APPROVAL_SIGNING_KEY", _SIGNING_KEY)

    dataset = load_acmecloud_dataset()
    store = IncidentStore(dataset.incidents)

    async with (
        _run_ephemeral_mcp_app(
            lambda url: create_service_registry_server(dataset=dataset, resource_url=url)
        ) as registry_url,
        _run_ephemeral_mcp_app(
            lambda url: create_incident_server(
                store=store,
                dataset=dataset,
                signing_key=_SIGNING_KEY,
                resource_url=url,
            )
        ) as incident_url,
    ):
        registry_client = AcmeMCPClient(registry_url, bearer_token=_REGISTRY_TOKEN)
        incident_client = AcmeMCPClient(incident_url, bearer_token=_INCIDENT_TOKEN)
        runner = IncidentWorkflowRunner(
            registry_client,
            incident_client,
            signing_key=_SIGNING_KEY,
            dataset=dataset,
        )

        leaked_bearer_in_query = "leaked-query-bearer-secret-xyz"
        started = await runner.start_incident_workflow(
            thread_id="thr-sec-trace-001",
            service_id="payment-api",
            incident_query=f"Payment API 503 with header Bearer {leaked_bearer_in_query} in logs",
            actor_role=OperationalRoleName.ONCALL_ENGINEER.value,
            proposed_severity=IncidentSeverity.SEV1,
        )
        resumed = await runner.resume_incident_workflow(
            thread_id="thr-sec-trace-001",
            approval=HumanApprovalInput(
                approved=True,
                approver_id="alice-oncall",
                approver_role=OperationalRoleName.INCIDENT_COMMANDER,
                approval_ticket_id="APR-9200",
                action_digest=started["interrupt_payload"]["action_digest"],
                reason="Confirmed with Bearer reason-secret-token-abc",
            ),
        )
        assert resumed["status"] == "COMPLETED"

        serialized_traces = json.dumps(
            {
                "started_traces": started["trace_events"],
                "resumed_traces": resumed["trace_events"],
            },
            sort_keys=True,
        )
        for secret in (
            _REGISTRY_TOKEN,
            _INCIDENT_TOKEN,
            _SIGNING_KEY,
            leaked_bearer_in_query,
            "reason-secret-token-abc",
        ):
            assert secret not in serialized_traces

        # Verify no 64-hex HMAC signature value leaked into trace events
        for event in resumed["trace_events"]:
            details_json = json.dumps(event.get("details", {}), sort_keys=True)
            assert "signature" not in details_json.lower() or "[REDACTED]" in details_json
