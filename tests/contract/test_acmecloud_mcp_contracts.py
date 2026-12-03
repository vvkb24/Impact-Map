from __future__ import annotations

import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx2
import pytest
import uvicorn
from acmecloud_ops_agent.data.fixtures import load_acmecloud_dataset
from acmecloud_ops_agent.domain.enums import IncidentStatus, OperationalRoleName
from acmecloud_ops_agent.domain.errors import MCPClientError
from acmecloud_ops_agent.mcp_client.client import AcmeMCPClient
from acmecloud_ops_agent.mcp_servers.incident_mcp import (
    IncidentStore,
    create_incident_server,
)
from acmecloud_ops_agent.mcp_servers.service_registry_mcp import (
    create_service_registry_server,
)
from acmecloud_ops_agent.security.auth import issue_approval_receipt
from mcp.server.mcpserver import MCPServer

pytestmark = pytest.mark.contract

_REGISTRY_TOKEN = "contract-registry-token"
_INCIDENT_TOKEN = "contract-incident-token"
_SIGNING_KEY = "contract-approval-signing-key-32chars"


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


class _TransientFailTransport(httpx2.AsyncBaseTransport):
    def __init__(self, fail_attempts: int) -> None:
        self._remaining_failures = fail_attempts
        self.attempt_count = 0
        self._inner = httpx2.AsyncHTTPTransport()

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        self.attempt_count += 1
        if self._remaining_failures > 0:
            self._remaining_failures -= 1
            raise httpx2.ConnectError("Simulated transient MCP transport failure", request=request)
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def _bypass_localhost_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")


@pytest.mark.asyncio
async def test_mcp_servers_expose_expected_tools_and_normalized_schemas(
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

        reg_tools = await registry_client.list_tools()
        reg_by_name = {tool["name"]: tool for tool in reg_tools}
        assert set(reg_by_name.keys()) == {
            "get_service",
            "get_service_owner",
            "get_service_dependencies",
            "list_services",
        }
        for name in ("get_service", "get_service_owner", "get_service_dependencies"):
            schema = reg_by_name[name]["input_schema"]
            assert schema["type"] == "object"
            assert "service_id" in schema["properties"]
            assert "service_id" in schema.get("required", [])
            assert reg_by_name[name]["annotations"].get("read_only_hint") is True
        assert reg_by_name["list_services"]["input_schema"]["type"] == "object"
        assert reg_by_name["list_services"]["annotations"].get("read_only_hint") is True

        inc_tools = await incident_client.list_tools()
        inc_by_name = {tool["name"]: tool for tool in inc_tools}
        assert set(inc_by_name.keys()) == {
            "get_incident",
            "list_incidents",
            "create_incident",
            "update_incident",
        }
        assert inc_by_name["get_incident"]["annotations"].get("read_only_hint") is True
        assert inc_by_name["list_incidents"]["annotations"].get("read_only_hint") is True
        assert inc_by_name["create_incident"]["annotations"].get("read_only_hint") is False
        assert inc_by_name["update_incident"]["annotations"].get("read_only_hint") is False

        create_props = inc_by_name["create_incident"]["input_schema"]["properties"]
        assert {
            "service_id",
            "title",
            "description",
            "severity",
            "reported_by_role",
            "idempotency_key",
            "approval_receipt",
        }.issubset(create_props.keys())

        update_props = inc_by_name["update_incident"]["input_schema"]["properties"]
        assert {
            "incident_id",
            "status",
            "actor_role",
            "idempotency_key",
            "approval_receipt",
        }.issubset(update_props.keys())

        services = await registry_client.call_read_tool("list_services")
        assert len(services) == len(dataset.services)

        owner = await registry_client.call_read_tool(
            "get_service_owner", {"service_id": "payment-api"}
        )
        assert owner["team_id"] == "payments-team"

        deps = await registry_client.call_read_tool(
            "get_service_dependencies", {"service_id": "checkout-api"}
        )
        assert {item["service_id"] for item in deps} == {"ledger-db", "payment-api"}

        with pytest.raises(MCPClientError):
            await registry_client.call_read_tool("get_service", {"service_id": "unknown-svc"})

        with pytest.raises(MCPClientError):
            await registry_client.call_read_tool("get_service", {"service_id": "INVALID_SLUG"})


@pytest.mark.asyncio
async def test_incident_mcp_write_tools_enforce_receipts_and_idempotency(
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

        create_payload: dict[str, Any] = {
            "service_id": "payment-api",
            "title": "Payment gateway timeout spike",
            "description": "Increased 504 timeouts observed on payment gateway upstream.",
            "severity": "SEV1",
            "reported_by_role": "oncall_engineer",
        }
        create_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=create_payload,
            approver_id="alice-oncall",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-5001",
            signing_key=_SIGNING_KEY,
        )
        create_args: dict[str, Any] = {
            **create_payload,
            "idempotency_key": "idem-create-5001",
            "approval_receipt": create_receipt.model_dump(mode="json"),
        }

        created = await client.call_write_tool("create_incident", create_args)
        assert created["idempotent_replay"] is False
        created_id = created["incident"]["incident_id"]

        replayed = await client.call_write_tool("create_incident", create_args)
        assert replayed["idempotent_replay"] is True
        assert replayed["incident"]["incident_id"] == created_id

        all_incidents = await client.call_read_tool("list_incidents")
        assert len(all_incidents) == initial_count + 1

        changed_payload: dict[str, Any] = {
            **create_payload,
            "title": "Different title reusing same idempotency key",
        }
        changed_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=changed_payload,
            approver_id="alice-oncall",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-5002",
            signing_key=_SIGNING_KEY,
        )
        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **changed_payload,
                    "idempotency_key": "idem-create-5001",
                    "approval_receipt": changed_receipt.model_dump(mode="json"),
                },
            )

        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "create_incident",
                {
                    **create_payload,
                    "idempotency_key": "idem-create-5002-reuse",
                    "approval_receipt": create_receipt.model_dump(mode="json"),
                },
            )

        update_payload: dict[str, Any] = {
            "incident_id": created_id,
            "status": IncidentStatus.MITIGATING.value,
            "actor_role": OperationalRoleName.ONCALL_ENGINEER.value,
            "resolution_note": "Failover traffic shifted to secondary processor.",
        }
        update_receipt = issue_approval_receipt(
            tool_name="update_incident",
            payload=update_payload,
            approver_id="bob-cmd",
            approver_role=OperationalRoleName.INCIDENT_COMMANDER,
            approval_ticket_id="APR-5003",
            signing_key=_SIGNING_KEY,
        )
        update_args: dict[str, Any] = {
            **update_payload,
            "idempotency_key": "idem-update-5003",
            "approval_receipt": update_receipt.model_dump(mode="json"),
        }
        updated = await client.call_write_tool("update_incident", update_args)
        assert updated["idempotent_replay"] is False
        assert updated["incident"]["status"] == IncidentStatus.MITIGATING.value

        replayed_update = await client.call_write_tool("update_incident", update_args)
        assert replayed_update["idempotent_replay"] is True
        assert replayed_update["incident"]["status"] == IncidentStatus.MITIGATING.value

        mismatched_update_payload: dict[str, Any] = {
            **update_payload,
            "status": IncidentStatus.RESOLVED.value,
        }
        mismatched_update_receipt = issue_approval_receipt(
            tool_name="update_incident",
            payload=mismatched_update_payload,
            approver_id="bob-cmd",
            approver_role=OperationalRoleName.INCIDENT_COMMANDER,
            approval_ticket_id="APR-5004",
            signing_key=_SIGNING_KEY,
        )
        with pytest.raises(MCPClientError):
            await client.call_write_tool(
                "update_incident",
                {
                    **mismatched_update_payload,
                    "idempotency_key": "idem-update-5003",
                    "approval_receipt": mismatched_update_receipt.model_dump(mode="json"),
                },
            )


@pytest.mark.asyncio
async def test_mcp_client_retries_read_tools_boundedly_and_never_retries_writes(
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
        recovering_transport = _TransientFailTransport(fail_attempts=2)
        read_client = AcmeMCPClient(
            registry_url,
            bearer_token=_REGISTRY_TOKEN,
            max_read_retries=2,
            retry_backoff_s=0.005,
            http_client_factory=lambda: httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {_REGISTRY_TOKEN}"},
                transport=recovering_transport,
                trust_env=False,
            ),
        )
        svc = await read_client.call_read_tool("get_service", {"service_id": "payment-api"})
        assert svc["service_id"] == "payment-api"
        assert recovering_transport.attempt_count >= 3

        exhausted_transport = _TransientFailTransport(fail_attempts=5)
        exhausted_client = AcmeMCPClient(
            registry_url,
            bearer_token=_REGISTRY_TOKEN,
            max_read_retries=2,
            retry_backoff_s=0.005,
            http_client_factory=lambda: httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {_REGISTRY_TOKEN}"},
                transport=exhausted_transport,
                trust_env=False,
            ),
        )
        with pytest.raises(MCPClientError):
            await exhausted_client.call_read_tool("get_service", {"service_id": "payment-api"})
        assert exhausted_transport.attempt_count == 3

        write_transport = _TransientFailTransport(fail_attempts=1)
        write_client = AcmeMCPClient(
            incident_url,
            bearer_token=_INCIDENT_TOKEN,
            max_read_retries=2,
            retry_backoff_s=0.005,
            http_client_factory=lambda: httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {_INCIDENT_TOKEN}"},
                transport=write_transport,
                trust_env=False,
            ),
        )
        write_payload: dict[str, Any] = {
            "service_id": "payment-api",
            "title": "No-retry write check",
            "description": "Verifies call_write_tool executes at most once on transport error.",
            "severity": "SEV2",
            "reported_by_role": "oncall_engineer",
        }
        write_receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=write_payload,
            approver_id="alice-oncall",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-6001",
            signing_key=_SIGNING_KEY,
        )
        with pytest.raises(MCPClientError):
            await write_client.call_write_tool(
                "create_incident",
                {
                    **write_payload,
                    "idempotency_key": "idem-write-noretry",
                    "approval_receipt": write_receipt.model_dump(mode="json"),
                },
            )
        assert write_transport.attempt_count == 1


def test_mcp_client_rejects_out_of_bounds_timeouts_and_retries() -> None:
    with pytest.raises(MCPClientError):
        AcmeMCPClient("http://127.0.0.1:8101/mcp", bearer_token="tok", connect_timeout_s=5.1)
    with pytest.raises(MCPClientError):
        AcmeMCPClient("http://127.0.0.1:8101/mcp", bearer_token="tok", connect_timeout_s=0.0)
    with pytest.raises(MCPClientError):
        AcmeMCPClient("http://127.0.0.1:8101/mcp", bearer_token="tok", read_timeout_s=15.1)
    with pytest.raises(MCPClientError):
        AcmeMCPClient("http://127.0.0.1:8101/mcp", bearer_token="tok", read_timeout_s=0.0)
    with pytest.raises(MCPClientError):
        AcmeMCPClient("http://127.0.0.1:8101/mcp", bearer_token="tok", max_read_retries=3)
    with pytest.raises(MCPClientError):
        AcmeMCPClient("http://127.0.0.1:8101/mcp", bearer_token="tok", max_read_retries=-1)

    bounded = AcmeMCPClient(
        "http://127.0.0.1:8101/mcp",
        bearer_token="tok",
        connect_timeout_s=5.0,
        read_timeout_s=15.0,
        max_read_retries=2,
    )
    assert bounded.url == "http://127.0.0.1:8101/mcp"
