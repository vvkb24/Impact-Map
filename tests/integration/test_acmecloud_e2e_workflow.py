from __future__ import annotations

import asyncio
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
from acmecloud_ops_agent.domain.errors import WorkflowResumeError
from acmecloud_ops_agent.mcp_client.client import AcmeMCPClient
from acmecloud_ops_agent.mcp_servers.incident_mcp import (
    IncidentStore,
    create_incident_server,
)
from acmecloud_ops_agent.mcp_servers.service_registry_mcp import (
    create_service_registry_server,
)
from fastapi.testclient import TestClient
from mcp.server.mcpserver import MCPServer

pytestmark = pytest.mark.integration

_REGISTRY_TOKEN = "integration-registry-token"
_INCIDENT_TOKEN = "integration-incident-token"
_SIGNING_KEY = "integration-approval-signing-key-32c"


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
async def test_workflow_runner_interrupts_before_write_and_completes_on_resume(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _bypass_localhost_proxy(monkeypatch)
    monkeypatch.setenv("ACMECLOUD_REGISTRY_MCP_TOKEN", _REGISTRY_TOKEN)
    monkeypatch.setenv("ACMECLOUD_INCIDENT_MCP_TOKEN", _INCIDENT_TOKEN)
    monkeypatch.setenv("ACMECLOUD_APPROVAL_SIGNING_KEY", _SIGNING_KEY)

    dataset = load_acmecloud_dataset()
    store = IncidentStore(dataset.incidents)
    initial_ids = {inc.incident_id for inc in dataset.incidents}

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

        started = await runner.start_incident_workflow(
            thread_id="thr-e2e-happy-001",
            service_id="payment-api",
            incident_query="Payment API intermittent 503 failure on card checkout",
            actor_role=OperationalRoleName.ONCALL_ENGINEER.value,
            proposed_severity=IncidentSeverity.SEV1,
        )

        assert started["thread_id"] == "thr-e2e-happy-001"
        assert started["status"] == "AWAITING_APPROVAL"
        assert started["interrupt_payload"]["action"] == "create_incident"
        assert started["interrupt_payload"]["service_id"] == "payment-api"
        assert started["policy_decision"]["allowed"] is True
        assert started["policy_decision"]["requires_escalation"] is True
        assert started["ownership_info"]["ontology"]["team_id"] == "payments-team"
        assert started["ownership_info"]["mcp_registry"]["team_id"] == "payments-team"
        assert len(started["retrieved_runbooks"]) >= 1
        assert started["retrieved_runbooks"][0]["service_id"] == "payment-api"

        pre_resume_incidents = await incident_client.call_read_tool("list_incidents")
        assert {item["incident_id"] for item in pre_resume_incidents} == initial_ids

        resumed = await runner.resume_incident_workflow(
            thread_id="thr-e2e-happy-001",
            approval=HumanApprovalInput(
                approved=True,
                approver_id="alice-oncall",
                approver_role=OperationalRoleName.INCIDENT_COMMANDER,
                approval_ticket_id="APR-7001",
                action_digest=started["interrupt_payload"]["action_digest"],
                reason="Confirmed 503 outage via telemetry.",
            ),
        )

        assert resumed["thread_id"] == "thr-e2e-happy-001"
        assert resumed["status"] == "COMPLETED"
        created_inc = resumed["execution_result"]["incident"]
        assert created_inc["service_id"] == "payment-api"
        assert created_inc["severity"] == "SEV1"

        trace_nodes = [event["node"] for event in resumed["trace_events"]]
        assert trace_nodes == [
            "intake",
            "classify_intent",
            "retrieve_knowledge",
            "evaluate_policy",
            "human_approval",
            "execute_mcp_action",
            "record_result",
        ]

        post_resume_incidents = await incident_client.call_read_tool("list_incidents")
        assert len(post_resume_incidents) == len(initial_ids) + 1
        fetched = await incident_client.call_read_tool(
            "get_incident",
            {"incident_id": created_inc["incident_id"]},
        )
        assert fetched["incident_id"] == created_inc["incident_id"]

        with pytest.raises(WorkflowResumeError):
            await runner.resume_incident_workflow(
                thread_id="thr-e2e-happy-001",
                approval=HumanApprovalInput(
                    approved=True,
                    approver_id="alice-oncall",
                    approver_role=OperationalRoleName.INCIDENT_COMMANDER,
                    approval_ticket_id="APR-7002",
                    action_digest=started["interrupt_payload"]["action_digest"],
                ),
            )


@pytest.mark.asyncio
async def test_workflow_runner_rejection_and_policy_denial_create_no_incident(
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

        paused = await runner.start_incident_workflow(
            thread_id="thr-e2e-reject-001",
            service_id="checkout-api",
            incident_query="Checkout latency elevated above threshold",
            actor_role=OperationalRoleName.ONCALL_ENGINEER.value,
            proposed_severity=IncidentSeverity.SEV2,
        )
        assert paused["status"] == "AWAITING_APPROVAL"

        rejected = await runner.resume_incident_workflow(
            thread_id="thr-e2e-reject-001",
            approval=HumanApprovalInput(
                approved=False,
                approver_id="bob-cmd",
                approver_role=OperationalRoleName.INCIDENT_COMMANDER,
                reason="False positive synthetic probe.",
            ),
        )
        assert rejected["status"] == "REJECTED"
        assert rejected["execution_result"] is None

        denied = await runner.start_incident_workflow(
            thread_id="thr-e2e-denied-001",
            service_id="payment-api",
            incident_query="Read-only auditor attempting incident creation",
            actor_role=OperationalRoleName.READ_ONLY_AUDITOR.value,
            proposed_severity=IncidentSeverity.SEV2,
        )
        assert denied["status"] == "DENIED_BY_POLICY"
        assert denied["execution_result"] is None

        with pytest.raises(WorkflowResumeError):
            await runner.resume_incident_workflow(
                thread_id="thr-unknown-does-not-exist",
                approval=HumanApprovalInput(
                    approved=True,
                    approver_id="alice",
                    approver_role=OperationalRoleName.ONCALL_ENGINEER,
                    approval_ticket_id="APR-7099",
                ),
            )

        incidents_after = await incident_client.call_read_tool("list_incidents")
        assert len(incidents_after) == initial_count


@pytest.mark.asyncio
async def test_fastapi_endpoints_health_docs_run_approve_and_unknown_thread(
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
        app = create_app(runner=runner, env="local")

        with TestClient(app) as sync_client:
            health_resp = sync_client.get("/health")
            assert health_resp.status_code == 200
            health_body = health_resp.json()
            assert health_body["status"] == "ok"
            assert "MemorySaver" in health_body["checkpointer"]
            assert "non-durable" in health_body["checkpointer"]

            docs_resp = sync_client.get("/docs")
            assert docs_resp.status_code == 200

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://testserver",
        ) as api_client:
            run_resp = await api_client.post(
                "/run",
                json={
                    "thread_id": "thr-api-e2e-001",
                    "service_id": "ledger-db",
                    "incident_query": "Ledger DB connection pool saturation warning",
                    "actor_role": "oncall_engineer",
                    "proposed_severity": "SEV1",
                },
            )
            assert run_resp.status_code == 200
            run_body = run_resp.json()
            assert run_body["status"] == "AWAITING_APPROVAL"
            assert run_body["thread_id"] == "thr-api-e2e-001"

            approve_resp = await api_client.post(
                "/approve",
                json={
                    "thread_id": "thr-api-e2e-001",
                    "approved": True,
                    "approver_id": "bob-commander",
                    "approver_role": "incident_commander",
                    "approval_ticket_id": "APR-8001",
                    "action_digest": run_body["interrupt_payload"]["action_digest"],
                    "reason": "Approved DB incident creation.",
                },
            )
            assert approve_resp.status_code == 200
            approve_body = approve_resp.json()
            assert approve_body["status"] == "COMPLETED"
            assert approve_body["execution_result"]["incident"]["service_id"] == "ledger-db"

            unknown_resp = await api_client.post(
                "/approve",
                json={
                    "thread_id": "thr-unknown-999",
                    "approved": True,
                    "approver_id": "carol-owner",
                    "approver_role": "service_owner",
                    "approval_ticket_id": "APR-8002",
                },
            )
            assert unknown_resp.status_code in (404, 409)

        incidents_after = await incident_client.call_read_tool("list_incidents")
        assert len(incidents_after) == initial_count + 1


@pytest.mark.asyncio
async def test_workflow_runner_rejects_missing_or_mismatched_action_digest(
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

        paused_missing = await runner.start_incident_workflow(
            thread_id="thr-e2e-missing-digest",
            service_id="payment-api",
            incident_query="Payment API 503 digest missing test",
            actor_role=OperationalRoleName.ONCALL_ENGINEER.value,
            proposed_severity=IncidentSeverity.SEV1,
        )
        assert paused_missing["status"] == "AWAITING_APPROVAL"

        resumed_missing = await runner.resume_incident_workflow(
            thread_id="thr-e2e-missing-digest",
            approval=HumanApprovalInput(
                approved=True,
                approver_id="bob-commander",
                approver_role=OperationalRoleName.INCIDENT_COMMANDER,
                approval_ticket_id="APR-8101",
                action_digest=None,
            ),
        )
        assert resumed_missing["status"] == "REJECTED"
        assert resumed_missing["execution_result"] is None
        assert any(
            ev["node"] == "human_approval" and ev["outcome"] == "DIGEST_MISMATCH"
            for ev in resumed_missing["trace_events"]
        )

        paused_mismatch = await runner.start_incident_workflow(
            thread_id="thr-e2e-bad-digest",
            service_id="payment-api",
            incident_query="Payment API 503 digest mismatch test",
            actor_role=OperationalRoleName.ONCALL_ENGINEER.value,
            proposed_severity=IncidentSeverity.SEV1,
        )
        assert paused_mismatch["status"] == "AWAITING_APPROVAL"

        resumed_mismatch = await runner.resume_incident_workflow(
            thread_id="thr-e2e-bad-digest",
            approval=HumanApprovalInput(
                approved=True,
                approver_id="bob-commander",
                approver_role=OperationalRoleName.INCIDENT_COMMANDER,
                approval_ticket_id="APR-8102",
                action_digest="0" * 64,
            ),
        )
        assert resumed_mismatch["status"] == "REJECTED"
        assert resumed_mismatch["execution_result"] is None
        assert any(
            ev["node"] == "human_approval" and ev["outcome"] == "DIGEST_MISMATCH"
            for ev in resumed_mismatch["trace_events"]
        )

        incidents_after = await incident_client.call_read_tool("list_incidents")
        assert len(incidents_after) == initial_count
