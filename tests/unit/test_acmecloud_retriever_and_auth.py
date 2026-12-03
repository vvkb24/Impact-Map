from __future__ import annotations

import socket
import urllib.request
from typing import Any

import httpx
import pytest
from acmecloud_ops_agent.data.fixtures import load_acmecloud_dataset
from acmecloud_ops_agent.domain.enums import OperationalRoleName
from acmecloud_ops_agent.domain.errors import AuthorizationError, ProviderInputError
from acmecloud_ops_agent.knowledge.rag import DeterministicRunbookRetriever, RetrievedChunk
from acmecloud_ops_agent.security.auth import (
    AcmeCloudSettings,
    ApprovalReceipt,
    StaticTokenVerifier,
    TokenRecord,
    canonical_args_hash,
    issue_approval_receipt,
    redact_sensitive_mapping,
    verify_approval_receipt,
)
from pydantic import ValidationError

pytestmark = pytest.mark.unit

_VALID_SIGNING_KEY = "test-signing-key-32-chars-minimum"


def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Unit test attempted unexpected network access")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    monkeypatch.setattr(httpx, "Client", _deny)
    monkeypatch.setattr(httpx, "AsyncClient", _deny)
    monkeypatch.setattr(httpx, "get", _deny)
    monkeypatch.setattr(httpx, "post", _deny)


def test_deterministic_runbook_retriever_ranks_deterministically_and_boosts_service(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_network(monkeypatch)
    dataset = load_acmecloud_dataset()
    retriever = DeterministicRunbookRetriever(dataset.runbooks)

    first = retriever.retrieve("503 failure card authorization", top_k=3)
    second = DeterministicRunbookRetriever(dataset.runbooks).retrieve(
        "503 failure card authorization",
        top_k=3,
    )

    assert first == second
    assert len(first) == 3
    assert all(isinstance(chunk, RetrievedChunk) for chunk in first)
    assert first[0].service_id == "payment-api"
    assert first[0].score >= first[1].score >= first[2].score

    boosted = retriever.retrieve(
        "503 failure card authorization",
        service_id="ledger-db",
        top_k=2,
    )
    assert len(boosted) == 2
    assert boosted[0].service_id == "ledger-db"
    assert boosted[0].score >= 1.0


def test_deterministic_runbook_retriever_boundary_and_empty_corpus() -> None:
    dataset = load_acmecloud_dataset()
    retriever = DeterministicRunbookRetriever(dataset.runbooks)

    single = retriever.retrieve("latency timeout", top_k=1)
    assert len(single) == 1

    oversized = retriever.retrieve("latency timeout", top_k=50)
    assert len(oversized) == len(dataset.runbooks)

    empty_retriever = DeterministicRunbookRetriever([])
    assert empty_retriever.retrieve("anything", top_k=3) == []


@pytest.mark.parametrize("bad_query", ["", "   ", "\n\t"])
def test_deterministic_runbook_retriever_rejects_empty_query(bad_query: str) -> None:
    dataset = load_acmecloud_dataset()
    retriever = DeterministicRunbookRetriever(dataset.runbooks)
    with pytest.raises(ProviderInputError):
        retriever.retrieve(bad_query)


@pytest.mark.parametrize("bad_top_k", [0, -1, -10])
def test_deterministic_runbook_retriever_rejects_invalid_top_k(bad_top_k: int) -> None:
    dataset = load_acmecloud_dataset()
    retriever = DeterministicRunbookRetriever(dataset.runbooks)
    with pytest.raises(ProviderInputError):
        retriever.retrieve("payment 503", top_k=bad_top_k)


@pytest.mark.parametrize(
    "role",
    [
        OperationalRoleName.ONCALL_ENGINEER,
        OperationalRoleName.INCIDENT_COMMANDER,
        OperationalRoleName.SERVICE_OWNER,
    ],
)
def test_approval_receipt_issue_and_verify_roundtrip(
    monkeypatch: pytest.MonkeyPatch,
    role: OperationalRoleName,
) -> None:
    _block_network(monkeypatch)
    payload: dict[str, Any] = {
        "title": "Payment API 503 spike",
        "service_id": "payment-api",
        "severity": "SEV1",
        "idempotency_key": "idem-001",
    }
    receipt = issue_approval_receipt(
        tool_name="create_incident",
        payload=payload,
        approver_id="alice-oncall",
        approver_role=role,
        approval_ticket_id="APR-1001",
        signing_key=_VALID_SIGNING_KEY,
        ttl_seconds=300,
        now_ts=1_700_000_000,
    )

    assert isinstance(receipt, ApprovalReceipt)
    assert receipt.issued_at_ts == 1_700_000_000
    assert receipt.expires_at_ts == 1_700_000_300

    reordered_payload = {
        "idempotency_key": "idem-001",
        "severity": "SEV1",
        "service_id": "payment-api",
        "title": "Payment API 503 spike",
    }
    assert canonical_args_hash("create_incident", payload) == canonical_args_hash(
        "create_incident", reordered_payload
    )

    verify_approval_receipt(
        receipt,
        tool_name="create_incident",
        payload=reordered_payload,
        signing_key=_VALID_SIGNING_KEY,
        now_ts=1_700_000_300,
    )


def test_approval_receipt_rejects_tampering_expiry_and_unauthorized_role() -> None:
    payload = {"title": "Checkout latency", "service_id": "checkout-api"}
    receipt = issue_approval_receipt(
        tool_name="create_incident",
        payload=payload,
        approver_id="bob-cmd",
        approver_role=OperationalRoleName.INCIDENT_COMMANDER,
        approval_ticket_id="APR-2002",
        signing_key=_VALID_SIGNING_KEY,
        ttl_seconds=60,
        now_ts=1_700_000_000,
    )

    with pytest.raises(AuthorizationError):
        verify_approval_receipt(
            receipt,
            tool_name="create_incident",
            payload={"title": "Tampered title", "service_id": "checkout-api"},
            signing_key=_VALID_SIGNING_KEY,
            now_ts=1_700_000_010,
        )

    with pytest.raises(AuthorizationError):
        verify_approval_receipt(
            receipt,
            tool_name="update_incident",
            payload=payload,
            signing_key=_VALID_SIGNING_KEY,
            now_ts=1_700_000_010,
        )

    tampered_sig = receipt.model_copy(update={"signature": "0" * 64})
    with pytest.raises(AuthorizationError):
        verify_approval_receipt(
            tampered_sig,
            tool_name="create_incident",
            payload=payload,
            signing_key=_VALID_SIGNING_KEY,
            now_ts=1_700_000_010,
        )

    with pytest.raises(AuthorizationError):
        verify_approval_receipt(
            receipt,
            tool_name="create_incident",
            payload=payload,
            signing_key="wrong-signing-key-value",
            now_ts=1_700_000_010,
        )

    with pytest.raises(AuthorizationError):
        verify_approval_receipt(
            receipt,
            tool_name="create_incident",
            payload=payload,
            signing_key=_VALID_SIGNING_KEY,
            now_ts=1_700_000_061,
        )

    with pytest.raises(AuthorizationError):
        issue_approval_receipt(
            tool_name="create_incident",
            payload=payload,
            approver_id="auditor-1",
            approver_role=OperationalRoleName.READ_ONLY_AUDITOR,
            approval_ticket_id="APR-3003",
            signing_key=_VALID_SIGNING_KEY,
            now_ts=1_700_000_000,
        )

    forged_auditor_receipt = receipt.model_copy(
        update={"approver_role": OperationalRoleName.READ_ONLY_AUDITOR}
    )
    with pytest.raises(AuthorizationError):
        verify_approval_receipt(
            forged_auditor_receipt,
            tool_name="create_incident",
            payload=payload,
            signing_key=_VALID_SIGNING_KEY,
            now_ts=1_700_000_010,
        )

    with pytest.raises(AuthorizationError):
        verify_approval_receipt(
            receipt,
            tool_name="create_incident",
            payload=payload,
            signing_key="short",
            now_ts=1_700_000_010,
        )


def test_approval_receipt_rejects_bad_issuance_params_and_extra_fields() -> None:
    with pytest.raises(AuthorizationError):
        issue_approval_receipt(
            tool_name="create_incident",
            payload={"a": 1},
            approver_id="alice",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-1",
            signing_key="short",
        )

    with pytest.raises(AuthorizationError):
        issue_approval_receipt(
            tool_name="create_incident",
            payload={"a": 1},
            approver_id="alice",
            approver_role=OperationalRoleName.ONCALL_ENGINEER,
            approval_ticket_id="APR-1",
            signing_key=_VALID_SIGNING_KEY,
            ttl_seconds=0,
        )

    with pytest.raises(ValidationError):
        ApprovalReceipt.model_validate(
            {
                "receipt_id": "rcpt-1234",
                "tool_name": "create_incident",
                "args_hash": "a" * 64,
                "approver_id": "alice",
                "approver_role": OperationalRoleName.ONCALL_ENGINEER,
                "approval_ticket_id": "APR-101",
                "issued_at_ts": 100,
                "expires_at_ts": 200,
                "signature": "b" * 64,
                "unexpected": "forbidden",
            }
        )


def test_acmecloud_settings_allows_local_defaults_and_fails_closed_in_production(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for env_var in (
        "ACMECLOUD_ENV",
        "ACMECLOUD_LLM_PROVIDER",
        "ACMECLOUD_REGISTRY_MCP_TOKEN",
        "ACMECLOUD_INCIDENT_MCP_TOKEN",
        "ACMECLOUD_APPROVAL_SIGNING_KEY",
        "ACMECLOUD_API_AUTH_TOKEN",
        "ACMECLOUD_API_HOST",
    ):
        monkeypatch.delenv(env_var, raising=False)

    local_settings = AcmeCloudSettings()
    assert local_settings.env == "local"
    assert local_settings.llm_provider == "deterministic_stub"
    assert local_settings.registry_mcp_token is None
    assert local_settings.incident_mcp_token is None
    assert local_settings.approval_signing_key is None
    assert local_settings.api_auth_token is None

    with pytest.raises(ValueError):
        local_settings.require_registry_mcp_token()
    with pytest.raises(ValueError):
        local_settings.require_incident_mcp_token()
    with pytest.raises(ValueError):
        local_settings.require_approval_signing_key()

    local_configured = AcmeCloudSettings(
        registry_mcp_token="local-reg-token-1234",
        incident_mcp_token="local-inc-token-1234",
        approval_signing_key="local-sign-key-1234",
    )
    assert local_configured.require_registry_mcp_token() == "local-reg-token-1234"
    assert local_configured.require_incident_mcp_token() == "local-inc-token-1234"
    assert local_configured.require_approval_signing_key() == "local-sign-key-1234"

    with pytest.raises(ValidationError):
        AcmeCloudSettings(env="local", api_host="0.0.0.0", api_auth_token=None)

    with pytest.raises(ValidationError):
        AcmeCloudSettings(env="local", api_host="0.0.0.0", api_auth_token="local-dev-api-token")

    non_loopback_ok = AcmeCloudSettings(
        env="local",
        api_host="0.0.0.0",
        api_auth_token="explicit-non-loopback-token",
    )
    assert non_loopback_ok.api_host == "0.0.0.0"

    with pytest.raises(ValidationError):
        AcmeCloudSettings(
            env="production",
            llm_provider="deterministic_stub",
            registry_mcp_token="prod-registry-token-value",
            incident_mcp_token="prod-incident-token-value",
            approval_signing_key="prod-signing-key-value-32chars",
            api_auth_token="prod-api-auth-token-value",
        )

    with pytest.raises(ValidationError):
        AcmeCloudSettings(
            env="production",
            llm_provider="openai",
            registry_mcp_token="shared-token-value-123",
            incident_mcp_token="shared-token-value-123",
            approval_signing_key="prod-signing-key-value-32chars",
            api_auth_token="prod-api-auth-token-value",
        )

    for bad_field, bad_value in (
        ("registry_mcp_token", "local-dev-registry-token"),
        ("registry_mcp_token", "short"),
        ("incident_mcp_token", "replace-with-real-token"),
        ("approval_signing_key", "local-dev-approval-signing-key"),
        ("api_auth_token", None),
        ("api_auth_token", ""),
        ("api_auth_token", "replace-me"),
        ("api_auth_token", "1234567"),
    ):
        kwargs: dict[str, Any] = {
            "env": "production",
            "llm_provider": "openai",
            "registry_mcp_token": "prod-registry-token-value",
            "incident_mcp_token": "prod-incident-token-value",
            "approval_signing_key": "prod-signing-key-value-32chars",
            "api_auth_token": "prod-api-auth-token-value",
        }
        kwargs[bad_field] = bad_value
        with pytest.raises(ValidationError):
            AcmeCloudSettings(**kwargs)

    prod_settings = AcmeCloudSettings(
        env="production",
        llm_provider="openai",
        registry_mcp_token="prod-registry-token-value",
        incident_mcp_token="prod-incident-token-value",
        approval_signing_key="prod-signing-key-value-32chars",
        api_auth_token="prod-api-auth-token-value",
    )
    assert prod_settings.env == "production"


@pytest.mark.asyncio
async def test_static_token_verifier_accepts_registered_and_rejects_invalid() -> None:
    verifier = StaticTokenVerifier(
        {
            "reg-secret-token": TokenRecord(
                client_id="acme-agent",
                scopes=["registry:read"],
                subject="ops-runner",
            )
        },
        resource_server_url="http://127.0.0.1:8102/mcp",
    )

    valid = await verifier.verify_token("reg-secret-token")
    assert valid is not None
    assert valid.client_id == "acme-agent"
    assert valid.scopes == ["registry:read"]
    assert valid.subject == "ops-runner"
    assert valid.resource == "http://127.0.0.1:8102/mcp"

    assert await verifier.verify_token("") is None
    assert await verifier.verify_token("wrong-token") is None


def test_redact_sensitive_mapping_scrubs_secrets_headers_and_bearer_strings() -> None:
    raw: dict[str, Any] = {
        "service_id": "payment-api",
        "Authorization": "Bearer super-secret-jwt-token.123",
        "token": "raw-token-value",
        "registry_mcp_token": "compound-registry-token",
        "api_key": "compound-api-key",
        "db_password": "compound-db-password",
        "prompt": "raw system prompt payload",
        "hmac_signature": "abcdef123456",
        "signature": "abcdef123456",
        "secret": "top-secret-value",
        "password": "db-password-value",
        "nested": {
            "approval_signing_key": "hmac-key-value",
            "header_note": "Failed with header Bearer another-secret-token/xyz=",
            "dsn": "postgresql://acmeuser:s3cr3tpass@localhost:5432/impactmap",
            "safe_count": 3,
        },
        "events": [
            {"token": "nested-list-token", "status": "OK"},
            "Bearer list-item-secret",
        ],
    }

    redacted = redact_sensitive_mapping(raw)

    assert redacted["service_id"] == "payment-api"
    assert redacted["Authorization"] == "[REDACTED]"
    assert redacted["token"] == "[REDACTED]"
    assert redacted["registry_mcp_token"] == "[REDACTED]"
    assert redacted["api_key"] == "[REDACTED]"
    assert redacted["db_password"] == "[REDACTED]"
    assert redacted["prompt"] == "[REDACTED]"
    assert redacted["hmac_signature"] == "[REDACTED]"
    assert redacted["signature"] == "[REDACTED]"
    assert redacted["secret"] == "[REDACTED]"
    assert redacted["password"] == "[REDACTED]"
    assert redacted["nested"]["approval_signing_key"] == "[REDACTED]"
    assert redacted["nested"]["header_note"] == "Failed with header Bearer [REDACTED]"
    assert redacted["nested"]["dsn"] == "postgresql://[REDACTED]@localhost:5432/impactmap"
    assert redacted["nested"]["safe_count"] == 3
    assert redacted["events"][0] == {"token": "[REDACTED]", "status": "OK"}
    assert redacted["events"][1] == "Bearer [REDACTED]"
