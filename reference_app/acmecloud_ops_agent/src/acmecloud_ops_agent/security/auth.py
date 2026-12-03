"""Fail-closed security settings, MCP bearer auth, HMAC approval receipts, and redaction."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
import uuid
from collections.abc import Mapping
from typing import Any

from mcp.server.auth.provider import AccessToken, TokenVerifier
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from acmecloud_ops_agent.domain.enums import OperationalRoleName
from acmecloud_ops_agent.domain.errors import AuthorizationError
from acmecloud_ops_agent.domain.models import AcmeBaseModel

_APPROVAL_TICKET_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{2,63}\Z")
_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_DSN_CRED_RE = re.compile(r"://[^:\s/@]+:[^@\s/]+@")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SENSITIVE_KEY_TOKENS = (
    "authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "api_key",
    "api-key",
    "password",
    "passwd",
    "secret",
    "token",
    "signature",
    "signing_key",
    "credential",
    "prompt",
    "completion",
    "tool_io",
)
_WRITE_APPROVER_ROLES = frozenset(
    {
        OperationalRoleName.ONCALL_ENGINEER,
        OperationalRoleName.INCIDENT_COMMANDER,
        OperationalRoleName.SERVICE_OWNER,
    }
)


def _is_weak_or_placeholder(val: str | None) -> bool:
    if not val or not val.strip() or len(val.strip()) < 8:
        return True
    lower = val.lower()
    return "replace-" in lower or "local-dev-" in lower


def _is_sensitive_key(key: str) -> bool:
    lower = key.lower()
    return any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)


class AcmeCloudSettings(BaseSettings):
    """Runtime settings for AcmeCloud with fail-closed production guards."""

    model_config = SettingsConfigDict(
        env_prefix="ACMECLOUD_",
        extra="ignore",
        case_sensitive=False,
    )

    env: str = "local"
    llm_provider: str = "deterministic_stub"
    registry_mcp_url: str = "http://127.0.0.1:8102/mcp"
    incident_mcp_url: str = "http://127.0.0.1:8101/mcp"
    registry_mcp_token: str | None = None
    incident_mcp_token: str | None = None
    approval_signing_key: str | None = None
    api_auth_token: str | None = None
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    @model_validator(mode="after")
    def _enforce_non_local_guards(self) -> AcmeCloudSettings:
        if self.api_host not in _LOOPBACK_HOSTS and _is_weak_or_placeholder(self.api_auth_token):
            raise ValueError(
                "api_auth_token must be explicitly configured (>=8 chars, non-placeholder) "
                "when api_host is not loopback"
            )
        if self.env != "local":
            if self.llm_provider == "deterministic_stub":
                raise ValueError("deterministic_stub LLM provider is forbidden outside env='local'")
            for field_name in (
                "registry_mcp_token",
                "incident_mcp_token",
                "approval_signing_key",
                "api_auth_token",
            ):
                val = getattr(self, field_name)
                if _is_weak_or_placeholder(val):
                    raise ValueError(
                        f"{field_name} must be explicitly configured (>=8 chars, non-placeholder) "
                        "outside env='local'"
                    )
            if self.registry_mcp_token == self.incident_mcp_token:
                raise ValueError(
                    "registry_mcp_token and incident_mcp_token must be distinct per MCP server"
                )
        return self

    def require_registry_mcp_token(self) -> str:
        """Return configured registry MCP bearer token or fail closed."""
        return self._require_secret("registry_mcp_token", "ACMECLOUD_REGISTRY_MCP_TOKEN")

    def require_incident_mcp_token(self) -> str:
        """Return configured incident MCP bearer token or fail closed."""
        return self._require_secret("incident_mcp_token", "ACMECLOUD_INCIDENT_MCP_TOKEN")

    def require_approval_signing_key(self) -> str:
        """Return configured HMAC approval signing key or fail closed."""
        return self._require_secret("approval_signing_key", "ACMECLOUD_APPROVAL_SIGNING_KEY")

    def _require_secret(self, field_name: str, env_var: str) -> str:
        val = getattr(self, field_name)
        if not val or not str(val).strip() or len(str(val).strip()) < 8:
            raise ValueError(
                f"{field_name} ({env_var}) must be configured with at least 8 characters"
            )
        if self.env != "local" and _is_weak_or_placeholder(val):
            raise ValueError(f"{field_name} cannot use placeholder values outside env='local'")
        return str(val)


class TokenRecord(AcmeBaseModel):
    """Registered bearer token identity for MCP server authentication."""

    client_id: str = Field(min_length=1, max_length=128)
    scopes: list[str] = Field(min_length=1, max_length=32)
    subject: str = Field(min_length=1, max_length=128)


class StaticTokenVerifier(TokenVerifier):
    """Constant-time bearer token verifier bound to an MCP resource server URL."""

    def __init__(
        self,
        tokens: Mapping[str, TokenRecord],
        *,
        resource_server_url: str,
    ) -> None:
        self._tokens = dict(tokens)
        self._resource_server_url = resource_server_url

    async def verify_token(self, token: str) -> AccessToken | None:
        """Verify bearer token in constant time and attach RFC 8707 resource URL."""
        if not token:
            return None
        for registered_token, record in self._tokens.items():
            if hmac.compare_digest(token, registered_token):
                return AccessToken(
                    token=token,
                    client_id=record.client_id,
                    scopes=list(record.scopes),
                    resource=self._resource_server_url,
                    subject=record.subject,
                )
        return None


class ApprovalReceipt(AcmeBaseModel):
    """HMAC-signed human approval receipt bound to tool name, args hash, and expiry."""

    receipt_id: str = Field(min_length=4, max_length=64)
    tool_name: str = Field(min_length=2, max_length=64)
    args_hash: str = Field(min_length=64, max_length=64)
    approver_id: str = Field(min_length=2, max_length=64)
    approver_role: OperationalRoleName
    approval_ticket_id: str = Field(
        min_length=3,
        max_length=64,
        pattern=_APPROVAL_TICKET_RE,
    )
    issued_at_ts: int
    expires_at_ts: int
    signature: str = Field(min_length=64, max_length=64)


def canonical_args_hash(tool_name: str, payload: Mapping[str, Any]) -> str:
    """Compute canonical SHA-256 hex digest for an MCP tool invocation payload."""
    canonical = json.dumps(
        {"tool": tool_name, "args": dict(payload)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _sign_receipt_fields(
    *,
    receipt_id: str,
    tool_name: str,
    args_hash: str,
    approver_id: str,
    approver_role: OperationalRoleName,
    approval_ticket_id: str,
    issued_at_ts: int,
    expires_at_ts: int,
    signing_key: str,
) -> str:
    body = json.dumps(
        {
            "receipt_id": receipt_id,
            "tool_name": tool_name,
            "args_hash": args_hash,
            "approver_id": approver_id,
            "approver_role": approver_role.value,
            "approval_ticket_id": approval_ticket_id,
            "issued_at_ts": issued_at_ts,
            "expires_at_ts": expires_at_ts,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hmac.new(
        signing_key.encode("utf-8"),
        body.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def issue_approval_receipt(
    *,
    tool_name: str,
    payload: Mapping[str, Any],
    approver_id: str,
    approver_role: OperationalRoleName,
    approval_ticket_id: str,
    signing_key: str,
    ttl_seconds: int = 300,
    now_ts: int | None = None,
) -> ApprovalReceipt:
    """Issue a signed human-approval receipt for a specific MCP write payload."""
    if not signing_key or len(signing_key) < 8:
        raise AuthorizationError("signing_key must be at least 8 characters")
    if approver_role not in _WRITE_APPROVER_ROLES:
        raise AuthorizationError(f"Role '{approver_role.value}' cannot approve write operations")
    if ttl_seconds <= 0:
        raise AuthorizationError("ttl_seconds must be positive")

    issued = int(time.time()) if now_ts is None else now_ts
    expires = issued + ttl_seconds
    receipt_id = f"rcpt-{uuid.uuid4().hex[:12]}"
    args_hash = canonical_args_hash(tool_name, payload)
    signature = _sign_receipt_fields(
        receipt_id=receipt_id,
        tool_name=tool_name,
        args_hash=args_hash,
        approver_id=approver_id,
        approver_role=approver_role,
        approval_ticket_id=approval_ticket_id,
        issued_at_ts=issued,
        expires_at_ts=expires,
        signing_key=signing_key,
    )
    return ApprovalReceipt(
        receipt_id=receipt_id,
        tool_name=tool_name,
        args_hash=args_hash,
        approver_id=approver_id,
        approver_role=approver_role,
        approval_ticket_id=approval_ticket_id,
        issued_at_ts=issued,
        expires_at_ts=expires,
        signature=signature,
    )


def verify_approval_receipt(
    receipt: ApprovalReceipt,
    *,
    tool_name: str,
    payload: Mapping[str, Any],
    signing_key: str,
    now_ts: int | None = None,
) -> None:
    """Verify HMAC signature, approver role, expiry, and argument hash binding."""
    if not signing_key or len(signing_key) < 8:
        raise AuthorizationError("signing_key must be at least 8 characters")
    if receipt.approver_role not in _WRITE_APPROVER_ROLES:
        raise AuthorizationError("Approver role is not authorized for write approval")
    if receipt.tool_name != tool_name:
        raise AuthorizationError("Approval receipt tool_name mismatch")

    current_ts = int(time.time()) if now_ts is None else now_ts
    if current_ts > receipt.expires_at_ts or receipt.issued_at_ts > receipt.expires_at_ts:
        raise AuthorizationError("Approval receipt has expired")

    expected_hash = canonical_args_hash(tool_name, payload)
    if not hmac.compare_digest(receipt.args_hash, expected_hash):
        raise AuthorizationError("Approval receipt args_hash does not match tool arguments")

    expected_sig = _sign_receipt_fields(
        receipt_id=receipt.receipt_id,
        tool_name=receipt.tool_name,
        args_hash=receipt.args_hash,
        approver_id=receipt.approver_id,
        approver_role=receipt.approver_role,
        approval_ticket_id=receipt.approval_ticket_id,
        issued_at_ts=receipt.issued_at_ts,
        expires_at_ts=receipt.expires_at_ts,
        signing_key=signing_key,
    )
    if not hmac.compare_digest(receipt.signature, expected_sig):
        raise AuthorizationError("Approval receipt signature verification failed")


def redact_sensitive_value(value: Any) -> Any:
    """Recursively scrub sensitive strings, keys, tokens, and DSN passwords."""
    if isinstance(value, Mapping):
        return {
            str(k): ("[REDACTED]" if _is_sensitive_key(str(k)) else redact_sensitive_value(v))
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact_sensitive_value(item) for item in value]
    if isinstance(value, str):
        scrubbed = _BEARER_RE.sub("Bearer [REDACTED]", value)
        scrubbed = _DSN_CRED_RE.sub("://[REDACTED]@", scrubbed)
        return scrubbed
    return value


def redact_sensitive_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deep-redacted dict safe for trace events and API responses."""
    result = redact_sensitive_value(dict(data))
    if isinstance(result, dict):
        return result
    return {}
