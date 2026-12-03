"""Streamable HTTP MCP v2 client with timeouts and read-only bounded retries."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx2
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from acmecloud_ops_agent.domain.errors import MCPClientError


def _extract_result_payload(result: Any) -> Any:
    if getattr(result, "is_error", False):
        text_parts = [
            getattr(item, "text", str(item)) for item in getattr(result, "content", []) or []
        ]
        raise MCPClientError(
            "MCP tool returned error: " + ("; ".join(text_parts) or "unknown error")
        )

    structured = getattr(result, "structured_content", None)
    if structured is not None:
        if isinstance(structured, dict) and set(structured.keys()) == {"result"}:
            return structured["result"]
        return structured

    content = getattr(result, "content", None) or []
    texts: list[str] = []
    for item in content:
        txt = getattr(item, "text", None)
        if isinstance(txt, str):
            texts.append(txt)
    if len(texts) == 1:
        try:
            return json.loads(texts[0])
        except json.JSONDecodeError:
            return texts[0]
    if texts:
        parsed: list[Any] = []
        for entry in texts:
            try:
                parsed.append(json.loads(entry))
            except json.JSONDecodeError:
                parsed.append(entry)
        return parsed
    return None


def _is_transient_transport_error(exc: BaseException) -> bool:
    if isinstance(exc, (httpx2.TransportError, TimeoutError, OSError, ConnectionError)):
        return True
    if isinstance(exc, BaseExceptionGroup):
        return bool(exc.exceptions) and all(
            _is_transient_transport_error(sub) for sub in exc.exceptions
        )
    return False


class AcmeMCPClient:
    """Bearer-authenticated MCP Streamable HTTP client with bounded read retries."""

    def __init__(
        self,
        url: str,
        *,
        bearer_token: str,
        connect_timeout_s: float = 5.0,
        read_timeout_s: float = 15.0,
        max_read_retries: int = 2,
        retry_backoff_s: float = 0.05,
        http_client_factory: Callable[[], httpx2.AsyncClient] | None = None,
    ) -> None:
        if not url.startswith(("http://", "https://")):
            raise MCPClientError("MCP client URL must start with http:// or https://")
        if connect_timeout_s <= 0 or connect_timeout_s > 5.0:
            raise MCPClientError("connect_timeout_s must be in (0, 5.0]")
        if read_timeout_s <= 0 or read_timeout_s > 15.0:
            raise MCPClientError("read_timeout_s must be in (0, 15.0]")
        if max_read_retries < 0 or max_read_retries > 2:
            raise MCPClientError("max_read_retries must be between 0 and 2")

        self.url = url
        self._bearer_token = bearer_token
        self._connect_timeout_s = connect_timeout_s
        self._read_timeout_s = read_timeout_s
        self._max_read_retries = max_read_retries
        self._retry_backoff_s = retry_backoff_s
        self._http_client_factory = http_client_factory

    def _build_http_client(self) -> httpx2.AsyncClient:
        if self._http_client_factory is not None:
            return self._http_client_factory()
        return httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {self._bearer_token}"},
            trust_env=False,
            timeout=httpx2.Timeout(
                connect=self._connect_timeout_s,
                read=self._read_timeout_s,
                write=self._read_timeout_s,
                pool=self._connect_timeout_s,
            ),
        )

    async def list_tools(self) -> list[dict[str, Any]]:
        """Discover normalized tool contracts from the MCP server."""
        async with (
            self._build_http_client() as http_client,
            streamable_http_client(self.url, http_client=http_client) as (
                read_stream,
                write_stream,
            ),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            result = await session.list_tools()
            tools: list[dict[str, Any]] = []
            for tool in result.tools:
                annotations = tool.annotations.model_dump(mode="json") if tool.annotations else {}
                tools.append(
                    {
                        "name": tool.name,
                        "description": tool.description or "",
                        "input_schema": dict(tool.input_schema),
                        "output_schema": dict(tool.output_schema) if tool.output_schema else None,
                        "annotations": annotations,
                    }
                )
            return tools

    async def call_read_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
    ) -> Any:
        """Invoke a safe read-only MCP tool with bounded retries on transient transport errors."""
        last_exc: Exception | None = None
        for attempt in range(self._max_read_retries + 1):
            try:
                return await self._invoke_once(name, arguments or {})
            except MCPClientError:
                raise
            except Exception as exc:
                if _is_transient_transport_error(exc):
                    last_exc = exc
                    if attempt < self._max_read_retries:
                        await asyncio.sleep(self._retry_backoff_s * (2**attempt))
                        continue
                    raise MCPClientError(
                        f"Read tool '{name}' failed after {self._max_read_retries + 1} attempts: "
                        f"{exc}"
                    ) from exc
                raise MCPClientError(f"Read tool '{name}' transport error: {exc}") from exc
        raise MCPClientError(f"Read tool '{name}' failed: {last_exc}")

    async def call_write_tool(
        self,
        name: str,
        arguments: dict[str, Any],
    ) -> Any:
        """Invoke a mutating MCP tool exactly once (zero automatic retries)."""
        try:
            return await self._invoke_once(name, arguments)
        except MCPClientError:
            raise
        except Exception as exc:
            raise MCPClientError(f"Write tool '{name}' failed without retry: {exc}") from exc

    async def _invoke_once(self, name: str, arguments: dict[str, Any]) -> Any:
        async with (
            self._build_http_client() as http_client,
            streamable_http_client(self.url, http_client=http_client) as (
                read_stream,
                write_stream,
            ),
            ClientSession(read_stream, write_stream) as session,
        ):
            await session.initialize()
            result = await session.call_tool(
                name,
                arguments=arguments,
                read_timeout_seconds=self._read_timeout_s,
            )
            return _extract_result_payload(result)
