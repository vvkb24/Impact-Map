"""MCP schema normalizer, untrusted static snapshot loader, and allowlisted client."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx2
import yaml  # type: ignore[import-untyped]
from impactmap.core.enums import (
    ArtifactType,
    Certainty,
    CoverageStatus,
    Provenance,
    RelationshipType,
)
from impactmap.core.errors import UntrustedScanError
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    DiscoveredArtifact,
    DiscoveredEdge,
    ImpactBaseModel,
)
from impactmap.core.security import canonical_sha256, read_safe_utf8
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from pydantic import Field, ValidationError

_ALLOWLISTED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_ANNOTATION_KEY_ALIASES = {
    "read_only_hint": "readOnlyHint",
    "readOnlyHint": "readOnlyHint",
    "destructive_hint": "destructiveHint",
    "destructiveHint": "destructiveHint",
    "idempotent_hint": "idempotentHint",
    "idempotentHint": "idempotentHint",
    "open_world_hint": "openWorldHint",
    "openWorldHint": "openWorldHint",
    "title": "title",
}
_FORBIDDEN_STDIO_KEYS = frozenset({"command", "args", "mcpservers", "mcp_servers"})


def _normalize_annotations(raw_ann: Any) -> dict[str, Any]:
    if not isinstance(raw_ann, dict):
        return {}
    normalized: dict[str, Any] = {}
    for k, v in raw_ann.items():
        if v is None:
            continue
        canon_key = _ANNOTATION_KEY_ALIASES.get(str(k), str(k))
        normalized[canon_key] = v
    return normalized


def _contains_forbidden_stdio(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _FORBIDDEN_STDIO_KEYS:
                return True
            if _contains_forbidden_stdio(v):
                return True
    elif isinstance(obj, list):
        return any(_contains_forbidden_stdio(item) for item in obj)
    return False


class NormalizedToolContract(ImpactBaseModel):
    """Normalized MCP tool contract (snake_case & camelCase wire compatible)."""

    server_key: str = Field(min_length=1, max_length=255)
    tool_name: str = Field(min_length=1, max_length=255)
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = Field(default_factory=dict)
    schema_fingerprint: str = Field(min_length=64, max_length=64)


def normalize_tool_contract(server_key: str, raw_tool: Any) -> NormalizedToolContract:
    """Normalize an MCP SDK Tool object or JSON-RPC dict into canonical form."""
    if isinstance(raw_tool, dict):
        name = str(raw_tool.get("name", ""))
        desc = str(raw_tool.get("description") or "")
        in_schema = dict(
            raw_tool.get("input_schema") or raw_tool.get("inputSchema") or {"type": "object"}
        )
        raw_out = raw_tool.get("output_schema") or raw_tool.get("outputSchema")
        out_schema = dict(raw_out) if isinstance(raw_out, dict) else None
        annotations = _normalize_annotations(raw_tool.get("annotations"))
    else:
        name = str(getattr(raw_tool, "name", ""))
        desc = str(getattr(raw_tool, "description", None) or "")
        raw_in_obj = getattr(raw_tool, "input_schema", None) or getattr(
            raw_tool, "inputSchema", None
        )
        in_schema = dict(raw_in_obj) if isinstance(raw_in_obj, dict) else {"type": "object"}
        raw_out_obj = getattr(raw_tool, "output_schema", None) or getattr(
            raw_tool, "outputSchema", None
        )
        out_schema = dict(raw_out_obj) if isinstance(raw_out_obj, dict) else None
        ann_obj = getattr(raw_tool, "annotations", None)
        dumped_ann = (
            ann_obj.model_dump(mode="json", by_alias=True, exclude_none=True)
            if ann_obj is not None
            else {}
        )
        annotations = _normalize_annotations(dumped_ann)

    fingerprint = canonical_sha256(
        {
            "tool_name": name,
            "description": desc,
            "input_schema": in_schema,
            "output_schema": out_schema,
            "annotations": annotations,
        }
    )
    try:
        return NormalizedToolContract(
            server_key=server_key,
            tool_name=name,
            description=desc,
            input_schema=in_schema,
            output_schema=out_schema,
            annotations=annotations,
            schema_fingerprint=fingerprint,
        )
    except ValidationError as exc:
        raise UntrustedScanError(f"Invalid MCP tool contract: {exc}") from exc


def contracts_to_discovery(
    contracts: list[NormalizedToolContract],
    *,
    server_key: str,
    source_path: str | None = None,
) -> ArtifactDiscoveryResult:
    """Convert NormalizedToolContracts into MCP_SERVER, MCP_TOOL, TOOL_SCHEMA, and EXPOSES edges."""
    artifacts: list[DiscoveredArtifact] = []
    edges: list[DiscoveredEdge] = []

    srv_artifact_key = (
        server_key if server_key.startswith("mcp_server:") else f"mcp_server:{server_key}"
    )
    srv_name = srv_artifact_key.split(":", 1)[-1]
    artifacts.append(
        DiscoveredArtifact(
            artifact_key=srv_artifact_key,
            artifact_type=ArtifactType.MCP_SERVER,
            display_name=srv_name,
            content_hash=canonical_sha256({"server": srv_name}),
            source_path=source_path,
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            coverage_status=CoverageStatus.COMPLETE,
            structured_payload={"tool_count": len(contracts)},
            evidence={"scanner": "mcp_schema"},
        )
    )

    for contract in contracts:
        tool_key = f"mcp_tool:{srv_name}/{contract.tool_name}"
        schema_key = f"tool_schema:{srv_name}/{contract.tool_name}"
        artifacts.append(
            DiscoveredArtifact(
                artifact_key=tool_key,
                artifact_type=ArtifactType.MCP_TOOL,
                display_name=contract.tool_name,
                content_hash=contract.schema_fingerprint,
                source_path=source_path,
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                coverage_status=CoverageStatus.COMPLETE,
                structured_payload={
                    "description": contract.description,
                    "input_schema": contract.input_schema,
                    "output_schema": contract.output_schema,
                    "annotations": contract.annotations,
                },
                evidence={"scanner": "mcp_schema", "server_key": srv_artifact_key},
            )
        )
        artifacts.append(
            DiscoveredArtifact(
                artifact_key=schema_key,
                artifact_type=ArtifactType.TOOL_SCHEMA,
                display_name=f"{contract.tool_name} schema",
                content_hash=contract.schema_fingerprint,
                source_path=source_path,
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                coverage_status=CoverageStatus.COMPLETE,
                structured_payload={
                    "description": contract.description,
                    "input_schema": contract.input_schema,
                    "output_schema": contract.output_schema,
                    "annotations": contract.annotations,
                },
                evidence={"scanner": "mcp_schema", "tool_key": tool_key},
            )
        )
        edges.append(
            DiscoveredEdge(
                source_key=srv_artifact_key,
                relationship_type=RelationshipType.CONTAINS,
                target_key=tool_key,
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                evidence={"scanner": "mcp_schema"},
            )
        )
        edges.append(
            DiscoveredEdge(
                source_key=tool_key,
                relationship_type=RelationshipType.EXPOSES,
                target_key=schema_key,
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                evidence={"scanner": "mcp_schema"},
            )
        )

    return ArtifactDiscoveryResult(artifacts=artifacts, edges=edges)


def scan_mcp_schema_snapshot(
    server_key: str,
    snapshot_path: Path,
    *,
    repo_root: Path,
) -> ArtifactDiscoveryResult:
    """Safely inspect static JSON/YAML MCP tool schemas without launching stdio commands."""
    raw_text = read_safe_utf8(repo_root, snapshot_path)
    try:
        if snapshot_path.suffix.lower() == ".json":
            loaded: Any = json.loads(raw_text)
        else:
            loaded = yaml.safe_load(raw_text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise UntrustedScanError(f"Malformed MCP schema snapshot {snapshot_path}: {exc}") from exc

    if _contains_forbidden_stdio(loaded):
        raise UntrustedScanError(
            f"Untrusted stdio command execution forbidden in MCP snapshot {snapshot_path}"
        )

    if isinstance(loaded, dict):
        raw_tools = loaded.get("tools", [])
    elif isinstance(loaded, list):
        raw_tools = loaded
    else:
        raise UntrustedScanError(f"Unexpected MCP schema snapshot format in {snapshot_path}")

    if not isinstance(raw_tools, list) or not all(isinstance(t, dict) for t in raw_tools):
        raise UntrustedScanError(f"'tools' entry must be a list of tool objects in {snapshot_path}")

    rel_posix = (
        snapshot_path.resolve().relative_to(repo_root.resolve()).as_posix()
        if snapshot_path.is_absolute()
        else snapshot_path.as_posix()
    )
    contracts = [normalize_tool_contract(server_key, item) for item in raw_tools]
    return contracts_to_discovery(contracts, server_key=server_key, source_path=rel_posix)


async def introspect_allowlisted_mcp_server(
    *,
    server_key: str,
    url: str,
    bearer_token: str | None = None,
    connect_timeout_s: float = 5.0,
    read_timeout_s: float = 15.0,
) -> list[NormalizedToolContract]:
    """Discover tools via list_tools() strictly against an explicit loopback/allowlisted URL."""
    parsed = urlparse(url)
    if (
        parsed.scheme not in {"http", "https"}
        or parsed.hostname not in _ALLOWLISTED_LOCAL_HOSTS
        or parsed.username
        or parsed.password
    ):
        raise UntrustedScanError(
            "Live MCP discovery is restricted strictly to explicitly allowlisted loopback endpoints"
        )
    if (
        connect_timeout_s <= 0
        or connect_timeout_s > 5.0
        or read_timeout_s <= 0
        or read_timeout_s > 15.0
    ):
        raise UntrustedScanError("Invalid bounded timeout values for MCP introspection")

    headers = {"Authorization": f"Bearer {bearer_token}"} if bearer_token else {}
    timeout = httpx2.Timeout(
        connect=connect_timeout_s,
        read=read_timeout_s,
        write=read_timeout_s,
        pool=connect_timeout_s,
    )
    async with (
        httpx2.AsyncClient(headers=headers, timeout=timeout, trust_env=False) as http_client,
        streamable_http_client(url, http_client=http_client) as (read_stream, write_stream),
        ClientSession(read_stream, write_stream) as session,
    ):
        await session.initialize()
        result = await session.list_tools()
        return [normalize_tool_contract(server_key, t) for t in result.tools]
