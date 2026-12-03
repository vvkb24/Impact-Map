"""Framework, MCP, knowledge, manifest, and Git scanners for Impact Map."""

from __future__ import annotations

from impactmap.integrations.git_adapter import (
    ChangedFile,
    GitDiffResult,
    get_git_diff,
    get_git_head_sha,
)
from impactmap.integrations.knowledge_scanner import (
    scan_knowledge_repository,
    scan_ontology_file,
    scan_rag_config_file,
)
from impactmap.integrations.langgraph_scanner import (
    scan_langgraph_file,
    scan_langgraph_repository,
)
from impactmap.integrations.manifest import load_impactmap_manifest, manifest_to_discovery
from impactmap.integrations.mcp_scanner import (
    NormalizedToolContract,
    contracts_to_discovery,
    introspect_allowlisted_mcp_server,
    normalize_tool_contract,
    scan_mcp_schema_snapshot,
)
from impactmap.integrations.scanner import scan_repository

__all__ = [
    "ChangedFile",
    "GitDiffResult",
    "NormalizedToolContract",
    "contracts_to_discovery",
    "get_git_diff",
    "get_git_head_sha",
    "introspect_allowlisted_mcp_server",
    "load_impactmap_manifest",
    "manifest_to_discovery",
    "normalize_tool_contract",
    "scan_knowledge_repository",
    "scan_langgraph_file",
    "scan_langgraph_repository",
    "scan_mcp_schema_snapshot",
    "scan_ontology_file",
    "scan_rag_config_file",
    "scan_repository",
]
