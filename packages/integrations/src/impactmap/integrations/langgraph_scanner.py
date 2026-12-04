"""Untrusted-safe AST-only LangGraph scanner (zero code import or execution)."""

from __future__ import annotations

import ast
import os
from pathlib import Path
from typing import Any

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
    DiscoveryWarning,
)
from impactmap.core.security import canonical_sha256, canonical_text_sha256, read_safe_utf8

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".pytest_tmp",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".impactmap",
    }
)


def _attr_or_name(node: ast.AST) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _string_literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _extract_mcp_calls_from_func(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[str]:
    calls: list[str] = []
    for sub in ast.walk(fn_node):
        if (
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr in {"call_read_tool", "call_write_tool", "call_tool"}
            and sub.args
        ):
            tool_name = _string_literal(sub.args[0])
            if tool_name:
                calls.append(tool_name)
    return sorted(set(calls))


def _has_dynamic_command_goto(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for sub in ast.walk(fn_node):
        if isinstance(sub, ast.Call):
            fn_name = _attr_or_name(sub.func)
            if fn_name == "Command":
                for kw in sub.keywords:
                    if kw.arg == "goto" and _string_literal(kw.value) is None:
                        return True
    return False


def scan_langgraph_file(
    repo_root: Path,
    file_path: Path,
    *,
    max_bytes: int = 1_048_576,
) -> ArtifactDiscoveryResult:
    """Parse one Python source file purely via ast.parse() and extract LangGraph topology."""
    source_text = read_safe_utf8(repo_root, file_path, max_bytes=max_bytes)
    rel_posix = (
        file_path.resolve().relative_to(repo_root.resolve()).as_posix()
        if file_path.is_absolute()
        else file_path.as_posix()
    )
    try:
        tree = ast.parse(source_text, filename=rel_posix)
    except SyntaxError as exc:
        warning = DiscoveryWarning(
            code="PYTHON_SYNTAX_ERROR",
            message=f"Could not parse AST of {rel_posix}: {exc.msg}",
            source_path=rel_posix,
            line=exc.lineno,
        )
        return ArtifactDiscoveryResult(warnings=[warning])

    funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            funcs[node.name] = node

    artifacts: list[DiscoveredArtifact] = []
    edges: list[DiscoveredEdge] = []
    warnings: list[DiscoveryWarning] = []

    state_graph_vars: set[str] = set()
    state_schema_by_var: dict[str, str | None] = {}
    graph_nodes: list[tuple[str, str | None, int]] = []
    control_edges: list[dict[str, Any]] = []
    has_dynamic_construct = False

    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
            if _attr_or_name(stmt.value.func) == "StateGraph":
                schema_name = _attr_or_name(stmt.value.args[0]) if stmt.value.args else None
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        state_graph_vars.add(target.id)
                        state_schema_by_var[target.id] = schema_name
        elif isinstance(stmt, ast.Call) and isinstance(stmt.func, ast.Attribute):
            owner = stmt.func.value
            if isinstance(owner, ast.Name) and owner.id in state_graph_vars:
                method = stmt.func.attr
                if method == "add_node":
                    node_name = _string_literal(stmt.args[0]) if stmt.args else None
                    callable_name = _attr_or_name(stmt.args[1]) if len(stmt.args) > 1 else None
                    if node_name is None:
                        has_dynamic_construct = True
                        warnings.append(
                            DiscoveryWarning(
                                code="DYNAMIC_NODE_FACTORY",
                                message=f"Non-literal add_node target in {rel_posix}:{stmt.lineno}",
                                source_path=rel_posix,
                                line=stmt.lineno,
                            )
                        )
                    else:
                        if callable_name is None:
                            has_dynamic_construct = True
                            warnings.append(
                                DiscoveryWarning(
                                    code="DYNAMIC_NODE_CALLABLE",
                                    message=(
                                        f"Dynamic node callable for '{node_name}' in "
                                        f"{rel_posix}:{stmt.lineno}"
                                    ),
                                    source_path=rel_posix,
                                    line=stmt.lineno,
                                )
                            )
                        graph_nodes.append((node_name, callable_name, stmt.lineno))
                elif method == "add_edge" and len(stmt.args) >= 2:
                    src = _string_literal(stmt.args[0]) or _attr_or_name(stmt.args[0])
                    dst = _string_literal(stmt.args[1]) or _attr_or_name(stmt.args[1])
                    if src and dst:
                        control_edges.append({"source": src, "target": dst, "conditional": False})
                elif method == "add_conditional_edges" and stmt.args:
                    src = _string_literal(stmt.args[0]) or _attr_or_name(stmt.args[0])
                    mapping_node = (
                        stmt.args[2]
                        if len(stmt.args) >= 3
                        else next((kw.value for kw in stmt.keywords if kw.arg == "path_map"), None)
                    )
                    if isinstance(mapping_node, ast.Dict):
                        for val in mapping_node.values:
                            tgt = _string_literal(val) or _attr_or_name(val)
                            if src and tgt:
                                control_edges.append(
                                    {"source": src, "target": tgt, "conditional": True}
                                )
                    else:
                        has_dynamic_construct = True
                        warnings.append(
                            DiscoveryWarning(
                                code="DYNAMIC_ROUTING_UNRESOLVED",
                                message=(
                                    f"Conditional routing without static dict mapping in "
                                    f"{rel_posix}:{stmt.lineno}"
                                ),
                                source_path=rel_posix,
                                line=stmt.lineno,
                            )
                        )

    if not state_graph_vars:
        return ArtifactDiscoveryResult(warnings=warnings)

    module_stem = Path(rel_posix).stem
    wf_key = f"workflow:{module_stem}"
    for var_name in sorted(state_graph_vars):
        schema_name = state_schema_by_var.get(var_name)
        break

    file_hash = canonical_text_sha256(source_text)
    wf_coverage = CoverageStatus.PARTIAL if has_dynamic_construct else CoverageStatus.COMPLETE
    artifacts.append(
        DiscoveredArtifact(
            artifact_key=wf_key,
            artifact_type=ArtifactType.WORKFLOW,
            display_name=module_stem,
            content_hash=file_hash,
            source_path=rel_posix,
            line_start=1,
            line_end=len(source_text.splitlines()) or 1,
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            coverage_status=wf_coverage,
            discovery_warnings=list(warnings),
            structured_payload={
                "state_schema": schema_name,
                "control_edges": control_edges,
                "ast_only": True,
            },
            evidence={"scanner": "langgraph_ast", "source_path": rel_posix},
        )
    )

    for node_name, callable_name, lineno in graph_nodes:
        node_key = f"workflow_node:{module_stem}/{node_name}"
        fn_ast = funcs.get(callable_name) if callable_name else None
        node_warnings: list[DiscoveryWarning] = []
        mcp_calls: list[str] = []
        if fn_ast is not None:
            mcp_calls = _extract_mcp_calls_from_func(fn_ast)
            if _has_dynamic_command_goto(fn_ast):
                has_dynamic_construct = True
                warn = DiscoveryWarning(
                    code="DYNAMIC_ROUTING_UNRESOLVED",
                    message=f"Dynamic Command(goto=...) inside node '{node_name}'",
                    source_path=rel_posix,
                    line=fn_ast.lineno,
                    artifact_key=node_key,
                )
                warnings.append(warn)
                node_warnings.append(warn)
            node_segment = ast.get_source_segment(source_text, fn_ast) or callable_name or node_name
            node_hash = canonical_text_sha256(node_segment)
            line_start = fn_ast.lineno
            line_end = fn_ast.end_lineno or fn_ast.lineno
        else:
            node_hash = canonical_sha256({"node_key": node_key, "callable": callable_name})
            line_start = lineno
            line_end = lineno

        node_cov = CoverageStatus.PARTIAL if node_warnings else CoverageStatus.COMPLETE
        artifacts.append(
            DiscoveredArtifact(
                artifact_key=node_key,
                artifact_type=ArtifactType.WORKFLOW_NODE,
                display_name=node_name,
                content_hash=node_hash,
                source_path=rel_posix,
                line_start=line_start,
                line_end=line_end,
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                coverage_status=node_cov,
                discovery_warnings=node_warnings,
                structured_payload={"callable_name": callable_name, "mcp_calls": mcp_calls},
                evidence={"scanner": "langgraph_ast", "line": line_start},
            )
        )
        edges.append(
            DiscoveredEdge(
                source_key=wf_key,
                relationship_type=RelationshipType.HAS_NODE,
                target_key=node_key,
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                evidence={"source_path": rel_posix, "line": lineno},
            )
        )
        for tool_name in mcp_calls:
            tool_key = f"mcp_tool:{tool_name}"
            artifacts.append(
                DiscoveredArtifact(
                    artifact_key=tool_key,
                    artifact_type=ArtifactType.MCP_TOOL,
                    display_name=tool_name,
                    content_hash=canonical_sha256({"tool_name": tool_name}),
                    source_path=rel_posix,
                    line_start=line_start,
                    line_end=line_end,
                    provenance=Provenance.DISCOVERED,
                    certainty=Certainty.CERTAIN,
                    coverage_status=CoverageStatus.COMPLETE,
                    evidence={"scanner": "langgraph_ast", "caller_node": node_key},
                )
            )
            edges.append(
                DiscoveredEdge(
                    source_key=node_key,
                    relationship_type=RelationshipType.CALLS,
                    target_key=tool_key,
                    provenance=Provenance.DISCOVERED,
                    certainty=Certainty.CERTAIN,
                    evidence={"source_path": rel_posix, "line": line_start},
                )
            )

    if has_dynamic_construct:
        artifacts[0] = artifacts[0].model_copy(
            update={
                "coverage_status": CoverageStatus.PARTIAL,
                "discovery_warnings": list(warnings),
            }
        )

    return ArtifactDiscoveryResult(artifacts=artifacts, edges=edges, warnings=warnings)


def scan_langgraph_repository(
    repo_root: Path,
    *,
    max_bytes: int = 1_048_576,
    exclude_tests: bool = True,
) -> ArtifactDiscoveryResult:
    """Walk Python files under repo_root safely (AST-only, zero imports or symlinks)."""
    root_resolved = repo_root.resolve(strict=True)
    all_artifacts: list[DiscoveredArtifact] = []
    all_edges: list[DiscoveredEdge] = []
    all_warnings: list[DiscoveryWarning] = []

    for dirpath_str, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirpath = Path(dirpath_str)
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".pytest_tmp")
        )
        rel_dir = dirpath.relative_to(root_resolved)
        if exclude_tests and rel_dir.parts and rel_dir.parts[0] == "tests":
            continue
        for fname in sorted(filenames):
            if not fname.endswith(".py"):
                continue
            fpath = dirpath / fname
            try:
                res = scan_langgraph_file(root_resolved, fpath, max_bytes=max_bytes)
            except UntrustedScanError as exc:
                all_warnings.append(
                    DiscoveryWarning(
                        code="UNTRUSTED_FILE_SKIPPED",
                        message=str(exc),
                        source_path=fpath.relative_to(root_resolved).as_posix(),
                    )
                )
                continue
            all_artifacts.extend(res.artifacts)
            all_edges.extend(res.edges)
            all_warnings.extend(res.warnings)

    return ArtifactDiscoveryResult(
        artifacts=all_artifacts,
        edges=all_edges,
        warnings=all_warnings,
    )
