"""Combined repository scanner merging manifest declarations with AST & schema discovery."""

from __future__ import annotations

from pathlib import Path

from impactmap.core.enums import (
    ArtifactType,
    Certainty,
    CoverageStatus,
    Provenance,
    RelationshipType,
)
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    DiscoveredArtifact,
    DiscoveredEdge,
    DiscoveryWarning,
)
from impactmap.integrations.knowledge_scanner import scan_knowledge_repository
from impactmap.integrations.langgraph_scanner import scan_langgraph_repository
from impactmap.integrations.manifest import load_impactmap_manifest, manifest_to_discovery
from impactmap.integrations.mcp_scanner import scan_mcp_schema_snapshot

_PROV_RANK = {
    Provenance.DECLARED: 1,
    Provenance.DISCOVERED: 2,
    Provenance.OBSERVED: 3,
}


def scan_repository(
    repo_root: Path,
    *,
    manifest_path: Path | None = None,
    exclude_tests: bool = True,
) -> ArtifactDiscoveryResult:
    """Safely scan repo_root (AST + manifest + MCP static snapshots + ontologies/runbooks)."""
    root_resolved = repo_root.resolve(strict=True)
    results: list[ArtifactDiscoveryResult] = []

    resolved_manifest_path = manifest_path or Path("impactmap.yaml")
    manifest_full = (
        resolved_manifest_path
        if resolved_manifest_path.is_absolute()
        else (root_resolved / resolved_manifest_path)
    )
    if manifest_full.exists():
        manifest = load_impactmap_manifest(resolved_manifest_path, repo_root=root_resolved)
        results.append(manifest_to_discovery(manifest, root_resolved, strict_targets=False))
        for srv in manifest.mcp_servers:
            if srv.schema_snapshot_path:
                results.append(
                    scan_mcp_schema_snapshot(
                        srv.server_key,
                        Path(srv.schema_snapshot_path),
                        repo_root=root_resolved,
                    )
                )

    results.append(scan_langgraph_repository(root_resolved, exclude_tests=exclude_tests))
    results.append(scan_knowledge_repository(root_resolved))

    merged_artifacts: dict[str, DiscoveredArtifact] = {}
    edge_map: dict[tuple[str, str, str, Provenance], DiscoveredEdge] = {}
    warnings: list[DiscoveryWarning] = []

    for res in results:
        warnings.extend(res.warnings)
        for art in res.artifacts:
            existing = merged_artifacts.get(art.artifact_key)
            if existing is None:
                merged_artifacts[art.artifact_key] = art
                continue
            existing_rank = _PROV_RANK[existing.provenance]
            new_rank = _PROV_RANK[art.provenance]
            if new_rank > existing_rank or (
                new_rank == existing_rank and art.coverage_status != CoverageStatus.COMPLETE
            ):
                merged_payload = {**existing.structured_payload, **art.structured_payload}
                merged_warnings = list(existing.discovery_warnings) + list(art.discovery_warnings)
                merged_cov = (
                    CoverageStatus.PARTIAL
                    if (
                        existing.coverage_status == CoverageStatus.PARTIAL
                        or art.coverage_status == CoverageStatus.PARTIAL
                    )
                    else art.coverage_status
                )
                merged_artifacts[art.artifact_key] = art.model_copy(
                    update={
                        "source_path": art.source_path or existing.source_path,
                        "structured_payload": merged_payload,
                        "discovery_warnings": merged_warnings,
                        "coverage_status": merged_cov,
                    }
                )
        for edge in res.edges:
            ekey = (
                edge.source_key,
                edge.relationship_type.value,
                edge.target_key,
                edge.provenance,
            )
            edge_map[ekey] = edge

    # Resolve bare AST-discovered `mcp_tool:<name>` calls to scoped `mcp_tool:<server>/<name>`
    scoped_by_name: dict[str, list[str]] = {}
    for art_key, art in merged_artifacts.items():
        if art.artifact_type == ArtifactType.MCP_TOOL and "/" in art_key:
            bare_name = art_key.split("/", 1)[1]
            scoped_by_name.setdefault(bare_name, []).append(art_key)

    resolved_edges: dict[tuple[str, str, str, Provenance], DiscoveredEdge] = {}
    resolved_bare_keys: set[str] = set()
    for ekey, edge in edge_map.items():
        if (
            edge.relationship_type == RelationshipType.CALLS
            and edge.target_key.startswith("mcp_tool:")
            and "/" not in edge.target_key
        ):
            bare_name = edge.target_key.split(":", 1)[1]
            candidates = sorted(set(scoped_by_name.get(bare_name, [])))
            if len(candidates) == 1:
                resolved_bare_keys.add(edge.target_key)
                target_scoped = candidates[0]
                new_edge = edge.model_copy(update={"target_key": target_scoped})
                resolved_edges[
                    (edge.source_key, edge.relationship_type.value, target_scoped, edge.provenance)
                ] = new_edge
                continue
            if len(candidates) > 1:
                resolved_bare_keys.add(edge.target_key)
                warnings.append(
                    DiscoveryWarning(
                        code="AMBIGUOUS_MCP_TOOL_NAME",
                        message=(
                            f"Tool '{bare_name}' matched multiple MCP servers: "
                            f"{', '.join(candidates)}"
                        ),
                        artifact_key=edge.source_key,
                    )
                )
                for target_scoped in candidates:
                    new_edge = edge.model_copy(
                        update={
                            "target_key": target_scoped,
                            "certainty": Certainty.UNCERTAIN,
                        }
                    )
                    resolved_edges[
                        (
                            edge.source_key,
                            edge.relationship_type.value,
                            target_scoped,
                            edge.provenance,
                        )
                    ] = new_edge
                continue
        resolved_edges[ekey] = edge

    for bare_key in resolved_bare_keys:
        if all(edge.target_key != bare_key for edge in resolved_edges.values()):
            merged_artifacts.pop(bare_key, None)

    valid_edges: list[DiscoveredEdge] = []
    for edge in resolved_edges.values():
        if edge.relationship_type == RelationshipType.COVERED_BY and (
            edge.source_key not in merged_artifacts
        ):
            warnings.append(
                DiscoveryWarning(
                    code="DECLARED_COVERAGE_TARGET_MISSING",
                    message=(
                        f"Evaluation case '{edge.target_key}' covers missing artifact "
                        f"'{edge.source_key}'."
                    ),
                    source_path="impactmap.yaml",
                    artifact_key=edge.source_key,
                )
            )
            continue
        valid_edges.append(edge)

    return ArtifactDiscoveryResult(
        artifacts=sorted(merged_artifacts.values(), key=lambda a: a.artifact_key),
        edges=valid_edges,
        warnings=warnings,
    )
