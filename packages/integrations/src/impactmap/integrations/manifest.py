"""Safe loader and discovery mapper for impactmap.yaml declarations."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from impactmap.core.enums import (
    ArtifactType,
    Certainty,
    CoverageStatus,
    Provenance,
    RelationshipType,
)
from impactmap.core.errors import ConfigurationError
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    DiscoveredArtifact,
    DiscoveredEdge,
    DiscoveryWarning,
    ImpactMapManifest,
)
from impactmap.core.security import (
    canonical_sha256,
    canonical_text_sha256,
    read_safe_utf8,
)
from pydantic import ValidationError


def _safe_hash_if_exists(repo_root: Path, rel_path: str) -> str:
    candidate = Path(rel_path)
    full = candidate if candidate.is_absolute() else (repo_root / candidate)
    if full.exists() and full.is_file():
        return canonical_text_sha256(read_safe_utf8(repo_root, candidate))
    return canonical_sha256({"declared_path": rel_path})


def load_impactmap_manifest(manifest_path: Path, *, repo_root: Path) -> ImpactMapManifest:
    """Safely load and strictly validate impactmap.yaml inside repo_root."""
    raw_text = read_safe_utf8(repo_root, manifest_path)
    try:
        loaded: Any = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigurationError(f"Malformed YAML in {manifest_path}: {exc}") from exc

    if not isinstance(loaded, dict):
        raise ConfigurationError(f"Manifest {manifest_path} must deserialize to a YAML mapping")

    try:
        return ImpactMapManifest.model_validate(loaded)
    except ValidationError as exc:
        raise ConfigurationError(f"Invalid impactmap manifest schema: {exc}") from exc


def manifest_to_discovery(
    manifest: ImpactMapManifest,
    repo_root: Path,
    *,
    strict_targets: bool = True,
) -> ArtifactDiscoveryResult:
    """Convert declared impactmap.yaml entries into DECLARED artifacts and edges."""
    artifacts_by_key: dict[str, DiscoveredArtifact] = {}
    edges: list[DiscoveredEdge] = []
    warnings: list[DiscoveryWarning] = []

    def _ensure_declared_artifact(
        key: str,
        artifact_type: ArtifactType,
        display_name: str,
        source_path: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        if key in artifacts_by_key:
            return
        content_hash = (
            _safe_hash_if_exists(repo_root, source_path)
            if source_path
            else canonical_sha256({"artifact_key": key, "payload": payload or {}})
        )
        artifacts_by_key[key] = DiscoveredArtifact(
            artifact_key=key,
            artifact_type=artifact_type,
            display_name=display_name,
            content_hash=content_hash,
            source_path=source_path,
            provenance=Provenance.DECLARED,
            certainty=Certainty.UNCERTAIN,
            coverage_status=CoverageStatus.COMPLETE,
            structured_payload=payload or {},
            evidence={"source": "impactmap.yaml"},
        )

    for server in manifest.mcp_servers:
        server_key = (
            server.server_key
            if server.server_key.startswith("mcp_server:")
            else f"mcp_server:{server.server_key}"
        )
        _ensure_declared_artifact(
            server_key,
            ArtifactType.MCP_SERVER,
            server.server_key,
            source_path=server.schema_snapshot_path,
        )

    for wf in manifest.workflows:
        wf_key = wf.workflow_key
        _ensure_declared_artifact(
            wf_key,
            ArtifactType.WORKFLOW,
            wf.workflow_key.split(":", 1)[-1],
            source_path=wf.source_path,
            payload={"archetype": wf.archetype} if wf.archetype else {},
        )
        for node in wf.nodes:
            _ensure_declared_artifact(
                node.node_key,
                ArtifactType.WORKFLOW_NODE,
                node.node_key.split("/")[-1],
                source_path=wf.source_path,
            )
            edges.append(
                DiscoveredEdge(
                    source_key=wf_key,
                    relationship_type=RelationshipType.HAS_NODE,
                    target_key=node.node_key,
                    provenance=Provenance.DECLARED,
                    certainty=Certainty.UNCERTAIN,
                    evidence={"source": "impactmap.yaml"},
                )
            )
            for tool_ref in node.calls_mcp:
                tkey = tool_ref if tool_ref.startswith("mcp_tool:") else f"mcp_tool:{tool_ref}"
                _ensure_declared_artifact(tkey, ArtifactType.MCP_TOOL, tool_ref.split("/")[-1])
                edges.append(
                    DiscoveredEdge(
                        source_key=node.node_key,
                        relationship_type=RelationshipType.CALLS,
                        target_key=tkey,
                        provenance=Provenance.DECLARED,
                        certainty=Certainty.UNCERTAIN,
                        evidence={"source": "impactmap.yaml"},
                    )
                )
            for rag_ref in node.retrieves_from:
                rkey = rag_ref if ":" in rag_ref else f"rag_source:{rag_ref}"
                rtype = (
                    ArtifactType.DOCUMENT
                    if rkey.startswith("document:")
                    else ArtifactType.RAG_SOURCE
                )
                _ensure_declared_artifact(rkey, rtype, rag_ref.split(":")[-1])
                edges.append(
                    DiscoveredEdge(
                        source_key=node.node_key,
                        relationship_type=RelationshipType.RETRIEVES_FROM,
                        target_key=rkey,
                        provenance=Provenance.DECLARED,
                        certainty=Certainty.UNCERTAIN,
                        evidence={"source": "impactmap.yaml"},
                    )
                )
            for prompt_ref in node.uses_prompts:
                pkey = prompt_ref if prompt_ref.startswith("prompt:") else f"prompt:{prompt_ref}"
                _ensure_declared_artifact(pkey, ArtifactType.PROMPT, prompt_ref.split(":")[-1])
                edges.append(
                    DiscoveredEdge(
                        source_key=node.node_key,
                        relationship_type=RelationshipType.USES_PROMPT,
                        target_key=pkey,
                        provenance=Provenance.DECLARED,
                        certainty=Certainty.UNCERTAIN,
                        evidence={"source": "impactmap.yaml"},
                    )
                )
            for ont_ref in node.uses_ontologies:
                okey = ont_ref if ":" in ont_ref else f"ontology:{ont_ref}"
                otype = (
                    ArtifactType.SHACL_SHAPE
                    if okey.startswith("shacl_shape:")
                    else ArtifactType.ONTOLOGY
                )
                _ensure_declared_artifact(okey, otype, ont_ref.split(":")[-1])
                edges.append(
                    DiscoveredEdge(
                        source_key=node.node_key,
                        relationship_type=RelationshipType.USES_ONTOLOGY,
                        target_key=okey,
                        provenance=Provenance.DECLARED,
                        certainty=Certainty.UNCERTAIN,
                        evidence={"source": "impactmap.yaml"},
                    )
                )
            for pol_ref in node.uses_policies:
                polkey = pol_ref if pol_ref.startswith("policy:") else f"policy:{pol_ref}"
                _ensure_declared_artifact(polkey, ArtifactType.POLICY, pol_ref.split(":")[-1])
                edges.append(
                    DiscoveredEdge(
                        source_key=node.node_key,
                        relationship_type=RelationshipType.USES_ONTOLOGY,
                        target_key=polkey,
                        provenance=Provenance.DECLARED,
                        certainty=Certainty.UNCERTAIN,
                        evidence={"source": "impactmap.yaml"},
                    )
                )

    for cov in manifest.evaluation_coverage:
        eval_key = (
            cov.eval_case_id
            if cov.eval_case_id.startswith("eval_case:")
            else f"eval_case:{cov.eval_case_id}"
        )
        _ensure_declared_artifact(
            eval_key,
            ArtifactType.EVALUATION_CASE,
            cov.eval_case_id,
            payload={"pytest_nodeid": cov.pytest_nodeid},
        )
        for target_key in cov.covers_artifacts:
            if target_key not in artifacts_by_key and strict_targets:
                warnings.append(
                    DiscoveryWarning(
                        code="DECLARED_COVERAGE_TARGET_MISSING",
                        message=(
                            f"Evaluation case '{cov.eval_case_id}' covers undeclared artifact "
                            f"'{target_key}'."
                        ),
                        source_path="impactmap.yaml",
                        artifact_key=target_key,
                    )
                )
                continue
            edges.append(
                DiscoveredEdge(
                    source_key=target_key,
                    relationship_type=RelationshipType.COVERED_BY,
                    target_key=eval_key,
                    provenance=Provenance.DECLARED,
                    certainty=Certainty.CERTAIN,
                    evidence={"pytest_nodeid": cov.pytest_nodeid},
                )
            )

    return ArtifactDiscoveryResult(
        artifacts=list(artifacts_by_key.values()),
        edges=edges,
        warnings=warnings,
    )
