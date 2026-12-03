"""Structural and content change detection between immutable snapshots."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from impactmap.analysis.mcp_diff import classify_mcp_schema_change
from impactmap.core.enums import ArtifactType, ChangeKind, CompatibilityClass
from impactmap.core.models import (
    ChangeEventRecord,
    SnapshotDetail,
    StoredArtifactVersion,
)

_SHARED_GLOBAL_INFRA_FILENAMES = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "conftest.py",
        "setup.cfg",
        "setup.py",
        ".env.example",
    }
)


def _normalize_rel_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _edge_signature(snapshot: SnapshotDetail, key: str) -> set[tuple[str, str]]:
    return {
        (e.relationship_type.value, e.target_key) for e in snapshot.edges if e.source_key == key
    }


def _classify_non_mcp_change(art_type: ArtifactType) -> CompatibilityClass:
    if art_type in {
        ArtifactType.WORKFLOW,
        ArtifactType.WORKFLOW_NODE,
        ArtifactType.ONTOLOGY,
        ArtifactType.SHACL_SHAPE,
        ArtifactType.POLICY,
    }:
        return CompatibilityClass.STRUCTURAL
    if art_type in {ArtifactType.PROMPT, ArtifactType.DOCUMENT, ArtifactType.RAG_SOURCE}:
        return CompatibilityClass.CONTENT_ONLY
    return CompatibilityClass.STRUCTURAL


def detect_snapshot_changes(
    base: SnapshotDetail,
    candidate: SnapshotDetail,
    *,
    changed_files: list[str] | None = None,
) -> tuple[list[ChangeEventRecord], list[str]]:
    """Compare base vs candidate snapshots and classify changed artifacts and unmapped files."""
    base_by_key: dict[str, StoredArtifactVersion] = {a.artifact_key: a for a in base.artifacts}
    cand_by_key: dict[str, StoredArtifactVersion] = {a.artifact_key: a for a in candidate.artifacts}

    changes: list[ChangeEventRecord] = []
    mapped_paths: set[str] = set()

    all_keys = sorted(set(base_by_key) | set(cand_by_key))
    for key in all_keys:
        b = base_by_key.get(key)
        c = cand_by_key.get(key)
        if b is None and c is not None:
            if c.source_path:
                mapped_paths.add(_normalize_rel_path(c.source_path))
            if c.artifact_type in {ArtifactType.MCP_TOOL, ArtifactType.TOOL_SCHEMA}:
                compat, reasons = classify_mcp_schema_change(None, c.structured_payload)
            else:
                compat = _classify_non_mcp_change(c.artifact_type)
                reasons = [f"Added {c.artifact_type.value} '{key}'"]
            changes.append(
                ChangeEventRecord(
                    artifact_key=key,
                    artifact_type=c.artifact_type,
                    change_kind=ChangeKind.ADDED,
                    compatibility_class=compat,
                    summary="; ".join(reasons),
                    diff_details={"reasons": reasons},
                    candidate_version_id=c.version_id,
                )
            )
            continue

        if b is not None and c is None:
            if b.source_path:
                mapped_paths.add(_normalize_rel_path(b.source_path))
            if b.artifact_type in {ArtifactType.MCP_TOOL, ArtifactType.TOOL_SCHEMA}:
                compat, reasons = classify_mcp_schema_change(b.structured_payload, None)
            else:
                compat = CompatibilityClass.BREAKING
                reasons = [f"Removed {b.artifact_type.value} '{key}'"]
            changes.append(
                ChangeEventRecord(
                    artifact_key=key,
                    artifact_type=b.artifact_type,
                    change_kind=ChangeKind.REMOVED,
                    compatibility_class=compat,
                    summary="; ".join(reasons),
                    diff_details={"reasons": reasons},
                    base_version_id=b.version_id,
                )
            )
            continue

        assert b is not None and c is not None
        hash_changed = b.content_hash != c.content_hash
        edge_changed = _edge_signature(base, key) != _edge_signature(candidate, key)
        if not hash_changed and not edge_changed:
            continue

        if c.source_path:
            mapped_paths.add(_normalize_rel_path(c.source_path))
        elif b.source_path:
            mapped_paths.add(_normalize_rel_path(b.source_path))

        if hash_changed and c.artifact_type in {ArtifactType.MCP_TOOL, ArtifactType.TOOL_SCHEMA}:
            compat, reasons = classify_mcp_schema_change(b.structured_payload, c.structured_payload)
            kind = ChangeKind.MODIFIED
        elif hash_changed:
            compat = _classify_non_mcp_change(c.artifact_type)
            reasons = [f"Modified {c.artifact_type.value} '{key}' content hash"]
            kind = ChangeKind.MODIFIED
        else:
            compat = CompatibilityClass.STRUCTURAL
            reasons = [f"Modified dependency edges for {c.artifact_type.value} '{key}'"]
            kind = ChangeKind.EDGE_MODIFIED

        diff_details: dict[str, Any] = {
            "reasons": reasons,
            "base_hash": b.content_hash,
            "candidate_hash": c.content_hash,
        }
        changes.append(
            ChangeEventRecord(
                artifact_key=key,
                artifact_type=c.artifact_type,
                change_kind=kind,
                compatibility_class=compat,
                summary="; ".join(reasons),
                diff_details=diff_details,
                base_version_id=b.version_id,
                candidate_version_id=c.version_id,
            )
        )

    # Map explicit changed file paths (if supplied from Git diff or CLI --changed-file)
    unmapped_files: list[str] = []
    for raw_file in changed_files or ():
        norm = _normalize_rel_path(raw_file)
        fname = Path(norm).name
        if (
            fname in _SHARED_GLOBAL_INFRA_FILENAMES
            or "/domain/" in norm
            or "/security/" in norm
            or norm.startswith(("domain/", "security/"))
        ):
            unmapped_files.append(norm)
            continue

        matched_existing = any(
            a.source_path is not None and _normalize_rel_path(a.source_path) == norm
            for a in list(candidate.artifacts) + list(base.artifacts)
        )
        if not matched_existing and norm not in mapped_paths:
            unmapped_files.append(norm)

    return changes, sorted(set(unmapped_files))
