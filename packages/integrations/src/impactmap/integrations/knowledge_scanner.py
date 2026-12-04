"""Untrusted-safe static scanners for RDF/OWL, SHACL, runbooks, and RAG configs."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from impactmap.core.enums import ArtifactType, Certainty, CoverageStatus, Provenance
from impactmap.core.errors import UntrustedScanError
from impactmap.core.models import ArtifactDiscoveryResult, DiscoveredArtifact
from impactmap.core.security import canonical_sha256, canonical_text_sha256, read_safe_utf8
from rdflib import OWL, Graph
from rdflib.compare import to_canonical_graph

_OWL_IMPORT_TEXT_RE = re.compile(r"(owl:imports|http://www\.w3\.org/2002/07/owl#imports)")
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


def scan_ontology_file(
    repo_root: Path,
    ontology_path: Path,
    *,
    is_shacl: bool = False,
) -> DiscoveredArtifact:
    """Parse a local Turtle ontology/SHACL file while blocking external owl:imports."""
    raw_text = read_safe_utf8(repo_root, ontology_path)
    if _OWL_IMPORT_TEXT_RE.search(raw_text):
        raise UntrustedScanError(
            f"External/declared owl:imports blocked during static scan: {ontology_path}"
        )

    graph = Graph()
    try:
        graph.parse(data=raw_text, format="turtle")
    except Exception as exc:
        raise UntrustedScanError(f"Failed to parse Turtle file {ontology_path}: {exc}") from exc

    if list(graph.triples((None, OWL.imports, None))):
        raise UntrustedScanError(f"owl:imports triple blocked in {ontology_path}")

    canonical_graph = to_canonical_graph(graph)
    canonical_triples = sorted(f"{s.n3()} {p.n3()} {o.n3()}" for s, p, o in canonical_graph)
    rel_posix = (
        ontology_path.resolve().relative_to(repo_root.resolve()).as_posix()
        if ontology_path.is_absolute()
        else ontology_path.as_posix()
    )
    stem = ontology_path.stem
    art_type = (
        ArtifactType.SHACL_SHAPE if (is_shacl or "shape" in stem.lower()) else ArtifactType.ONTOLOGY
    )
    prefix = "shacl_shape" if art_type == ArtifactType.SHACL_SHAPE else "ontology"
    return DiscoveredArtifact(
        artifact_key=f"{prefix}:{stem}",
        artifact_type=art_type,
        display_name=ontology_path.name,
        content_hash=canonical_sha256(canonical_triples),
        source_path=rel_posix,
        provenance=Provenance.DISCOVERED,
        certainty=Certainty.CERTAIN,
        coverage_status=CoverageStatus.COMPLETE,
        structured_payload={"triple_count": len(canonical_triples)},
        evidence={"scanner": "ontology_static", "source_path": rel_posix},
    )


def _has_trust_remote_code(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() == "trust_remote_code" and (
                v is True or (isinstance(v, str) and v.strip().lower() in {"true", "1", "yes"})
            ):
                return True
            if _has_trust_remote_code(v):
                return True
    elif isinstance(obj, list):
        return any(_has_trust_remote_code(item) for item in obj)
    return False


def scan_rag_config_file(repo_root: Path, config_path: Path) -> DiscoveredArtifact:
    """Safely parse static RAG/embedding YAML or JSON config rejecting trust_remote_code."""
    raw_text = read_safe_utf8(repo_root, config_path)
    try:
        data: Any = (
            json.loads(raw_text)
            if config_path.suffix.lower() == ".json"
            else yaml.safe_load(raw_text)
        )
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise UntrustedScanError(f"Malformed RAG config {config_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise UntrustedScanError(f"RAG config must be a mapping: {config_path}")

    if _has_trust_remote_code(data):
        raise UntrustedScanError(f"trust_remote_code=true is forbidden in {config_path}")

    rel_posix = (
        config_path.resolve().relative_to(repo_root.resolve()).as_posix()
        if config_path.is_absolute()
        else config_path.as_posix()
    )
    return DiscoveredArtifact(
        artifact_key=f"rag_source:{config_path.stem}",
        artifact_type=ArtifactType.RAG_SOURCE,
        display_name=config_path.stem,
        content_hash=canonical_sha256(data),
        source_path=rel_posix,
        provenance=Provenance.DISCOVERED,
        certainty=Certainty.CERTAIN,
        coverage_status=CoverageStatus.COMPLETE,
        structured_payload={
            k: v
            for k, v in data.items()
            if k in {"chunk_size", "chunk_overlap", "chunking_strategy", "embedding_model", "top_k"}
        },
        evidence={"scanner": "rag_config_static", "source_path": rel_posix},
    )


def scan_knowledge_repository(repo_root: Path) -> ArtifactDiscoveryResult:
    """Scan local .ttl ontologies/shapes and runbook/prompt markdown files inside repo_root."""
    root_resolved = repo_root.resolve(strict=True)
    artifacts: list[DiscoveredArtifact] = []

    for dirpath_str, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirpath = Path(dirpath_str)
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".pytest_tmp")
        )
        rel_dir = dirpath.relative_to(root_resolved)
        parts_lower = {p.lower() for p in rel_dir.parts}
        for fname in sorted(filenames):
            fpath = dirpath / fname
            rel_posix = fpath.relative_to(root_resolved).as_posix()
            lower_name = fname.lower()
            if lower_name.endswith(".ttl"):
                artifacts.append(scan_ontology_file(root_resolved, fpath))
            elif lower_name.endswith((".md", ".txt")) and (
                "runbook" in parts_lower
                or "runbooks" in parts_lower
                or "prompt" in parts_lower
                or "prompts" in parts_lower
            ):
                is_prompt = "prompt" in parts_lower or "prompts" in parts_lower
                art_type = ArtifactType.PROMPT if is_prompt else ArtifactType.DOCUMENT
                prefix = "prompt" if is_prompt else "document"
                text = read_safe_utf8(root_resolved, fpath)
                artifacts.append(
                    DiscoveredArtifact(
                        artifact_key=f"{prefix}:{Path(fname).stem}",
                        artifact_type=art_type,
                        display_name=fname,
                        content_hash=canonical_text_sha256(text),
                        source_path=rel_posix,
                        provenance=Provenance.DISCOVERED,
                        certainty=Certainty.CERTAIN,
                        coverage_status=CoverageStatus.COMPLETE,
                        structured_payload={"char_count": len(text)},
                        evidence={"scanner": "text_static", "source_path": rel_posix},
                    )
                )

    return ArtifactDiscoveryResult(artifacts=artifacts)
