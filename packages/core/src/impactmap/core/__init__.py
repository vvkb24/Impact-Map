"""Impact Map Core domain models, registry repository, and security primitives."""

from __future__ import annotations

from impactmap.core.enums import (
    ArtifactType,
    Certainty,
    ChangeKind,
    CompatibilityClass,
    CoverageStatus,
    ImpactDepth,
    Provenance,
    RelationshipType,
)
from impactmap.core.errors import (
    AnalysisError,
    ConfigurationError,
    ImpactMapError,
    RegistryError,
    UntrustedScanError,
)
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    ChangeEventRecord,
    DiscoveredArtifact,
    DiscoveredEdge,
    DiscoveryWarning,
    EvalSelectionItem,
    ImpactedArtifactItem,
    ImpactMapManifest,
    ImpactReportRecord,
    SnapshotDetail,
    SnapshotRecord,
    StoredArtifactVersion,
    StoredDependencyEdge,
)
from impactmap.core.security import (
    ImpactMapSettings,
    canonical_sha256,
    canonical_text_sha256,
    ensure_safe_repo_path,
    read_safe_utf8,
    redact_sensitive_mapping,
    redact_sensitive_value,
)
from impactmap.core.storage import RegistryRepository

__all__ = [
    "AnalysisError",
    "ArtifactDiscoveryResult",
    "ArtifactType",
    "Certainty",
    "ChangeEventRecord",
    "ChangeKind",
    "CompatibilityClass",
    "ConfigurationError",
    "CoverageStatus",
    "DiscoveredArtifact",
    "DiscoveredEdge",
    "DiscoveryWarning",
    "EvalSelectionItem",
    "ImpactDepth",
    "ImpactMapError",
    "ImpactMapManifest",
    "ImpactMapSettings",
    "ImpactReportRecord",
    "ImpactedArtifactItem",
    "Provenance",
    "RegistryError",
    "RegistryRepository",
    "RelationshipType",
    "SnapshotDetail",
    "SnapshotRecord",
    "StoredArtifactVersion",
    "StoredDependencyEdge",
    "UntrustedScanError",
    "canonical_sha256",
    "canonical_text_sha256",
    "ensure_safe_repo_path",
    "read_safe_utf8",
    "redact_sensitive_mapping",
    "redact_sensitive_value",
]
