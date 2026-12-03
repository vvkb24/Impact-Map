"""Strict Pydantic v2 schemas for artifacts, manifests, snapshots, changes, and impact reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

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
from impactmap.core.security import redact_sensitive_mapping
from pydantic import BaseModel, ConfigDict, Field, model_validator


class ImpactBaseModel(BaseModel):
    """Base schema rejecting undeclared fields at all Impact Map boundaries."""

    model_config = ConfigDict(extra="forbid", frozen=False)


class DiscoveryWarning(ImpactBaseModel):
    """Diagnostic warning emitted when static discovery encounters dynamic/partial constructs."""

    code: str = Field(min_length=2, max_length=64)
    message: str = Field(min_length=3, max_length=500)
    source_path: str | None = Field(default=None, max_length=1024)
    line: int | None = Field(default=None, ge=1)
    artifact_key: str | None = Field(default=None, max_length=512)


class DiscoveredArtifact(ImpactBaseModel):
    """Normalized artifact emitted by framework/manifest/knowledge scanners."""

    artifact_key: str = Field(min_length=2, max_length=512)
    artifact_type: ArtifactType
    display_name: str = Field(min_length=1, max_length=255)
    content_hash: str = Field(min_length=64, max_length=64)
    version_label: str = Field(default="v1", min_length=1, max_length=128)
    source_path: str | None = Field(default=None, max_length=1024)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    provenance: Provenance
    certainty: Certainty
    coverage_status: CoverageStatus = CoverageStatus.COMPLETE
    discovery_warnings: list[DiscoveryWarning] = Field(default_factory=list)
    structured_payload: dict[str, Any] = Field(default_factory=dict)
    evidence: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _redact_payloads(self) -> DiscoveredArtifact:
        self.structured_payload = redact_sensitive_mapping(self.structured_payload)
        self.evidence = redact_sensitive_mapping(self.evidence)
        return self


class DiscoveredEdge(ImpactBaseModel):
    """Directed dependency edge emitted by discovery or observation."""

    source_key: str = Field(min_length=2, max_length=512)
    relationship_type: RelationshipType
    target_key: str = Field(min_length=2, max_length=512)
    provenance: Provenance
    certainty: Certainty
    evidence: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _redact_evidence(self) -> DiscoveredEdge:
        self.evidence = redact_sensitive_mapping(self.evidence)
        return self


class ArtifactDiscoveryResult(ImpactBaseModel):
    """Combined discovery result from scanners and/or manifest."""

    artifacts: list[DiscoveredArtifact] = Field(default_factory=list)
    edges: list[DiscoveredEdge] = Field(default_factory=list)
    warnings: list[DiscoveryWarning] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Explicit Manifest Contract (impactmap.yaml) - INTEGRATION_CONTRACTS Section 8
# ---------------------------------------------------------------------------


class ManifestProject(ImpactBaseModel):
    slug: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=2, max_length=200)


class ManifestDiscoveryConfig(ImpactBaseModel):
    langgraph: bool = True
    langchain: bool = True
    mcp: bool = True
    rag: bool = True
    ontology: bool = True


class ManifestEvaluationConfig(ImpactBaseModel):
    directory: str = Field(default="tests", min_length=1, max_length=255)
    test_command: str | None = Field(default=None, max_length=500)


class ManifestTrackingConfig(ImpactBaseModel):
    git_history: bool = True
    runtime_traces: bool = True


class ManifestWorkflowNode(ImpactBaseModel):
    node_key: str = Field(min_length=2, max_length=512)
    calls_mcp: list[str] = Field(default_factory=list)
    retrieves_from: list[str] = Field(default_factory=list)
    uses_prompts: list[str] = Field(default_factory=list)
    uses_ontologies: list[str] = Field(default_factory=list)
    uses_policies: list[str] = Field(default_factory=list)


class ManifestWorkflow(ImpactBaseModel):
    workflow_key: str = Field(min_length=2, max_length=512)
    archetype: str | None = Field(default=None, max_length=128)
    source_path: str = Field(min_length=1, max_length=1024)
    nodes: list[ManifestWorkflowNode] = Field(default_factory=list)


class ManifestKnowledgePlacement(ImpactBaseModel):
    artifact_key: str = Field(min_length=2, max_length=512)
    fact_domain: str = Field(min_length=2, max_length=255)
    placement_tier: Literal["ONTOLOGY", "RAG", "POLICY", "PROMPT"]
    rationale: str = Field(min_length=3, max_length=1000)
    owner: str = Field(min_length=2, max_length=128)


class ManifestMCPServer(ImpactBaseModel):
    server_key: str = Field(min_length=2, max_length=255)
    schema_snapshot_path: str | None = Field(default=None, max_length=1024)


class ManifestEvaluationCoverage(ImpactBaseModel):
    eval_case_id: str = Field(min_length=2, max_length=255)
    pytest_nodeid: str = Field(min_length=3, max_length=512)
    covers_artifacts: list[str] = Field(min_length=1)


class ImpactMapManifest(ImpactBaseModel):
    """Strict impactmap.yaml manifest schema (extra='forbid')."""

    schema_version: Literal[1] = 1
    project: ManifestProject
    discovery: ManifestDiscoveryConfig = Field(default_factory=ManifestDiscoveryConfig)
    evaluation: ManifestEvaluationConfig = Field(default_factory=ManifestEvaluationConfig)
    tracking: ManifestTrackingConfig = Field(default_factory=ManifestTrackingConfig)
    workflows: list[ManifestWorkflow] = Field(default_factory=list)
    knowledge_placements: list[ManifestKnowledgePlacement] = Field(default_factory=list)
    mcp_servers: list[ManifestMCPServer] = Field(default_factory=list)
    evaluation_coverage: list[ManifestEvaluationCoverage] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Registry, Snapshot, Change & Impact Records
# ---------------------------------------------------------------------------


class StoredArtifactVersion(ImpactBaseModel):
    version_id: str
    artifact_id: str
    snapshot_id: str
    artifact_key: str
    artifact_type: ArtifactType
    display_name: str
    version_label: str
    content_hash: str
    source_path: str | None = None
    source_line_start: int | None = None
    source_line_end: int | None = None
    provenance: Provenance
    certainty: Certainty
    coverage_status: CoverageStatus
    discovery_warnings: list[DiscoveryWarning] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    structured_payload: dict[str, Any] = Field(default_factory=dict)


class StoredDependencyEdge(ImpactBaseModel):
    edge_id: str
    snapshot_id: str
    source_version_id: str
    source_key: str
    relationship_type: RelationshipType
    target_version_id: str
    target_key: str
    provenance: Provenance
    certainty: Certainty
    evidence: dict[str, Any] = Field(default_factory=dict)


class SnapshotRecord(ImpactBaseModel):
    snapshot_id: str
    project_slug: str
    repository_name: str
    commit_sha: str | None = None
    ref_name: str | None = None
    environment: str = "local"
    coverage_status: CoverageStatus = CoverageStatus.COMPLETE
    discovery_warnings: list[DiscoveryWarning] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    artifact_count: int = 0
    edge_count: int = 0
    created_at: datetime


class SnapshotDetail(ImpactBaseModel):
    snapshot: SnapshotRecord
    artifacts: list[StoredArtifactVersion] = Field(default_factory=list)
    edges: list[StoredDependencyEdge] = Field(default_factory=list)


class ChangeEventRecord(ImpactBaseModel):
    artifact_key: str
    artifact_type: ArtifactType
    change_kind: ChangeKind
    compatibility_class: CompatibilityClass
    summary: str
    diff_details: dict[str, Any] = Field(default_factory=dict)
    base_version_id: str | None = None
    candidate_version_id: str | None = None

    @model_validator(mode="after")
    def _redact_diff(self) -> ChangeEventRecord:
        self.diff_details = redact_sensitive_mapping(self.diff_details)
        return self


class ImpactedArtifactItem(ImpactBaseModel):
    artifact_key: str
    artifact_type: ArtifactType
    display_name: str
    depth: ImpactDepth
    hop_distance: int = Field(ge=0)
    dependency_path: list[str] = Field(default_factory=list)
    provenance_chain: list[Provenance] = Field(default_factory=list)
    coverage_status: CoverageStatus


class EvalSelectionItem(ImpactBaseModel):
    eval_case_id: str
    pytest_nodeid: str
    covering_artifact_key: str
    reason: str


class ImpactReportRecord(ImpactBaseModel):
    report_id: str
    base_snapshot_id: str
    candidate_snapshot_id: str
    changes: list[ChangeEventRecord] = Field(default_factory=list)
    impacted_items: list[ImpactedArtifactItem] = Field(default_factory=list)
    affected_workflows: list[str] = Field(default_factory=list)
    unaffected_workflows: list[str] = Field(default_factory=list)
    direct_workflows: list[str] = Field(default_factory=list)
    transitive_workflows: list[str] = Field(default_factory=list)
    fallback_triggered: bool = False
    fallback_reason: str | None = None
    unmapped_changed_files: list[str] = Field(default_factory=list)
    warnings: list[DiscoveryWarning] = Field(default_factory=list)
    selected_eval_cases: list[EvalSelectionItem] = Field(default_factory=list)
    created_at: datetime
