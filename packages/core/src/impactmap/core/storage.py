"""SQLAlchemy 2.x artifact registry repository with immutable snapshots and redaction."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from impactmap.core.enums import (
    ArtifactType,
    Certainty,
    CoverageStatus,
    Provenance,
    RelationshipType,
)
from impactmap.core.errors import RegistryError
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    DiscoveryWarning,
    EvaluationRunRecord,
    ImpactReportRecord,
    SnapshotDetail,
    SnapshotRecord,
    StoredArtifactVersion,
    StoredDependencyEdge,
)
from impactmap.core.security import redact_sensitive_mapping, redact_sensitive_value
from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    func,
    select,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


def _utcnow() -> datetime:
    return datetime.now(tz=UTC)


def _new_uuid() -> str:
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    """Declarative base for Impact Map registry tables."""


class ProjectRow(Base):
    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    slug: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class RepositoryRow(Base):
    __tablename__ = "repositories"
    __table_args__ = (UniqueConstraint("project_id", "name", name="uq_repo_project_name"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    root_path_or_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    default_branch: Mapped[str] = mapped_column(String(128), default="main", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class SnapshotRow(Base):
    __tablename__ = "snapshots"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    repository_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False
    )
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ref_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    environment: Mapped[str] = mapped_column(String(64), default="local", nullable=False)
    coverage_status: Mapped[str] = mapped_column(String(32), nullable=False)
    discovery_warnings: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class ArtifactRow(Base):
    __tablename__ = "artifacts"
    __table_args__ = (UniqueConstraint("project_id", "artifact_key", name="uq_proj_artifact_key"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    project_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False
    )
    artifact_key: Mapped[str] = mapped_column(String(512), nullable=False)
    artifact_type: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class ArtifactVersionRow(Base):
    __tablename__ = "artifact_versions"
    __table_args__ = (
        UniqueConstraint("snapshot_id", "artifact_id", name="uq_snapshot_artifact"),
        Index("ix_av_snapshot_artifact", "snapshot_id", "artifact_id"),
        Index("ix_av_content_hash", "content_hash"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    artifact_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("artifacts.id", ondelete="CASCADE"), nullable=False
    )
    snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("snapshots.id", ondelete="CASCADE"), nullable=False
    )
    version_label: Mapped[str] = mapped_column(String(128), nullable=False)
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    source_path: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    source_line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    provenance: Mapped[str] = mapped_column(String(32), nullable=False)
    certainty: Mapped[str] = mapped_column(String(32), nullable=False)
    coverage_status: Mapped[str] = mapped_column(String(32), nullable=False)
    discovery_warnings: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, default=list, nullable=False
    )
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    environment: Mapped[str] = mapped_column(String(64), default="local", nullable=False)
    structured_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class DependencyEdgeRow(Base):
    __tablename__ = "dependency_edges"
    __table_args__ = (
        UniqueConstraint(
            "snapshot_id",
            "source_artifact_version_id",
            "relationship_type",
            "target_artifact_version_id",
            "provenance",
            name="uq_edge_snapshot_triple_prov",
        ),
        Index("ix_edge_snapshot_target", "snapshot_id", "target_artifact_version_id"),
        Index("ix_edge_snapshot_source", "snapshot_id", "source_artifact_version_id"),
        Index("ix_edge_rel_type", "relationship_type"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("snapshots.id", ondelete="CASCADE"), nullable=False
    )
    source_artifact_version_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("artifact_versions.id", ondelete="CASCADE"), nullable=False
    )
    relationship_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_artifact_version_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("artifact_versions.id", ondelete="CASCADE"), nullable=False
    )
    provenance: Mapped[str] = mapped_column(String(32), nullable=False)
    certainty: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class ImpactReportRow(Base):
    __tablename__ = "impact_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    base_snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("snapshots.id", ondelete="CASCADE"), nullable=False
    )
    candidate_snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("snapshots.id", ondelete="CASCADE"), nullable=False
    )
    fallback_triggered: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    fallback_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    report_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class EvaluationRunRow(Base):
    __tablename__ = "evaluation_runs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    impact_report_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("impact_reports.id", ondelete="SET NULL"), nullable=True
    )
    candidate_snapshot_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("snapshots.id", ondelete="CASCADE"), nullable=False
    )
    mode: Mapped[str] = mapped_column(String(32), nullable=False)
    seed: Mapped[int] = mapped_column(Integer, default=42, nullable=False)
    total_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    passed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    failed_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    skipped_cases: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    gate_passed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    run_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


class FailureRecordRow(Base):
    __tablename__ = "failure_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    evaluation_run_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("evaluation_runs.id", ondelete="CASCADE"), nullable=False
    )
    eval_case_id: Mapped[str] = mapped_column(String(255), nullable=False)
    root_cause_category: Mapped[str] = mapped_column(String(64), nullable=False)
    broad_category: Mapped[str] = mapped_column(String(32), nullable=False)
    attribution_status: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    failure_payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, nullable=False
    )


def create_registry_engine(database_url: str) -> Engine:
    """Create SQLAlchemy engine ensuring SQLite parent directories and FK enforcement."""
    if database_url.startswith("sqlite:///") and not database_url.startswith("sqlite:///:memory:"):
        raw_path = database_url.removeprefix("sqlite:///")
        db_path = Path(raw_path)
        db_path.parent.mkdir(parents=True, exist_ok=True)

    engine = create_engine(database_url, future=True)

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
        if engine.dialect.name == "sqlite":
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


class RegistryRepository:
    """Thread-safe repository persisting immutable snapshots and dependency graphs."""

    def __init__(self, database_url: str = "sqlite:///.impactmap/registry.sqlite3") -> None:
        self._database_url = database_url
        self._engine = create_registry_engine(database_url)
        Base.metadata.create_all(self._engine)
        self._session_factory = sessionmaker(bind=self._engine, expire_on_commit=False)

    @property
    def engine(self) -> Engine:
        """Expose underlying SQLAlchemy engine for parameterized CTE queries."""
        return self._engine

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        """Provide a transactional SQLAlchemy session scope."""
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def create_snapshot(
        self,
        *,
        project_slug: str,
        project_name: str,
        repository_name: str,
        root_path_or_url: str,
        discovery: ArtifactDiscoveryResult,
        commit_sha: str | None = None,
        ref_name: str | None = None,
        environment: str = "local",
        metadata: dict[str, Any] | None = None,
    ) -> SnapshotRecord:
        """Persist an immutable point-in-time snapshot of discovered artifacts and edges."""
        redacted_warnings = [
            DiscoveryWarning.model_validate(redact_sensitive_value(w.model_dump(mode="json")))
            for w in discovery.warnings
        ]
        overall_coverage = CoverageStatus.COMPLETE
        if any(a.coverage_status == CoverageStatus.UNVERIFIED for a in discovery.artifacts):
            overall_coverage = CoverageStatus.UNVERIFIED
        elif redacted_warnings or any(
            a.coverage_status == CoverageStatus.PARTIAL for a in discovery.artifacts
        ):
            overall_coverage = CoverageStatus.PARTIAL

        with self.session_scope() as session:
            project = session.scalar(select(ProjectRow).where(ProjectRow.slug == project_slug))
            if project is None:
                project = ProjectRow(slug=project_slug, name=project_name)
                session.add(project)
                session.flush()

            repo = session.scalar(
                select(RepositoryRow).where(
                    RepositoryRow.project_id == project.id,
                    RepositoryRow.name == repository_name,
                )
            )
            if repo is None:
                repo = RepositoryRow(
                    project_id=project.id,
                    name=repository_name,
                    root_path_or_url=root_path_or_url,
                )
                session.add(repo)
                session.flush()

            snapshot = SnapshotRow(
                project_id=project.id,
                repository_id=repo.id,
                commit_sha=commit_sha,
                ref_name=ref_name,
                environment=environment,
                coverage_status=overall_coverage.value,
                discovery_warnings=[w.model_dump(mode="json") for w in redacted_warnings],
                metadata_json=redact_sensitive_mapping(metadata or {}),
            )
            session.add(snapshot)
            session.flush()

            existing_artifacts = {
                row.artifact_key: row
                for row in session.scalars(
                    select(ArtifactRow).where(ArtifactRow.project_id == project.id)
                )
            }

            version_by_key: dict[str, ArtifactVersionRow] = {}
            for art in discovery.artifacts:
                if art.artifact_key in version_by_key:
                    continue
                art_row = existing_artifacts.get(art.artifact_key)
                if art_row is None:
                    art_row = ArtifactRow(
                        project_id=project.id,
                        artifact_key=art.artifact_key,
                        artifact_type=art.artifact_type.value,
                        display_name=art.display_name,
                    )
                    session.add(art_row)
                    session.flush()
                    existing_artifacts[art.artifact_key] = art_row

                ver_row = ArtifactVersionRow(
                    artifact_id=art_row.id,
                    snapshot_id=snapshot.id,
                    version_label=art.version_label,
                    content_hash=art.content_hash,
                    source_path=art.source_path,
                    source_line_start=art.line_start,
                    source_line_end=art.line_end,
                    provenance=art.provenance.value,
                    certainty=art.certainty.value,
                    coverage_status=art.coverage_status.value,
                    discovery_warnings=[
                        redact_sensitive_mapping(w.model_dump(mode="json"))
                        for w in art.discovery_warnings
                    ],
                    evidence=redact_sensitive_mapping(art.evidence),
                    environment=environment,
                    structured_payload=redact_sensitive_mapping(art.structured_payload),
                )
                session.add(ver_row)
                session.flush()
                version_by_key[art.artifact_key] = ver_row

            edge_seen: set[tuple[str, str, str, str]] = set()
            edge_count = 0
            for edge in discovery.edges:
                src_ver = version_by_key.get(edge.source_key)
                tgt_ver = version_by_key.get(edge.target_key)
                if src_ver is None or tgt_ver is None:
                    continue
                dedupe_key = (
                    src_ver.id,
                    edge.relationship_type.value,
                    tgt_ver.id,
                    edge.provenance.value,
                )
                if dedupe_key in edge_seen:
                    continue
                edge_seen.add(dedupe_key)
                edge_row = DependencyEdgeRow(
                    snapshot_id=snapshot.id,
                    source_artifact_version_id=src_ver.id,
                    relationship_type=edge.relationship_type.value,
                    target_artifact_version_id=tgt_ver.id,
                    provenance=edge.provenance.value,
                    certainty=edge.certainty.value,
                    evidence=redact_sensitive_mapping(edge.evidence),
                )
                session.add(edge_row)
                edge_count += 1

            session.flush()
            return SnapshotRecord(
                snapshot_id=snapshot.id,
                project_slug=project.slug,
                repository_name=repo.name,
                commit_sha=snapshot.commit_sha,
                ref_name=snapshot.ref_name,
                environment=snapshot.environment,
                coverage_status=CoverageStatus(snapshot.coverage_status),
                discovery_warnings=redacted_warnings,
                metadata=snapshot.metadata_json,
                artifact_count=len(version_by_key),
                edge_count=edge_count,
                created_at=snapshot.created_at,
            )

    def list_snapshots(self, project_slug: str | None = None) -> list[SnapshotRecord]:
        """List stored immutable snapshots ordered newest first."""
        with self.session_scope() as session:
            stmt = (
                select(SnapshotRow, ProjectRow, RepositoryRow)
                .join(ProjectRow, SnapshotRow.project_id == ProjectRow.id)
                .join(RepositoryRow, SnapshotRow.repository_id == RepositoryRow.id)
                .order_by(SnapshotRow.created_at.desc(), SnapshotRow.id.desc())
            )
            if project_slug is not None:
                stmt = stmt.where(ProjectRow.slug == project_slug)
            rows = session.execute(stmt).all()
            snap_ids = [snap.id for snap, _proj, _repo in rows]
            art_counts: dict[str, int] = {}
            edge_counts: dict[str, int] = {}
            if snap_ids:
                for sid, cnt in session.execute(
                    select(ArtifactVersionRow.snapshot_id, func.count(ArtifactVersionRow.id))
                    .where(ArtifactVersionRow.snapshot_id.in_(snap_ids))
                    .group_by(ArtifactVersionRow.snapshot_id)
                ):
                    art_counts[str(sid)] = int(cnt)
                for sid, cnt in session.execute(
                    select(DependencyEdgeRow.snapshot_id, func.count(DependencyEdgeRow.id))
                    .where(DependencyEdgeRow.snapshot_id.in_(snap_ids))
                    .group_by(DependencyEdgeRow.snapshot_id)
                ):
                    edge_counts[str(sid)] = int(cnt)

            records: list[SnapshotRecord] = []
            for snap, proj, repo in rows:
                records.append(
                    SnapshotRecord(
                        snapshot_id=snap.id,
                        project_slug=proj.slug,
                        repository_name=repo.name,
                        commit_sha=snap.commit_sha,
                        ref_name=snap.ref_name,
                        environment=snap.environment,
                        coverage_status=CoverageStatus(snap.coverage_status),
                        discovery_warnings=[
                            DiscoveryWarning.model_validate(w) for w in snap.discovery_warnings
                        ],
                        metadata=snap.metadata_json,
                        artifact_count=art_counts.get(snap.id, 0),
                        edge_count=edge_counts.get(snap.id, 0),
                        created_at=snap.created_at,
                    )
                )
            return records

    def get_snapshot(self, snapshot_id: str) -> SnapshotDetail:
        """Load complete immutable snapshot details including artifacts and edges."""
        with self.session_scope() as session:
            row = session.execute(
                select(SnapshotRow, ProjectRow, RepositoryRow)
                .join(ProjectRow, SnapshotRow.project_id == ProjectRow.id)
                .join(RepositoryRow, SnapshotRow.repository_id == RepositoryRow.id)
                .where(SnapshotRow.id == snapshot_id)
            ).first()
            if row is None:
                raise RegistryError(f"Unknown snapshot_id: '{snapshot_id}'")
            snap, proj, repo = row

            ver_rows = session.execute(
                select(ArtifactVersionRow, ArtifactRow)
                .join(ArtifactRow, ArtifactVersionRow.artifact_id == ArtifactRow.id)
                .where(ArtifactVersionRow.snapshot_id == snap.id)
                .order_by(ArtifactRow.artifact_key.asc())
            ).all()
            key_by_version_id: dict[str, str] = {}
            artifacts: list[StoredArtifactVersion] = []
            for ver, art in ver_rows:
                key_by_version_id[ver.id] = art.artifact_key
                artifacts.append(
                    StoredArtifactVersion(
                        version_id=ver.id,
                        artifact_id=art.id,
                        snapshot_id=snap.id,
                        artifact_key=art.artifact_key,
                        artifact_type=ArtifactType(art.artifact_type),
                        display_name=art.display_name,
                        version_label=ver.version_label,
                        content_hash=ver.content_hash,
                        source_path=ver.source_path,
                        source_line_start=ver.source_line_start,
                        source_line_end=ver.source_line_end,
                        provenance=Provenance(ver.provenance),
                        certainty=Certainty(ver.certainty),
                        coverage_status=CoverageStatus(ver.coverage_status),
                        discovery_warnings=[
                            DiscoveryWarning.model_validate(w) for w in ver.discovery_warnings
                        ],
                        evidence=ver.evidence,
                        structured_payload=ver.structured_payload,
                    )
                )

            edge_rows = session.scalars(
                select(DependencyEdgeRow).where(DependencyEdgeRow.snapshot_id == snap.id)
            ).all()
            edges: list[StoredDependencyEdge] = []
            for edge in edge_rows:
                src_key = key_by_version_id.get(edge.source_artifact_version_id)
                tgt_key = key_by_version_id.get(edge.target_artifact_version_id)
                if src_key is None or tgt_key is None:
                    continue
                edges.append(
                    StoredDependencyEdge(
                        edge_id=edge.id,
                        snapshot_id=snap.id,
                        source_version_id=edge.source_artifact_version_id,
                        source_key=src_key,
                        relationship_type=RelationshipType(edge.relationship_type),
                        target_version_id=edge.target_artifact_version_id,
                        target_key=tgt_key,
                        provenance=Provenance(edge.provenance),
                        certainty=Certainty(edge.certainty),
                        evidence=edge.evidence,
                    )
                )

            record = SnapshotRecord(
                snapshot_id=snap.id,
                project_slug=proj.slug,
                repository_name=repo.name,
                commit_sha=snap.commit_sha,
                ref_name=snap.ref_name,
                environment=snap.environment,
                coverage_status=CoverageStatus(snap.coverage_status),
                discovery_warnings=[
                    DiscoveryWarning.model_validate(w) for w in snap.discovery_warnings
                ],
                metadata=snap.metadata_json,
                artifact_count=len(artifacts),
                edge_count=len(edges),
                created_at=snap.created_at,
            )
            return SnapshotDetail(snapshot=record, artifacts=artifacts, edges=edges)

    def save_impact_report(self, report: ImpactReportRecord) -> ImpactReportRecord:
        """Persist a redacted impact analysis report against two snapshots."""
        redacted_payload = redact_sensitive_mapping(report.model_dump(mode="json"))
        with self.session_scope() as session:
            row = ImpactReportRow(
                id=report.report_id,
                base_snapshot_id=report.base_snapshot_id,
                candidate_snapshot_id=report.candidate_snapshot_id,
                fallback_triggered=report.fallback_triggered,
                fallback_reason=(
                    str(redact_sensitive_value(report.fallback_reason))
                    if report.fallback_reason is not None
                    else None
                ),
                report_payload=redacted_payload,
                created_at=report.created_at,
            )
            session.add(row)
        return ImpactReportRecord.model_validate(redacted_payload)

    def get_impact_report(self, report_id: str) -> ImpactReportRecord:
        """Retrieve a persisted ImpactReportRecord by ID."""
        with self.session_scope() as session:
            row = session.scalar(select(ImpactReportRow).where(ImpactReportRow.id == report_id))
            if row is None:
                raise RegistryError(f"Unknown impact report_id: '{report_id}'")
            return ImpactReportRecord.model_validate(row.report_payload)

    def list_impact_reports(self) -> list[ImpactReportRecord]:
        """List persisted impact reports ordered newest first."""
        with self.session_scope() as session:
            rows = session.scalars(
                select(ImpactReportRow).order_by(
                    ImpactReportRow.created_at.desc(), ImpactReportRow.id.desc()
                )
            ).all()
            return [ImpactReportRecord.model_validate(r.report_payload) for r in rows]

    @staticmethod
    def _redact_failure_payload(
        fail_dict: dict[str, Any], orig_tool_io: dict[str, Any]
    ) -> dict[str, Any]:
        # Preserve FailureRecordItem.redacted_tool_io dict slot with inner values scrubbed.
        redacted = redact_sensitive_mapping(fail_dict)
        redacted["redacted_tool_io"] = redact_sensitive_mapping(orig_tool_io)
        return redacted

    def save_evaluation_run(self, run: EvaluationRunRecord) -> EvaluationRunRecord:
        """Persist a redacted evaluation run and all failure records."""
        raw_payload = run.model_dump(mode="json")
        redacted_run_payload = redact_sensitive_mapping(raw_payload)
        raw_failures = redacted_run_payload.get("failures")
        if isinstance(raw_failures, list):
            for idx, fail in enumerate(run.failures):
                if idx < len(raw_failures) and isinstance(raw_failures[idx], dict):
                    raw_failures[idx]["redacted_tool_io"] = redact_sensitive_mapping(
                        fail.redacted_tool_io
                    )

        with self.session_scope() as session:
            row = EvaluationRunRow(
                id=run.run_id,
                impact_report_id=run.impact_report_id,
                candidate_snapshot_id=run.candidate_snapshot_id,
                mode=run.mode.value,
                seed=run.seed,
                total_cases=run.total_cases,
                passed_cases=run.passed_cases,
                failed_cases=run.failed_cases,
                skipped_cases=run.skipped_cases,
                duration_ms=run.duration_ms,
                gate_passed=run.gate_passed,
                run_payload=redacted_run_payload,
                created_at=run.created_at,
            )
            session.add(row)
            session.flush()
            for fail in run.failures:
                session.add(
                    FailureRecordRow(
                        id=fail.failure_id,
                        evaluation_run_id=run.run_id,
                        eval_case_id=fail.eval_case_id,
                        root_cause_category=fail.root_cause_category.value,
                        broad_category=fail.broad_category.value,
                        attribution_status=fail.attribution_status.value,
                        confidence=fail.confidence,
                        failure_payload=self._redact_failure_payload(
                            fail.model_dump(mode="json"),
                            fail.redacted_tool_io,
                        ),
                        created_at=run.created_at,
                    )
                )
        return EvaluationRunRecord.model_validate(redacted_run_payload)

    def get_evaluation_run(self, run_id: str) -> EvaluationRunRecord:
        """Retrieve a persisted EvaluationRunRecord by ID."""
        with self.session_scope() as session:
            row = session.scalar(select(EvaluationRunRow).where(EvaluationRunRow.id == run_id))
            if row is None:
                raise RegistryError(f"Unknown evaluation run_id: '{run_id}'")
            return EvaluationRunRecord.model_validate(row.run_payload)

    def list_evaluation_runs(self) -> list[EvaluationRunRecord]:
        """List persisted evaluation runs ordered newest first."""
        with self.session_scope() as session:
            rows = session.scalars(
                select(EvaluationRunRow).order_by(
                    EvaluationRunRow.created_at.desc(), EvaluationRunRow.id.desc()
                )
            ).all()
            return [EvaluationRunRecord.model_validate(r.run_payload) for r in rows]
