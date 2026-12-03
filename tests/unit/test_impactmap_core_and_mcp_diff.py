from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from impactmap.analysis.mcp_diff import classify_mcp_schema_change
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
from impactmap.core.errors import RegistryError
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    ChangeEventRecord,
    DiscoveredArtifact,
    DiscoveredEdge,
    DiscoveryWarning,
    EvalSelectionItem,
    ImpactedArtifactItem,
    ImpactReportRecord,
)
from impactmap.core.security import ImpactMapSettings, canonical_sha256
from impactmap.core.storage import RegistryRepository
from pydantic import ValidationError

pytestmark = pytest.mark.unit


def _sqlite_url(tmp_path: Path, name: str = "registry.sqlite3") -> str:
    return f"sqlite:///{(tmp_path / name).as_posix()}"


def _base_mcp_payload() -> dict[str, Any]:
    return {
        "description": "Create an operational incident.",
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
        "input_schema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["service_id", "severity"],
            "properties": {
                "service_id": {
                    "type": "string",
                    "minLength": 2,
                    "maxLength": 64,
                    "pattern": "^[a-z0-9-]+$",
                },
                "severity": {
                    "type": "string",
                    "enum": ["SEV1", "SEV2", "SEV3"],
                },
                "retry_count": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 10,
                },
            },
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string"},
                "status": {"type": "string"},
            },
        },
    }


def test_registry_repository_immutable_snapshots_and_redaction(tmp_path: Path) -> None:
    repo = RegistryRepository(_sqlite_url(tmp_path))

    wf_hash_v1 = canonical_sha256({"wf": "v1"})
    tool_hash_v1 = canonical_sha256({"tool": "v1"})
    discovery_v1 = ArtifactDiscoveryResult(
        artifacts=[
            DiscoveredArtifact(
                artifact_key="workflow:triage",
                artifact_type=ArtifactType.WORKFLOW,
                display_name="triage",
                content_hash=wf_hash_v1,
                source_path="agents/triage.py",
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                coverage_status=CoverageStatus.COMPLETE,
                structured_payload={
                    "api_key": "raw-api-key-123",
                    "dsn": "postgresql://admin:secretpass@db.internal:5432/ops",
                    "safe_flag": True,
                },
                evidence={"authorization": "Bearer secret-header-token"},
            ),
            DiscoveredArtifact(
                artifact_key="mcp_tool:incident/create_incident",
                artifact_type=ArtifactType.MCP_TOOL,
                display_name="create_incident",
                content_hash=tool_hash_v1,
                source_path="schemas/incident.json",
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                coverage_status=CoverageStatus.COMPLETE,
            ),
        ],
        edges=[
            DiscoveredEdge(
                source_key="workflow:triage",
                relationship_type=RelationshipType.CALLS,
                target_key="mcp_tool:incident/create_incident",
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                evidence={"prompt": "secret prompt text", "line": 42},
            )
        ],
        warnings=[
            DiscoveryWarning(
                code="WARN_SECRET_TEST",
                message="Auth failed with Bearer raw-warning-bearer-token",
                source_path="agents/triage.py",
            )
        ],
    )

    snap1 = repo.create_snapshot(
        project_slug="acmecloud",
        project_name="AcmeCloud",
        repository_name="acmecloud-ops",
        root_path_or_url=str(tmp_path),
        discovery=discovery_v1,
        commit_sha="1111111",
        ref_name="base",
        metadata={"db_password": "meta-secret-password", "env": "ci"},
    )
    assert snap1.artifact_count == 2
    assert snap1.edge_count == 1
    assert snap1.coverage_status == CoverageStatus.PARTIAL
    assert snap1.metadata["db_password"] == "[REDACTED]"
    assert snap1.metadata["env"] == "ci"
    assert "raw-warning-bearer-token" not in snap1.discovery_warnings[0].message
    assert "Bearer [REDACTED]" in snap1.discovery_warnings[0].message

    wf_hash_v2 = canonical_sha256({"wf": "v2"})
    discovery_v2 = ArtifactDiscoveryResult(
        artifacts=[
            DiscoveredArtifact(
                artifact_key="workflow:triage",
                artifact_type=ArtifactType.WORKFLOW,
                display_name="triage",
                content_hash=wf_hash_v2,
                source_path="agents/triage.py",
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
                coverage_status=CoverageStatus.COMPLETE,
            )
        ],
    )
    snap2 = repo.create_snapshot(
        project_slug="acmecloud",
        project_name="AcmeCloud",
        repository_name="acmecloud-ops",
        root_path_or_url=str(tmp_path),
        discovery=discovery_v2,
        commit_sha="2222222",
        ref_name="cand",
    )

    listed = repo.list_snapshots(project_slug="acmecloud")
    assert len(listed) == 2
    assert {s.snapshot_id for s in listed} == {snap1.snapshot_id, snap2.snapshot_id}
    assert repo.list_snapshots(project_slug="nonexistent") == []

    detail1 = repo.get_snapshot(snap1.snapshot_id)
    assert len(detail1.artifacts) == 2
    wf1 = next(a for a in detail1.artifacts if a.artifact_key == "workflow:triage")
    assert wf1.content_hash == wf_hash_v1
    assert wf1.structured_payload["api_key"] == "[REDACTED]"
    assert wf1.structured_payload["dsn"] == "postgresql://[REDACTED]@db.internal:5432/ops"
    assert wf1.structured_payload["safe_flag"] is True
    assert wf1.evidence["authorization"] == "[REDACTED]"
    assert detail1.edges[0].evidence["prompt"] == "[REDACTED]"
    assert detail1.edges[0].evidence["line"] == 42

    detail2 = repo.get_snapshot(snap2.snapshot_id)
    assert len(detail2.artifacts) == 1
    assert detail2.artifacts[0].content_hash == wf_hash_v2

    with pytest.raises(RegistryError):
        repo.get_snapshot("00000000-0000-0000-0000-000000000000")

    report = ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=snap1.snapshot_id,
        candidate_snapshot_id=snap2.snapshot_id,
        changes=[
            ChangeEventRecord(
                artifact_key="workflow:triage",
                artifact_type=ArtifactType.WORKFLOW,
                change_kind=ChangeKind.MODIFIED,
                compatibility_class=CompatibilityClass.STRUCTURAL,
                summary="Modified workflow",
                diff_details={"token": "raw-diff-token"},
            )
        ],
        impacted_items=[
            ImpactedArtifactItem(
                artifact_key="workflow:triage",
                artifact_type=ArtifactType.WORKFLOW,
                display_name="triage",
                depth=ImpactDepth.DIRECT,
                hop_distance=0,
                dependency_path=["workflow:triage"],
                provenance_chain=[Provenance.DISCOVERED],
                coverage_status=CoverageStatus.COMPLETE,
            )
        ],
        affected_workflows=["workflow:triage"],
        direct_workflows=["workflow:triage"],
        selected_eval_cases=[
            EvalSelectionItem(
                eval_case_id="eval_triage",
                pytest_nodeid="tests/test_triage.py::test_ok",
                covering_artifact_key="workflow:triage",
                reason="Direct coverage",
            )
        ],
        created_at=datetime.now(tz=UTC),
    )
    repo.save_impact_report(report)
    loaded_report = repo.get_impact_report(report.report_id)
    assert loaded_report.report_id == report.report_id
    assert loaded_report.changes[0].diff_details["token"] == "[REDACTED]"

    with pytest.raises(RegistryError):
        repo.get_impact_report("00000000-0000-0000-0000-000000000000")


def test_impactmap_settings_enforces_fail_closed_guards(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for var in (
        "IMPACTMAP_ENV",
        "IMPACTMAP_DATABASE_URL",
        "IMPACTMAP_API_AUTH_TOKEN",
        "IMPACTMAP_API_HOST",
        "IMPACTMAP_REDACT_PAYLOADS",
    ):
        monkeypatch.delenv(var, raising=False)

    local_cfg = ImpactMapSettings()
    assert local_cfg.env == "local"
    assert local_cfg.redact_payloads is True
    assert local_cfg.api_host == "127.0.0.1"

    local_no_redact = ImpactMapSettings(env="local", redact_payloads=False)
    assert local_no_redact.redact_payloads is False

    with pytest.raises(ValidationError):
        ImpactMapSettings(env="local", api_host="0.0.0.0", api_auth_token=None)

    with pytest.raises(ValidationError):
        ImpactMapSettings(env="local", api_host="0.0.0.0", api_auth_token="local-dev-token")

    with pytest.raises(ValidationError):
        ImpactMapSettings(
            env="production",
            redact_payloads=False,
            api_auth_token="prod-valid-api-token-123",
            database_url="postgresql://impactmap:strongpass@db:5432/impactmap",
        )

    for bad_token in (None, "", "short", "replace-with-token", "local-dev-api-token"):
        with pytest.raises(ValidationError):
            ImpactMapSettings(
                env="production",
                redact_payloads=True,
                api_auth_token=bad_token,
                database_url="postgresql://impactmap:strongpass@db:5432/impactmap",
            )

    for bad_db_url in (
        "postgresql://impactmap:replace_password@db:5432/impactmap",
        "postgresql://impactmap:replace-password@db:5432/impactmap",
        "postgresql://impactmap:local-dev-password@db:5432/impactmap",
    ):
        with pytest.raises(ValidationError):
            ImpactMapSettings(
                env="production",
                redact_payloads=True,
                api_auth_token="prod-valid-api-token-123",
                database_url=bad_db_url,
            )

    prod_cfg = ImpactMapSettings(
        env="production",
        redact_payloads=True,
        api_host="0.0.0.0",
        api_auth_token="prod-valid-api-token-123",
        database_url="postgresql://impactmap:strongpass@db:5432/impactmap",
    )
    assert prod_cfg.env == "production"


def test_classify_mcp_schema_change_breaking_variants() -> None:
    base = _base_mcp_payload()

    compat_removed, _ = classify_mcp_schema_change(base, None)
    assert compat_removed == CompatibilityClass.BREAKING

    req_added = _base_mcp_payload()
    req_added["input_schema"]["properties"]["tenant_id"] = {"type": "string"}
    req_added["input_schema"]["required"].append("tenant_id")
    compat_req, _ = classify_mcp_schema_change(base, req_added)
    assert compat_req == CompatibilityClass.BREAKING

    arg_removed = _base_mcp_payload()
    del arg_removed["input_schema"]["properties"]["retry_count"]
    compat_arg_rm, _ = classify_mcp_schema_change(base, arg_removed)
    assert compat_arg_rm == CompatibilityClass.BREAKING

    base_union = _base_mcp_payload()
    base_union["input_schema"]["properties"]["retry_count"] = {"type": ["integer", "string"]}
    narrowed_union = _base_mcp_payload()
    narrowed_union["input_schema"]["properties"]["retry_count"] = {"type": "integer"}
    compat_type, _ = classify_mcp_schema_change(base_union, narrowed_union)
    assert compat_type == CompatibilityClass.BREAKING

    enum_restricted = _base_mcp_payload()
    enum_restricted["input_schema"]["properties"]["severity"]["enum"] = ["SEV1", "SEV2"]
    compat_enum, _ = classify_mcp_schema_change(base, enum_restricted)
    assert compat_enum == CompatibilityClass.BREAKING


def test_classify_mcp_schema_change_security_relevant_variants() -> None:
    base = _base_mcp_payload()

    for hint in ("readOnlyHint", "destructiveHint", "idempotentHint"):
        cand = _base_mcp_payload()
        cand["annotations"][hint] = not bool(base["annotations"][hint])
        compat, _ = classify_mcp_schema_change(base, cand)
        assert compat == CompatibilityClass.SECURITY_RELEVANT

    relaxed_additional = _base_mcp_payload()
    relaxed_additional["input_schema"]["additionalProperties"] = True
    compat_add, _ = classify_mcp_schema_change(base, relaxed_additional)
    assert compat_add == CompatibilityClass.SECURITY_RELEVANT

    snake_base = _base_mcp_payload()
    snake_base["annotations"] = {
        "read_only_hint": True,
        "destructive_hint": False,
        "idempotent_hint": True,
        "open_world_hint": False,
    }
    snake_ro = _base_mcp_payload()
    snake_ro["annotations"] = {**snake_base["annotations"], "read_only_hint": False}
    assert classify_mcp_schema_change(snake_base, snake_ro)[0] == (
        CompatibilityClass.SECURITY_RELEVANT
    )
    snake_destr = _base_mcp_payload()
    snake_destr["annotations"] = {**snake_base["annotations"], "destructive_hint": True}
    assert classify_mcp_schema_change(snake_base, snake_destr)[0] == (
        CompatibilityClass.SECURITY_RELEVANT
    )


def test_classify_mcp_schema_change_potentially_breaking_variants() -> None:
    base = _base_mcp_payload()

    tight_max_len = _base_mcp_payload()
    tight_max_len["input_schema"]["properties"]["service_id"]["maxLength"] = 32
    assert classify_mcp_schema_change(base, tight_max_len)[0] == (
        CompatibilityClass.POTENTIALLY_BREAKING
    )

    tight_min_len = _base_mcp_payload()
    tight_min_len["input_schema"]["properties"]["service_id"]["minLength"] = 6
    assert classify_mcp_schema_change(base, tight_min_len)[0] == (
        CompatibilityClass.POTENTIALLY_BREAKING
    )

    tight_min = _base_mcp_payload()
    tight_min["input_schema"]["properties"]["retry_count"]["minimum"] = 2
    assert classify_mcp_schema_change(base, tight_min)[0] == (
        CompatibilityClass.POTENTIALLY_BREAKING
    )

    tight_max = _base_mcp_payload()
    tight_max["input_schema"]["properties"]["retry_count"]["maximum"] = 5
    assert classify_mcp_schema_change(base, tight_max)[0] == (
        CompatibilityClass.POTENTIALLY_BREAKING
    )

    changed_pattern = _base_mcp_payload()
    changed_pattern["input_schema"]["properties"]["service_id"]["pattern"] = "^[a-z]+$"
    assert classify_mcp_schema_change(base, changed_pattern)[0] == (
        CompatibilityClass.POTENTIALLY_BREAKING
    )

    added_format = _base_mcp_payload()
    added_format["input_schema"]["properties"]["service_id"]["format"] = "slug"
    assert classify_mcp_schema_change(base, added_format)[0] == (
        CompatibilityClass.POTENTIALLY_BREAKING
    )

    removed_out_field = _base_mcp_payload()
    del removed_out_field["output_schema"]["properties"]["status"]
    assert classify_mcp_schema_change(base, removed_out_field)[0] == (
        CompatibilityClass.POTENTIALLY_BREAKING
    )


def test_classify_mcp_schema_change_backward_compatible_and_metadata_only() -> None:
    base = _base_mcp_payload()

    compat_added, _ = classify_mcp_schema_change(None, base)
    assert compat_added == CompatibilityClass.BACKWARD_COMPATIBLE

    opt_added = _base_mcp_payload()
    opt_added["input_schema"]["properties"]["note"] = {"type": "string"}
    assert classify_mcp_schema_change(base, opt_added)[0] == CompatibilityClass.BACKWARD_COMPATIBLE

    req_relaxed = _base_mcp_payload()
    req_relaxed["input_schema"]["required"] = ["service_id"]
    assert (
        classify_mcp_schema_change(base, req_relaxed)[0] == CompatibilityClass.BACKWARD_COMPATIBLE
    )

    enum_expanded = _base_mcp_payload()
    enum_expanded["input_schema"]["properties"]["severity"]["enum"].append("SEV4")
    assert (
        classify_mcp_schema_change(base, enum_expanded)[0] == CompatibilityClass.BACKWARD_COMPATIBLE
    )

    out_added = _base_mcp_payload()
    out_added["output_schema"]["properties"]["created_at"] = {"type": "string"}
    assert classify_mcp_schema_change(base, out_added)[0] == CompatibilityClass.BACKWARD_COMPATIBLE

    meta_only = _base_mcp_payload()
    meta_only["description"] = "Updated human-readable description only."
    meta_only["input_schema"]["properties"]["service_id"]["title"] = "Service Identifier"
    assert classify_mcp_schema_change(base, meta_only)[0] == CompatibilityClass.METADATA_ONLY
