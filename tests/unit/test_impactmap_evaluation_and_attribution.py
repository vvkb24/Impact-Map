from __future__ import annotations

import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from impactmap.core.enums import (
    ArtifactType,
    AttributionStatus,
    BroadCategory,
    CaseOutcome,
    Certainty,
    ChangeKind,
    CompatibilityClass,
    CoverageStatus,
    EvaluationMode,
    Provenance,
    RootCauseCategory,
)
from impactmap.core.errors import RegistryError
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    CaseExecutionRecord,
    ChangeEventRecord,
    DiscoveredArtifact,
    EvalSelectionItem,
    EvaluationRunRecord,
    FailureRecordItem,
    ImpactReportRecord,
)
from impactmap.core.security import canonical_sha256
from impactmap.core.storage import RegistryRepository
from impactmap.evaluation.attribution import FailureAttributor
from impactmap.evaluation.planner import build_execution_plan

pytestmark = pytest.mark.unit


def _sqlite_url(tmp_path: Path, name: str = "eval_reg.sqlite3") -> str:
    return f"sqlite:///{(tmp_path / name).as_posix()}"


def _make_report(
    *,
    changes: list[ChangeEventRecord] | None = None,
    affected_workflows: list[str] | None = None,
    selected_eval_cases: list[EvalSelectionItem] | None = None,
    fallback_triggered: bool = False,
    fallback_reason: str | None = None,
) -> ImpactReportRecord:
    return ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=str(uuid.uuid4()),
        candidate_snapshot_id=str(uuid.uuid4()),
        changes=changes or [],
        affected_workflows=affected_workflows or [],
        selected_eval_cases=selected_eval_cases or [],
        fallback_triggered=fallback_triggered,
        fallback_reason=fallback_reason,
        created_at=datetime.now(tz=UTC),
    )


def _sample_change(
    artifact_key: str = "mcp_tool:incident_mcp/create_incident",
    artifact_type: ArtifactType = ArtifactType.MCP_TOOL,
    compatibility_class: CompatibilityClass = CompatibilityClass.BREAKING,
) -> ChangeEventRecord:
    return ChangeEventRecord(
        artifact_key=artifact_key,
        artifact_type=artifact_type,
        change_kind=ChangeKind.MODIFIED,
        compatibility_class=compatibility_class,
        summary="Sample change",
    )


def test_build_execution_plan_modes_fallback_and_deduplication() -> None:
    sel_b = EvalSelectionItem(
        eval_case_id="GC-02",
        pytest_nodeid="tests/test_b.py::test_second",
        covering_artifact_key="workflow:b",
        reason="Covers b",
    )
    sel_a = EvalSelectionItem(
        eval_case_id="GC-01",
        pytest_nodeid="tests/test_a.py::test_first",
        covering_artifact_key="workflow:a",
        reason="Covers a",
    )
    sel_b_dup = EvalSelectionItem(
        eval_case_id="GC-03",
        pytest_nodeid="tests/test_b.py::test_second",
        covering_artifact_key="workflow:a",
        reason="Duplicate nodeid",
    )

    # 1. No changes and no affected workflows -> empty targets in AFFECTED mode
    empty_report = _make_report()
    empty_plan = build_execution_plan(empty_report)
    assert empty_plan.mode == EvaluationMode.AFFECTED
    assert empty_plan.target_nodeids == []
    assert empty_plan.eval_case_by_nodeid == {}

    # 2. AFFECTED sorted deduplicated nodeids
    affected_report = _make_report(
        changes=[_sample_change()],
        affected_workflows=["workflow:a", "workflow:b"],
        selected_eval_cases=[sel_b, sel_a, sel_b_dup],
    )
    affected_plan = build_execution_plan(affected_report)
    assert affected_plan.mode == EvaluationMode.AFFECTED
    assert affected_plan.target_nodeids == [
        "tests/test_a.py::test_first",
        "tests/test_b.py::test_second",
    ]
    assert affected_plan.eval_case_by_nodeid == {
        "tests/test_b.py::test_second": "GC-02",
        "tests/test_a.py::test_first": "GC-01",
    }

    # 3. fallback_triggered overrides selected_eval_cases
    fallback_report = _make_report(
        changes=[_sample_change()],
        affected_workflows=["workflow:a"],
        selected_eval_cases=[sel_a],
        fallback_triggered=True,
        fallback_reason="Unmapped pyproject.toml changed",
    )
    fallback_plan = build_execution_plan(fallback_report, fallback_dir="custom_tests")
    assert fallback_plan.mode == EvaluationMode.FULL_SUITE_FALLBACK
    assert fallback_plan.target_nodeids == ["custom_tests"]
    assert fallback_plan.reason == "Unmapped pyproject.toml changed"

    # 4. force_full overrides everything (including fallback_triggered and selected cases)
    forced_plan = build_execution_plan(
        fallback_report,
        force_full=True,
        fallback_dir="all_tests",
    )
    assert forced_plan.mode == EvaluationMode.FULL_SUITE
    assert forced_plan.target_nodeids == ["all_tests"]

    # 5. Changed artifact without any matching eval cases -> conservative FULL_SUITE_FALLBACK
    unmatched_report = _make_report(
        changes=[_sample_change()],
        affected_workflows=["workflow:a"],
        selected_eval_cases=[],
    )
    unmatched_plan = build_execution_plan(unmatched_report, fallback_dir="tests")
    assert unmatched_plan.mode == EvaluationMode.FULL_SUITE_FALLBACK
    assert unmatched_plan.target_nodeids == ["tests"]


@pytest.mark.parametrize(
    ("error_summary", "exception_type", "report", "expected_root", "expected_broad"),
    [
        (
            "WorkflowResumeError: dynamic Command(goto=...) routing transition mismatch",
            "WorkflowResumeError",
            None,
            RootCauseCategory.AGENT_LOGIC_FAILURE,
            BroadCategory.AGENT,
        ),
        (
            "ToolError: Invalid create_incident payload: missing required property channel",
            "ValidationError",
            None,
            RootCauseCategory.MCP_CONTRACT_FAILURE,
            BroadCategory.TOOL,
        ),
        (
            "MCPClientError: Read tool 'get_service' failed after 3 attempts due to ConnectError",
            "MCPClientError",
            None,
            RootCauseCategory.TOOL_RUNTIME_FAILURE,
            BroadCategory.TOOL,
        ),
        (
            "AuthorizationError: Policy denied destructive update_incident (403 Forbidden)",
            "AuthorizationError",
            None,
            RootCauseCategory.AUTHORIZATION_FAILURE,
            BroadCategory.TOOL,
        ),
        (
            "AssertionError: expected runbook rb-payment-api-001 missing from retrieved_runbooks",
            "AssertionError",
            None,
            RootCauseCategory.RETRIEVAL_FAILURE,
            BroadCategory.DATA,
        ),
        (
            "AssertionError: KNOWLEDGE_CONFLICT ownership mismatch between ontology and runbook",
            "AssertionError",
            None,
            RootCauseCategory.KNOWLEDGE_CONFLICT,
            BroadCategory.DATA,
        ),
        (
            "OntologyValidationError: SHACL validation failed for ServiceShape",
            "OntologyValidationError",
            None,
            RootCauseCategory.ONTOLOGY_FAILURE,
            BroadCategory.DATA,
        ),
        (
            "AssertionError: structured output mismatch after system prompt edit",
            "AssertionError",
            _make_report(
                changes=[
                    _sample_change(
                        artifact_key="prompt:triage_system_prompt",
                        artifact_type=ArtifactType.PROMPT,
                        compatibility_class=CompatibilityClass.CONTENT_ONLY,
                    )
                ]
            ),
            RootCauseCategory.PROMPT_REGRESSION,
            BroadCategory.AGENT,
        ),
        (
            "GoldenFixtureError: corrupt golden fixture expected_final_status field",
            "GoldenFixtureError",
            None,
            RootCauseCategory.DATASET_FAILURE,
            BroadCategory.DATA,
        ),
        (
            "EvaluatorError: evaluator harness failed to initialize temp plugin",
            "EvaluatorError",
            None,
            RootCauseCategory.EVALUATOR_FAILURE,
            BroadCategory.EVALUATOR,
        ),
    ],
)
def test_failure_attributor_classifies_all_deterministic_categories(
    error_summary: str,
    exception_type: str,
    report: ImpactReportRecord | None,
    expected_root: RootCauseCategory,
    expected_broad: BroadCategory,
) -> None:
    attributor = FailureAttributor()
    case = CaseExecutionRecord(
        eval_case_id="GC-01",
        pytest_nodeid="tests/test_wf.py::test_case",
        outcome=CaseOutcome.FAILED,
        duration_ms=12.5,
        redacted_error_summary=error_summary,
        signal_payload={"exception_type": exception_type},
    )
    failure = attributor.attribute_case_failure(case, report=report)
    assert failure.root_cause_category == expected_root
    assert failure.broad_category == expected_broad
    assert failure.attribution_status == AttributionStatus.DETERMINISTIC
    assert failure.confidence > 0.0
    assert len(failure.contributing_causes) >= 1
    assert failure.contributing_causes[0].root_cause_category == expected_root
    assert failure.contributing_causes[0].broad_category == expected_broad


def test_failure_attributor_undetermined_and_breaking_mcp_fallback() -> None:
    attributor = FailureAttributor()

    # Ambiguous failure with no matching patterns and no single breaking MCP change
    ambiguous_case = CaseExecutionRecord(
        eval_case_id="GC-99",
        pytest_nodeid="tests/test_misc.py::test_ambiguous",
        outcome=CaseOutcome.FAILED,
        duration_ms=4.0,
        redacted_error_summary="ValueError: 42 != 99",
        signal_payload={"exception_type": "ValueError"},
    )
    undetermined = attributor.attribute_case_failure(ambiguous_case, report=None)
    assert undetermined.root_cause_category == RootCauseCategory.UNDETERMINED
    assert undetermined.broad_category == BroadCategory.UNDETERMINED
    assert undetermined.attribution_status == AttributionStatus.UNDETERMINED
    assert undetermined.confidence == 0.0
    assert undetermined.contributing_causes == []

    # Single BREAKING MCP tool change + generic assertion failure -> MCP_CONTRACT_FAILURE (0.75)
    breaking_mcp_report = _make_report(
        changes=[
            _sample_change(
                artifact_key="mcp_tool:incident_mcp/create_incident",
                artifact_type=ArtifactType.MCP_TOOL,
                compatibility_class=CompatibilityClass.BREAKING,
            )
        ],
        affected_workflows=["workflow:incident_triage"],
    )
    generic_assert_case = CaseExecutionRecord(
        eval_case_id="GC-01",
        pytest_nodeid="tests/test_wf.py::test_create",
        outcome=CaseOutcome.FAILED,
        duration_ms=5.0,
        redacted_error_summary="AssertionError: expected status 200",
        signal_payload={"exception_type": "AssertionError"},
    )
    correlated = attributor.attribute_case_failure(generic_assert_case, report=breaking_mcp_report)
    assert correlated.root_cause_category == RootCauseCategory.MCP_CONTRACT_FAILURE
    assert correlated.broad_category == BroadCategory.TOOL
    assert correlated.attribution_status == AttributionStatus.DETERMINISTIC
    assert correlated.confidence == 0.75
    assert correlated.workflow_artifact_key == "workflow:incident_triage"
    assert correlated.related_artifact_key == "mcp_tool:incident_mcp/create_incident"


def test_failure_attributor_redacts_secrets_in_failure_record_item() -> None:
    attributor = FailureAttributor()
    secret_tok = "eyJhbGciOiJIUzI1NiJ9.supersecret"
    secret_dsn = "postgresql://svc_user:hunter2pass@db.internal:5432/acme"
    case = CaseExecutionRecord(
        eval_case_id="GC-03",
        pytest_nodeid="tests/test_wf.py::test_secret",
        outcome=CaseOutcome.ERROR,
        duration_ms=8.0,
        redacted_error_summary=(
            f"MCPClientError: connect failed Bearer {secret_tok} at {secret_dsn}"
        ),
        signal_payload={
            "exception_type": "MCPClientError",
            "expected_behavior": {"api_key": "raw-api-key-val", "status": "ok"},
            "actual_behavior": {"dsn": secret_dsn},
            "tool_io": {"authorization": f"Bearer {secret_tok}", "tool": "get_service"},
        },
    )
    failure = attributor.attribute_case_failure(case)
    assert isinstance(failure, FailureRecordItem)
    serialized = failure.model_dump_json()
    assert secret_tok not in serialized
    assert "hunter2pass" not in serialized
    assert "raw-api-key-val" not in serialized
    assert failure.expected_behavior["api_key"] == "[REDACTED]"
    assert failure.redacted_tool_io == {"summary": "[REDACTED]"}
    assert "Bearer [REDACTED]" in str(failure.evidence["error_summary"])
    assert "://[REDACTED]@" in str(failure.actual_behavior["dsn"])

    direct_item = FailureRecordItem(
        failure_id=str(uuid.uuid4()),
        eval_case_id="GC-03",
        pytest_nodeid="tests/test_wf.py::test_secret",
        root_cause_category=RootCauseCategory.TOOL_RUNTIME_FAILURE,
        broad_category=BroadCategory.TOOL,
        attribution_status=AttributionStatus.DETERMINISTIC,
        confidence=0.9,
        redacted_tool_io={"authorization": f"Bearer {secret_tok}", "tool": "get_service"},
        suggested_investigation="Inspect tool runtime",
    )
    assert direct_item.redacted_tool_io["authorization"] == "[REDACTED]"
    assert direct_item.redacted_tool_io["tool"] == "get_service"
    assert secret_tok not in direct_item.model_dump_json()


def test_registry_repository_evaluation_run_and_impact_report_roundtrip(tmp_path: Path) -> None:
    repo = RegistryRepository(_sqlite_url(tmp_path))
    snap = repo.create_snapshot(
        project_slug="step3-unit",
        project_name="Step 3 Unit",
        repository_name="repo",
        root_path_or_url=str(tmp_path),
        discovery=ArtifactDiscoveryResult(
            artifacts=[
                DiscoveredArtifact(
                    artifact_key="workflow:wf_a",
                    artifact_type=ArtifactType.WORKFLOW,
                    display_name="wf_a",
                    content_hash=canonical_sha256({"wf": "a"}),
                    source_path="agents/wf_a.py",
                    provenance=Provenance.DISCOVERED,
                    certainty=Certainty.CERTAIN,
                    coverage_status=CoverageStatus.COMPLETE,
                )
            ]
        ),
        ref_name="cand",
    )

    rep1 = ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=snap.snapshot_id,
        candidate_snapshot_id=snap.snapshot_id,
        created_at=datetime(2026, 12, 4, 1, 0, 0, tzinfo=UTC),
    )
    rep2 = ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=snap.snapshot_id,
        candidate_snapshot_id=snap.snapshot_id,
        created_at=datetime(2026, 12, 4, 2, 0, 0, tzinfo=UTC),
    )
    repo.save_impact_report(rep1)
    repo.save_impact_report(rep2)

    listed_reports = repo.list_impact_reports()
    assert [r.report_id for r in listed_reports] == [rep2.report_id, rep1.report_id]

    failure_item = FailureRecordItem(
        failure_id=str(uuid.uuid4()),
        eval_case_id="GC-01",
        pytest_nodeid="tests/test_wf_a.py::test_one",
        root_cause_category=RootCauseCategory.MCP_CONTRACT_FAILURE,
        broad_category=BroadCategory.TOOL,
        attribution_status=AttributionStatus.DETERMINISTIC,
        confidence=0.92,
        suggested_investigation="Compare MCP schema",
    )
    run1_payload: dict[str, Any] = {
        "run_id": str(uuid.uuid4()),
        "impact_report_id": rep1.report_id,
        "base_snapshot_id": snap.snapshot_id,
        "candidate_snapshot_id": snap.snapshot_id,
        "mode": EvaluationMode.AFFECTED,
        "seed": 42,
        "total_cases": 1,
        "passed_cases": 0,
        "failed_cases": 1,
        "skipped_cases": 0,
        "full_suite_total_cases": 2,
        "test_reduction_ratio": 0.5,
        "duration_ms": 15.0,
        "gate_passed": False,
        "gate_reasons": ["1 evaluation case(s) failed or errored"],
        "cases": [
            CaseExecutionRecord(
                eval_case_id="GC-01",
                pytest_nodeid="tests/test_wf_a.py::test_one",
                outcome=CaseOutcome.FAILED,
                duration_ms=15.0,
                redacted_error_summary="Invalid create_incident payload",
            )
        ],
        "failures": [failure_item],
        "created_at": datetime(2026, 12, 4, 1, 5, 0, tzinfo=UTC),
    }
    run1 = EvaluationRunRecord.model_validate(run1_payload)
    run2 = EvaluationRunRecord(
        run_id=str(uuid.uuid4()),
        impact_report_id=rep2.report_id,
        base_snapshot_id=snap.snapshot_id,
        candidate_snapshot_id=snap.snapshot_id,
        mode=EvaluationMode.FULL_SUITE,
        seed=42,
        total_cases=2,
        passed_cases=2,
        failed_cases=0,
        skipped_cases=0,
        full_suite_total_cases=2,
        test_reduction_ratio=0.0,
        duration_ms=20.0,
        gate_passed=True,
        created_at=datetime(2026, 12, 4, 2, 5, 0, tzinfo=UTC),
    )

    repo.save_evaluation_run(run1)
    repo.save_evaluation_run(run2)

    loaded1 = repo.get_evaluation_run(run1.run_id)
    assert loaded1.run_id == run1.run_id
    assert loaded1.gate_passed is False
    assert len(loaded1.failures) == 1
    assert loaded1.failures[0].root_cause_category == RootCauseCategory.MCP_CONTRACT_FAILURE

    listed_runs = repo.list_evaluation_runs()
    assert [r.run_id for r in listed_runs] == [run2.run_id, run1.run_id]

    with pytest.raises(RegistryError):
        repo.get_evaluation_run("00000000-0000-0000-0000-000000000000")


def test_attribution_fallback_safety_primary_msg_scoping_and_priority() -> None:
    attributor = FailureAttributor()

    # 1. Fallback report must not infer unrelated single workflow/artifact onto unselected case
    fallback_report = _make_report(
        changes=[_sample_change()],
        affected_workflows=["workflow:triage"],
        selected_eval_cases=[
            EvalSelectionItem(
                eval_case_id="GC-01",
                pytest_nodeid="tests/test_wf.py::test_selected",
                covering_artifact_key="workflow:triage",
                reason="Selected",
            )
        ],
        fallback_triggered=True,
        fallback_reason="Config changed",
    )
    unrelated_case = CaseExecutionRecord(
        eval_case_id="GC-99",
        pytest_nodeid="tests/test_other.py::test_unrelated",
        outcome=CaseOutcome.FAILED,
        duration_ms=10.0,
        redacted_error_summary=(
            "AssertionError: generic mismatch\nin file tests/routing/timeout_retriever.py"
        ),
        signal_payload={"exception_type": "AssertionError"},
    )
    attr_unrelated = attributor.attribute_case_failure(unrelated_case, report=fallback_report)
    assert attr_unrelated.workflow_artifact_key is None
    assert attr_unrelated.related_artifact_key is None
    assert attr_unrelated.root_cause_category == RootCauseCategory.UNDETERMINED

    # 2. Multiple signals are sorted deterministically by (-confidence, category)
    multi_case = CaseExecutionRecord(
        eval_case_id="GC-02",
        pytest_nodeid="tests/test_wf.py::test_multi",
        outcome=CaseOutcome.FAILED,
        duration_ms=12.0,
        redacted_error_summary="SHACL validation failed alongside RETRIEVAL_FAILURE",
        signal_payload={"exception_type": "OntologyValidationError"},
    )
    attr_multi = attributor.attribute_case_failure(multi_case, report=fallback_report)
    assert attr_multi.root_cause_category == RootCauseCategory.ONTOLOGY_FAILURE
    assert attr_multi.confidence == pytest.approx(0.95)
    assert [c.root_cause_category for c in attr_multi.contributing_causes] == [
        RootCauseCategory.ONTOLOGY_FAILURE,
        RootCauseCategory.RETRIEVAL_FAILURE,
    ]
