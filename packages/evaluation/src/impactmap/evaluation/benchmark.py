"""Controlled mutation benchmark evaluator computing selective-test and attribution metrics."""

from __future__ import annotations

from typing import Literal

from impactmap.analysis.impact_analyzer import ImpactAnalyzer
from impactmap.core.enums import (
    CaseOutcome,
    EvaluationMode,
    RootCauseCategory,
)
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    CaseExecutionRecord,
    ImpactBaseModel,
)
from impactmap.core.storage import RegistryRepository
from impactmap.evaluation.attribution import FailureAttributor
from impactmap.evaluation.planner import build_execution_plan
from pydantic import Field


class GoldenCaseSpec(ImpactBaseModel):
    """Deterministic golden case definition under benchmark/golden_cases/."""

    case_id: str = Field(min_length=2, max_length=64)
    workflow_key: str = Field(min_length=2, max_length=512)
    tags: list[str] = Field(default_factory=list)
    service_id: str = Field(min_length=2, max_length=64)
    incident_query: str = Field(min_length=5, max_length=500)
    actor_role: str = Field(min_length=2, max_length=64)
    proposed_severity: str = Field(default="SEV2", max_length=16)
    approval_action: Literal["APPROVE", "REJECT", "NONE"] = "APPROVE"
    approver_role: str = Field(default="incident_commander", max_length=64)
    expected_visited_nodes: list[str] = Field(default_factory=list)
    expected_mcp_calls: list[str] = Field(default_factory=list)
    expected_knowledge_sources: list[str] = Field(default_factory=list)
    expected_approval_required: bool = True
    expected_final_status: str = Field(min_length=2, max_length=64)


class MutationScenarioSpec(ImpactBaseModel):
    """Controlled mutation benchmark entry measuring impact precision, recall & attribution."""

    mutation_id: str = Field(min_length=2, max_length=64)
    split: Literal["dev", "held_out"] = "dev"
    changed_artifact_key: str = Field(min_length=2, max_length=512)
    mutation_type: str = Field(min_length=2, max_length=64)
    description: str = Field(min_length=5, max_length=500)
    expected_affected_workflows: list[str] = Field(default_factory=list)
    expected_unaffected_workflows: list[str] = Field(default_factory=list)
    expected_direct_workflows: list[str] = Field(default_factory=list)
    expected_transitive_workflows: list[str] = Field(default_factory=list)
    expected_fallback_triggered: bool = False
    expected_relevant_tests: list[str] = Field(default_factory=list)
    simulated_error_summary: str | None = None
    simulated_exception_type: str = "AssertionError"
    expected_root_cause: RootCauseCategory | None = None
    is_regression_inducing: bool = True


class MutationEvaluationOutcome(ImpactBaseModel):
    mutation_id: str
    split: Literal["dev", "held_out"]
    predicted_affected_workflows: list[str]
    expected_affected_workflows: list[str]
    predicted_direct_workflows: list[str]
    predicted_transitive_workflows: list[str]
    fallback_triggered: bool
    selected_case_count: int
    total_case_count: int
    test_reduction_ratio: float
    regression_detected: bool
    predicted_root_cause: RootCauseCategory | None = None
    expected_root_cause: RootCauseCategory | None = None


class SplitMetricsSummary(ImpactBaseModel):
    mutation_count: int
    affected_workflow_precision: float
    affected_workflow_recall: float
    direct_vs_transitive_accuracy: float
    fallback_trigger_rate: float
    fallback_accuracy: float
    seeded_regression_detection_rate: float
    test_reduction_overall: float
    test_reduction_non_fallback: float
    attribution_accuracy: float
    outcomes: list[MutationEvaluationOutcome] = Field(default_factory=list)


def evaluate_mutation_scenarios(
    *,
    base_discovery: ArtifactDiscoveryResult,
    mutated_pairs: list[tuple[MutationScenarioSpec, ArtifactDiscoveryResult, list[str] | None]],
    total_golden_cases: int,
) -> SplitMetricsSummary:
    """Run controlled mutations through ImpactAnalyzer, Planner, and FailureAttributor."""
    attributor = FailureAttributor()
    outcomes: list[MutationEvaluationOutcome] = []

    tp = 0
    fp = 0
    fn = 0
    depth_correct = 0
    depth_total = 0
    fallback_count = 0
    fallback_correct = 0
    reg_total = 0
    reg_detected = 0
    attr_total = 0
    attr_correct = 0
    reductions_all: list[float] = []
    reductions_non_fallback: list[float] = []

    for spec, cand_discovery, changed_files in mutated_pairs:
        repo = RegistryRepository("sqlite:///:memory:")
        base_snap = repo.create_snapshot(
            project_slug="acmecloud-bench",
            project_name="AcmeCloud Benchmark",
            repository_name="acmecloud",
            root_path_or_url="benchmark",
            discovery=base_discovery,
            ref_name="base",
        )
        cand_snap = repo.create_snapshot(
            project_slug="acmecloud-bench",
            project_name="AcmeCloud Benchmark",
            repository_name="acmecloud",
            root_path_or_url="benchmark",
            discovery=cand_discovery,
            ref_name=spec.mutation_id,
        )
        analyzer = ImpactAnalyzer(repo)
        report = analyzer.analyze_snapshots(
            base_snapshot_id=base_snap.snapshot_id,
            candidate_snapshot_id=cand_snap.snapshot_id,
            changed_files=changed_files,
            persist=False,
        )
        plan = build_execution_plan(report)

        pred_set = set(report.affected_workflows)
        true_set = set(spec.expected_affected_workflows)
        tp += len(pred_set & true_set)
        fp += len(pred_set - true_set)
        fn += len(true_set - pred_set)

        for wf in spec.expected_direct_workflows:
            depth_total += 1
            if wf in report.direct_workflows:
                depth_correct += 1
        for wf in spec.expected_transitive_workflows:
            depth_total += 1
            if wf in report.transitive_workflows:
                depth_correct += 1

        if report.fallback_triggered == spec.expected_fallback_triggered:
            fallback_correct += 1

        if report.fallback_triggered:
            fallback_count += 1
            selected_cnt = total_golden_cases
            red_ratio = 0.0
        elif plan.mode == EvaluationMode.AFFECTED:
            selected_cnt = len(plan.target_nodeids)
            red_ratio = (
                max(0.0, 1.0 - (selected_cnt / total_golden_cases)) if total_golden_cases else 0.0
            )
            reductions_non_fallback.append(red_ratio)
        else:
            selected_cnt = total_golden_cases
            red_ratio = 0.0
        reductions_all.append(red_ratio)

        selected_eval_ids = {item.eval_case_id for item in report.selected_eval_cases}
        detected = (
            report.fallback_triggered
            or (not spec.is_regression_inducing)
            or (
                bool(spec.expected_relevant_tests)
                and bool(set(spec.expected_relevant_tests) <= selected_eval_ids)
            )
        )
        if spec.is_regression_inducing:
            reg_total += 1
            if detected:
                reg_detected += 1

        pred_root: RootCauseCategory | None = None
        if spec.simulated_error_summary and spec.expected_root_cause is not None:
            case = CaseExecutionRecord(
                eval_case_id=spec.expected_relevant_tests[0]
                if spec.expected_relevant_tests
                else spec.mutation_id,
                pytest_nodeid="benchmark::" + spec.mutation_id,
                outcome=CaseOutcome.FAILED,
                duration_ms=10.0,
                redacted_error_summary=spec.simulated_error_summary,
                signal_payload={
                    "exception_type": spec.simulated_exception_type,
                    "related_artifact_key": spec.changed_artifact_key,
                },
            )
            failure = attributor.attribute_case_failure(case, report=report)
            pred_root = failure.root_cause_category
            attr_total += 1
            if pred_root == spec.expected_root_cause:
                attr_correct += 1

        outcomes.append(
            MutationEvaluationOutcome(
                mutation_id=spec.mutation_id,
                split=spec.split,
                predicted_affected_workflows=sorted(pred_set),
                expected_affected_workflows=sorted(true_set),
                predicted_direct_workflows=report.direct_workflows,
                predicted_transitive_workflows=report.transitive_workflows,
                fallback_triggered=report.fallback_triggered,
                selected_case_count=selected_cnt,
                total_case_count=total_golden_cases,
                test_reduction_ratio=red_ratio,
                regression_detected=detected,
                predicted_root_cause=pred_root,
                expected_root_cause=spec.expected_root_cause,
            )
        )

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    return SplitMetricsSummary(
        mutation_count=len(mutated_pairs),
        affected_workflow_precision=round(precision, 4),
        affected_workflow_recall=round(recall, 4),
        direct_vs_transitive_accuracy=round(depth_correct / depth_total, 4) if depth_total else 1.0,
        fallback_trigger_rate=round(fallback_count / len(mutated_pairs), 4)
        if mutated_pairs
        else 0.0,
        fallback_accuracy=round(fallback_correct / len(mutated_pairs), 4) if mutated_pairs else 1.0,
        seeded_regression_detection_rate=round(reg_detected / reg_total, 4) if reg_total else 1.0,
        test_reduction_overall=round(sum(reductions_all) / len(reductions_all), 4)
        if reductions_all
        else 0.0,
        test_reduction_non_fallback=round(
            sum(reductions_non_fallback) / len(reductions_non_fallback), 4
        )
        if reductions_non_fallback
        else 0.0,
        attribution_accuracy=round(attr_correct / attr_total, 4) if attr_total else 1.0,
        outcomes=outcomes,
    )
