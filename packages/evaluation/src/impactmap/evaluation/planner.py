"""Selective pytest test-selection planner with mandatory FULL_SUITE_FALLBACK."""

from __future__ import annotations

from impactmap.core.enums import EvaluationMode
from impactmap.core.models import ImpactBaseModel, ImpactReportRecord
from pydantic import Field


class TestExecutionPlan(ImpactBaseModel):
    """Planned pytest execution targets derived from an ImpactReportRecord."""

    mode: EvaluationMode
    target_nodeids: list[str] = Field(default_factory=list)
    eval_case_by_nodeid: dict[str, str] = Field(default_factory=dict)
    reason: str


def build_execution_plan(
    report: ImpactReportRecord,
    *,
    force_full: bool = False,
    fallback_dir: str = "tests",
) -> TestExecutionPlan:
    """Resolve pytest targets conservatively from an ImpactReportRecord."""
    if force_full:
        return TestExecutionPlan(
            mode=EvaluationMode.FULL_SUITE,
            target_nodeids=[fallback_dir],
            reason="Full test suite requested explicitly (--full).",
        )

    if report.fallback_triggered:
        return TestExecutionPlan(
            mode=EvaluationMode.FULL_SUITE_FALLBACK,
            target_nodeids=[fallback_dir],
            reason=report.fallback_reason or "Mandatory conservative FULL_SUITE_FALLBACK.",
        )

    if not report.changes and not report.affected_workflows:
        return TestExecutionPlan(
            mode=EvaluationMode.AFFECTED,
            target_nodeids=[],
            reason="No changed or impacted artifacts detected between snapshots.",
        )

    seen_nodeids: dict[str, str] = {}
    for item in report.selected_eval_cases:
        if item.pytest_nodeid not in seen_nodeids:
            seen_nodeids[item.pytest_nodeid] = item.eval_case_id

    ordered_targets = sorted(seen_nodeids.keys())
    if not ordered_targets:
        return TestExecutionPlan(
            mode=EvaluationMode.FULL_SUITE_FALLBACK,
            target_nodeids=[fallback_dir],
            reason="No selective evaluation node IDs matched changed artifacts.",
        )

    return TestExecutionPlan(
        mode=EvaluationMode.AFFECTED,
        target_nodeids=ordered_targets,
        eval_case_by_nodeid=seen_nodeids,
        reason=(
            f"Selected {len(ordered_targets)} covering evaluation case(s) for "
            f"{len(report.affected_workflows)} affected workflow(s)."
        ),
    )
