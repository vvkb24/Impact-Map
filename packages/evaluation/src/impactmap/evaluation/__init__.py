"""Selective pytest planner, runner, benchmark harness, and deterministic failure attribution."""

from __future__ import annotations

from impactmap.evaluation.attribution import FailureAttributor
from impactmap.evaluation.benchmark import (
    GoldenCaseSpec,
    MutationEvaluationOutcome,
    MutationScenarioSpec,
    SplitMetricsSummary,
    evaluate_mutation_scenarios,
)
from impactmap.evaluation.planner import TestExecutionPlan, build_execution_plan
from impactmap.evaluation.runner import (
    execute_evaluation_run,
    parse_junit_xml,
    run_pytest_subprocess,
    validate_pytest_targets,
)

__all__ = [
    "FailureAttributor",
    "GoldenCaseSpec",
    "MutationEvaluationOutcome",
    "MutationScenarioSpec",
    "SplitMetricsSummary",
    "TestExecutionPlan",
    "build_execution_plan",
    "evaluate_mutation_scenarios",
    "execute_evaluation_run",
    "parse_junit_xml",
    "run_pytest_subprocess",
    "validate_pytest_targets",
]
