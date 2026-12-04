"""Isolated pytest execution runner with safe JUnit parsing and release gates."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

from impactmap.core.enums import CaseOutcome, EvaluationMode
from impactmap.core.errors import UntrustedScanError
from impactmap.core.models import (
    CaseExecutionRecord,
    EvaluationRunRecord,
    FailureRecordItem,
    ImpactReportRecord,
)
from impactmap.core.security import is_sensitive_key, redact_sensitive_value
from impactmap.core.storage import RegistryRepository
from impactmap.evaluation.attribution import FailureAttributor
from impactmap.evaluation.planner import TestExecutionPlan, build_execution_plan

_SAFE_TARGET_RE = re.compile(r"\A(?!-)[A-Za-z0-9_./:\\\[\]-]{1,512}\Z")
_MAX_JUNIT_XML_BYTES = 10_485_760
_SECRET_ENV_SUBSTRINGS = (
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "DATABASE_URL",
    "CHECKPOINT_DSN",
)


def validate_pytest_targets(repo_root: Path, targets: list[str]) -> list[str]:
    """Validate pytest paths/nodeids contain no leading flags, drive letters, or traversal."""
    try:
        root_resolved = repo_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise UntrustedScanError(f"Invalid repository root '{repo_root}': {exc}") from exc
    validated: list[str] = []
    for target in targets:
        if not target or not _SAFE_TARGET_RE.match(target):
            raise UntrustedScanError(f"Unsafe or invalid pytest target: {target!r}")
        file_part = target.split("::", 1)[0]
        if not file_part or ":" in file_part:
            raise UntrustedScanError(f"Unsafe or drive-qualified pytest target: {target!r}")
        p_file = Path(file_part)
        if p_file.is_absolute() or p_file.drive or ".." in p_file.parts:
            raise UntrustedScanError(f"Path traversal blocked in pytest target: {target!r}")
        try:
            candidate = (root_resolved / file_part).resolve()
        except (OSError, RuntimeError) as exc:
            raise UntrustedScanError(f"Unresolvable pytest target '{target}': {exc}") from exc
        try:
            candidate.relative_to(root_resolved)
        except ValueError as exc:
            raise UntrustedScanError(
                f"Pytest target escapes repository root '{root_resolved}': {target!r}"
            ) from exc
        validated.append(target)
    return validated


def parse_junit_xml(
    xml_path: Path,
    *,
    eval_case_by_nodeid: dict[str, str] | None = None,
) -> list[CaseExecutionRecord]:
    """Parse pytest JUnit XML output safely into redacted CaseExecutionRecord entries."""
    try:
        with xml_path.open("rb") as fh:
            raw_bytes = fh.read(_MAX_JUNIT_XML_BYTES + 1)
    except OSError as exc:
        raise UntrustedScanError(f"Failed to read JUnit XML '{xml_path}': {exc}") from exc

    if len(raw_bytes) > _MAX_JUNIT_XML_BYTES:
        raise UntrustedScanError(f"JUnit XML exceeds {_MAX_JUNIT_XML_BYTES}-byte limit: {xml_path}")

    try:
        raw = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UntrustedScanError(f"Invalid UTF-8 in JUnit XML '{xml_path}': {exc}") from exc

    raw_lower = raw.lower()
    if "<!doctype" in raw_lower or "<!entity" in raw_lower:
        raise UntrustedScanError("Unsafe DTD/ENTITY declaration found in JUnit XML output")

    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise UntrustedScanError(f"Malformed JUnit XML '{xml_path}': {exc}") from exc
    mapping = eval_case_by_nodeid or {}
    cases: list[CaseExecutionRecord] = []

    for tc in root.iter("testcase"):
        classname = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "unknown")
        file_attr = tc.attrib.get("file")
        if file_attr:
            mod_path = file_attr.replace("\\", "/")
            mod_dotted = mod_path.removesuffix(".py").replace("/", ".")
            if classname.startswith(f"{mod_dotted}."):
                cls_part = classname[len(mod_dotted) + 1 :].replace(".", "::")
                nodeid = f"{mod_path}::{cls_part}::{name}"
            else:
                nodeid = f"{mod_path}::{name}"
        elif classname:
            parts = classname.split(".")
            if len(parts) >= 2 and parts[-1][:1].isupper():
                mod_path = "/".join(parts[:-1]) + ".py"
                cls_part = parts[-1]
                nodeid = f"{mod_path}::{cls_part}::{name}"
            else:
                mod_path = "/".join(parts) + ".py"
                nodeid = f"{mod_path}::{name}"
        else:
            mod_path = ""
            nodeid = name

        eval_id = mapping.get(nodeid)
        if eval_id is None and mod_path:
            eval_id = mapping.get(f"{mod_path}::{name}") or mapping.get(mod_path)
        if eval_id is None:
            for key, mapped_id in mapping.items():
                if nodeid.startswith(f"{key}::"):
                    eval_id = mapped_id
                    break
        if eval_id is None:
            eval_id = name
        duration_ms = max(0.0, float(tc.attrib.get("time", "0.0") or "0.0") * 1000.0)

        failure_el = tc.find("failure")
        error_el = tc.find("error")
        skipped_el = tc.find("skipped")

        outcome = CaseOutcome.PASSED
        err_summary: str | None = None
        signals: dict[str, str] = {}

        if failure_el is not None:
            outcome = CaseOutcome.FAILED
            msg = str(redact_sensitive_value(failure_el.attrib.get("message", "")))
            body = str(redact_sensitive_value((failure_el.text or "").strip()))
            err_summary = f"{msg}\n{body[-1200:]}".strip()
            signals["exception_type"] = failure_el.attrib.get("type", "AssertionError")
        elif error_el is not None:
            outcome = CaseOutcome.ERROR
            msg = str(redact_sensitive_value(error_el.attrib.get("message", "")))
            body = str(redact_sensitive_value((error_el.text or "").strip()))
            err_summary = f"{msg}\n{body[-1200:]}".strip()
            signals["exception_type"] = error_el.attrib.get("type", "RuntimeError")
        elif skipped_el is not None:
            outcome = CaseOutcome.SKIPPED

        if err_summary is not None:
            err_summary = str(redact_sensitive_value(err_summary))

        cases.append(
            CaseExecutionRecord(
                eval_case_id=eval_id,
                pytest_nodeid=nodeid,
                outcome=outcome,
                duration_ms=duration_ms,
                redacted_error_summary=err_summary,
                signal_payload=signals,
            )
        )
    return cases


def run_pytest_subprocess(
    repo_root: Path,
    targets: list[str],
    *,
    eval_case_by_nodeid: dict[str, str] | None = None,
    basetemp: Path | None = None,
    seed: int = 42,
    timeout_s: float = 120.0,
) -> tuple[list[CaseExecutionRecord], float]:
    """Execute validated pytest targets in an isolated offline subprocess."""
    root_resolved = repo_root.resolve(strict=True)
    safe_targets = validate_pytest_targets(root_resolved, targets)
    if not safe_targets:
        return [], 0.0

    work_dir = basetemp.resolve() if basetemp is not None else (root_resolved / ".pytest_tmp")
    work_dir.mkdir(parents=True, exist_ok=True)
    run_tmp = work_dir / f"run-{uuid.uuid4().hex[:8]}"
    run_tmp.mkdir(parents=True, exist_ok=True)
    junit_path = work_dir / f"junit-{uuid.uuid4().hex[:8]}.xml"

    env = {
        k: v
        for k, v in os.environ.items()
        if not is_sensitive_key(k) and not any(tok in k.upper() for tok in _SECRET_ENV_SUBSTRINGS)
    }
    env["IMPACTMAP_SEED"] = str(seed)
    env["IMPACTMAP_ENV"] = "local"
    env["ACMECLOUD_ENV"] = "local"
    env["ACMECLOUD_LLM_PROVIDER"] = "deterministic_stub"
    env["ACMECLOUD_EMBEDDING_PROVIDER"] = "deterministic_stub"
    env["HF_HUB_OFFLINE"] = "1"
    env["TRANSFORMERS_OFFLINE"] = "1"

    cmd = [
        sys.executable,
        "-m",
        "pytest",
        f"--junitxml={junit_path}",
        f"--basetemp={run_tmp}",
        "-o",
        "junit_family=xunit1",
        "-q",
        "--",
        *safe_targets,
    ]
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root_resolved),
            env=env,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UntrustedScanError(f"Pytest execution failed or timed out: {exc}") from exc
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if not junit_path.exists():
        raise UntrustedScanError(
            f"Pytest did not produce JUnit XML (exit={proc.returncode}): "
            f"{redact_sensitive_value(proc.stderr.strip())}"
        )

    cases = parse_junit_xml(junit_path, eval_case_by_nodeid=eval_case_by_nodeid)
    has_error_cases = any(c.outcome == CaseOutcome.ERROR for c in cases)
    if proc.returncode not in {0, 1} and not (proc.returncode == 2 and has_error_cases):
        raise UntrustedScanError(
            f"Pytest failed with exit code {proc.returncode}: "
            f"{redact_sensitive_value((proc.stderr or proc.stdout).strip())}"
        )
    if safe_targets and not cases:
        raise UntrustedScanError(
            f"Pytest collected zero test cases for targets {safe_targets} (exit={proc.returncode})"
        )
    return cases, elapsed_ms


def execute_evaluation_run(
    *,
    repo_root: Path,
    report: ImpactReportRecord,
    repository: RegistryRepository,
    force_full: bool = False,
    fallback_dir: str = "tests",
    full_suite_total_cases: int | None = None,
    seed: int = 42,
    basetemp: Path | None = None,
    plan_override: TestExecutionPlan | None = None,
) -> EvaluationRunRecord:
    """Plan, execute pytest, attribute failures, evaluate release gates, and persist run."""
    plan = plan_override or build_execution_plan(
        report, force_full=force_full, fallback_dir=fallback_dir
    )

    if plan.target_nodeids:
        cases, duration_ms = run_pytest_subprocess(
            repo_root,
            plan.target_nodeids,
            eval_case_by_nodeid=plan.eval_case_by_nodeid,
            basetemp=basetemp,
            seed=seed,
        )
    else:
        cases, duration_ms = [], 0.0

    attributor = FailureAttributor()
    failures: list[FailureRecordItem] = []
    passed = 0
    failed = 0
    skipped = 0
    for c in cases:
        if c.outcome == CaseOutcome.PASSED:
            passed += 1
        elif c.outcome == CaseOutcome.SKIPPED:
            skipped += 1
        else:
            failed += 1
            failures.append(attributor.attribute_case_failure(c, report=report))

    total_executed = len(cases)
    effective_full = (
        full_suite_total_cases
        if full_suite_total_cases is not None and full_suite_total_cases > 0
        else (total_executed if plan.mode != EvaluationMode.AFFECTED else None)
    )
    reduction_ratio: float | None = None
    if plan.mode == EvaluationMode.FULL_SUITE_FALLBACK or plan.mode == EvaluationMode.FULL_SUITE:
        reduction_ratio = 0.0
    elif effective_full and effective_full > 0:
        reduction_ratio = max(0.0, 1.0 - (total_executed / effective_full))

    gate_reasons: list[str] = []
    if failed > 0:
        gate_reasons.append(f"{failed} evaluation case(s) failed or errored")
    if plan.mode == EvaluationMode.AFFECTED and report.fallback_triggered:
        gate_reasons.append("Invariant violation: selective execution ran despite fallback flag")
    if plan.target_nodeids and total_executed == 0:
        gate_reasons.append("Invariant violation: targeted evaluation produced zero executed cases")
    gate_passed = len(gate_reasons) == 0

    run_record = EvaluationRunRecord(
        run_id=str(uuid.uuid4()),
        impact_report_id=report.report_id,
        base_snapshot_id=report.base_snapshot_id,
        candidate_snapshot_id=report.candidate_snapshot_id,
        mode=plan.mode,
        seed=seed,
        total_cases=total_executed,
        passed_cases=passed,
        failed_cases=failed,
        skipped_cases=skipped,
        full_suite_total_cases=effective_full,
        test_reduction_ratio=reduction_ratio,
        duration_ms=duration_ms,
        gate_passed=gate_passed,
        gate_reasons=gate_reasons,
        cases=cases,
        failures=failures,
        created_at=datetime.now(tz=UTC),
    )
    return repository.save_evaluation_run(run_record)
