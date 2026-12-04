from __future__ import annotations

import json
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
    ChangeKind,
    CompatibilityClass,
    EvaluationMode,
    RootCauseCategory,
)
from impactmap.core.errors import UntrustedScanError
from impactmap.core.models import (
    CaseExecutionRecord,
    ChangeEventRecord,
    EvalSelectionItem,
    EvaluationRunRecord,
    FailureRecordItem,
    ImpactReportRecord,
)
from impactmap.evaluation.runner import parse_junit_xml, run_pytest_subprocess
from impactmap.interfaces.reporting import (
    render_html_report,
    render_json_report,
    render_markdown_report,
)

pytestmark = pytest.mark.contract


def test_parse_junit_xml_outcomes_and_traceback_secret_redaction(tmp_path: Path) -> None:
    bearer_secret = "tok-junit-super-secret-999"
    dsn_secret = "postgresql://ops_admin:p4ssw0rdSecret@pg.internal:5432/acmecloud"

    junit_xml = f"""<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="4" failures="1" errors="1" skipped="1">
    <testcase classname="tests.test_wf_a" file="tests/test_wf_a.py" name="test_pass" time="0.015"/>
    <testcase classname="tests.test_wf_a" file="tests/test_wf_a.py" name="test_fail" time="0.042">
      <failure type="AssertionError" message="Invalid payload with Bearer {bearer_secret}">
Traceback:
  raise AssertionError("connect failed {dsn_secret}")
      </failure>
    </testcase>
    <testcase classname="tests.test_wf_b" name="test_err" time="0.008">
      <error type="MCPClientError" message="Transport failed Bearer {bearer_secret}">
Runtime failure contacting {dsn_secret}
      </error>
    </testcase>
    <testcase classname="tests.test_wf_b" file="tests/test_wf_b.py" name="test_skip" time="0.001">
      <skipped type="pytest.skip" message="Optional extra skipped"/>
    </testcase>
  </testsuite>
</testsuites>
"""
    xml_path = tmp_path / "junit.xml"
    xml_path.write_text(junit_xml, encoding="utf-8")

    node_map = {
        "tests/test_wf_a.py::test_pass": "GC-01",
        "tests/test_wf_a.py::test_fail": "GC-02",
        "tests/test_wf_b.py::test_err": "GC-03",
        "tests/test_wf_b.py::test_skip": "GC-04",
    }
    cases = parse_junit_xml(xml_path, eval_case_by_nodeid=node_map)
    assert len(cases) == 4

    by_id = {c.eval_case_id: c for c in cases}
    assert by_id["GC-01"].outcome == CaseOutcome.PASSED
    assert by_id["GC-01"].duration_ms == pytest.approx(15.0)
    assert by_id["GC-01"].redacted_error_summary is None

    assert by_id["GC-02"].outcome == CaseOutcome.FAILED
    assert by_id["GC-02"].signal_payload["exception_type"] == "AssertionError"
    fail_summary = by_id["GC-02"].redacted_error_summary or ""
    assert bearer_secret not in fail_summary
    assert "p4ssw0rdSecret" not in fail_summary
    assert "Bearer [REDACTED]" in fail_summary
    assert "://[REDACTED]@" in fail_summary

    assert by_id["GC-03"].outcome == CaseOutcome.ERROR
    assert by_id["GC-03"].pytest_nodeid == "tests/test_wf_b.py::test_err"
    assert by_id["GC-03"].signal_payload["exception_type"] == "MCPClientError"
    err_summary = by_id["GC-03"].redacted_error_summary or ""
    assert bearer_secret not in err_summary
    assert "p4ssw0rdSecret" not in err_summary
    assert "Bearer [REDACTED]" in err_summary

    assert by_id["GC-04"].outcome == CaseOutcome.SKIPPED
    assert by_id["GC-04"].redacted_error_summary is None


@pytest.mark.parametrize(
    "malicious_xml",
    [
        '<?xml version="1.0"?><!DOCTYPE foo [<!ELEMENT foo ANY>]><testsuites/>',
        '<?xml version="1.0"?><!ENTITY xxe SYSTEM "file:///etc/passwd"><testsuites/>',
    ],
)
def test_parse_junit_xml_rejects_dtd_and_entity_declarations(
    tmp_path: Path,
    malicious_xml: str,
) -> None:
    xml_path = tmp_path / "malicious_junit.xml"
    xml_path.write_text(malicious_xml, encoding="utf-8")
    with pytest.raises(UntrustedScanError):
        parse_junit_xml(xml_path)


def _sample_report_and_run(
    *, xss_payload: str = ""
) -> tuple[ImpactReportRecord, EvaluationRunRecord]:
    base_id = str(uuid.uuid4())
    cand_id = str(uuid.uuid4())
    report = ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=base_id,
        candidate_snapshot_id=cand_id,
        changes=[
            ChangeEventRecord(
                artifact_key="mcp_tool:incident_mcp/create_incident",
                artifact_type=ArtifactType.MCP_TOOL,
                change_kind=ChangeKind.MODIFIED,
                compatibility_class=CompatibilityClass.BREAKING,
                summary=f"Required field added {xss_payload}".strip(),
            )
        ],
        affected_workflows=["workflow:incident_triage"],
        unaffected_workflows=["workflow:policy_audit"],
        direct_workflows=[],
        transitive_workflows=["workflow:incident_triage"],
        fallback_triggered=False,
        selected_eval_cases=[
            EvalSelectionItem(
                eval_case_id="GC-01",
                pytest_nodeid="tests/test_wf.py::test_gc01",
                covering_artifact_key="mcp_tool:incident_mcp/create_incident",
                reason="Covers modified MCP tool",
            )
        ],
        created_at=datetime(2026, 12, 4, 3, 0, 0, tzinfo=UTC),
    )
    failure = FailureRecordItem(
        failure_id=str(uuid.uuid4()),
        eval_case_id="GC-01",
        pytest_nodeid="tests/test_wf.py::test_gc01",
        workflow_artifact_key="workflow:incident_triage",
        related_artifact_key="mcp_tool:incident_mcp/create_incident",
        root_cause_category=RootCauseCategory.MCP_CONTRACT_FAILURE,
        broad_category=BroadCategory.TOOL,
        attribution_status=AttributionStatus.DETERMINISTIC,
        confidence=0.92,
        evidence={"error_summary": f"Invalid payload {xss_payload}".strip()},
        suggested_investigation="Inspect MCP tool schema",
    )
    eval_run = EvaluationRunRecord(
        run_id=str(uuid.uuid4()),
        impact_report_id=report.report_id,
        base_snapshot_id=base_id,
        candidate_snapshot_id=cand_id,
        mode=EvaluationMode.AFFECTED,
        seed=42,
        total_cases=1,
        passed_cases=0,
        failed_cases=1,
        skipped_cases=0,
        full_suite_total_cases=4,
        test_reduction_ratio=0.75,
        duration_ms=42.0,
        gate_passed=False,
        gate_reasons=["1 evaluation case(s) failed or errored"],
        cases=[
            CaseExecutionRecord(
                eval_case_id="GC-01",
                pytest_nodeid="tests/test_wf.py::test_gc01",
                outcome=CaseOutcome.FAILED,
                duration_ms=42.0,
                redacted_error_summary="Invalid payload",
            )
        ],
        failures=[failure],
        created_at=datetime(2026, 12, 4, 3, 1, 0, tzinfo=UTC),
    )
    return report, eval_run


def test_render_html_markdown_and_json_reports() -> None:
    xss_snippet = '<script>alert("xss")</script>'
    report, eval_run = _sample_report_and_run(xss_payload=xss_snippet)

    html = render_html_report(
        report,
        eval_run,
        benchmark_summary={"affected_workflow_recall": 1.0},
    )
    assert "<!DOCTYPE html>" in html
    assert '<meta http-equiv="Content-Security-Policy"' in html
    assert "default-src &#39;none&#39;" in html or "default-src 'none'" in html
    assert "<script" not in html.lower()
    assert "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in html
    assert "MCP_CONTRACT_FAILURE" in html
    assert "75.0%" in html
    assert "affected_workflow_recall" in html
    assert "[BLOCKED] BLOCKED" in html

    # Also verify PASSED verdict when eval_run is None and no BREAKING change
    clean_report = ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=str(uuid.uuid4()),
        candidate_snapshot_id=str(uuid.uuid4()),
        fallback_triggered=True,
        fallback_reason="Global config modified",
        created_at=datetime(2026, 12, 4, 3, 2, 0, tzinfo=UTC),
    )
    clean_html = render_html_report(clean_report, None)
    assert "[PASS] PASSED" in clean_html
    assert "FULL_SUITE_FALLBACK" in clean_html
    assert "<script" not in clean_html.lower()

    md = render_markdown_report(report, eval_run)
    assert "# Impact Map PR Impact & Validation Report" in md
    assert "Verdict: `[BLOCKED]`" in md
    assert "Execution Mode: `AFFECTED`" in md
    assert (
        "`GC-01` -> `MCP_CONTRACT_FAILURE` "
        "(TOOL, status=DETERMINISTIC, confidence=0.92, wf=workflow:incident_triage, node=None)"
    ) in md

    json_str = render_json_report(report, eval_run)
    assert json_str.isascii()
    parsed: dict[str, Any] = json.loads(json_str)
    assert parsed["verdict"] == "BLOCKED"
    assert parsed["impact_report"]["report_id"] == report.report_id
    assert parsed["evaluation_run"]["run_id"] == eval_run.run_id

    json_no_run: dict[str, Any] = json.loads(render_json_report(clean_report, None))
    assert json_no_run["verdict"] == "PASSED"
    assert json_no_run["evaluation_run"] is None


def test_parse_junit_xml_class_qualified_and_module_prefix_mapping(tmp_path: Path) -> None:
    junit_xml = """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="2" failures="0" errors="0" skipped="0">
    <testcase classname="tests.test_suite.TestIncidentSuite"
              file="tests/test_suite.py" name="test_case_one" time="0.010"/>
    <testcase classname="tests.test_module_only"
              file="tests/test_module_only.py" name="test_case_two" time="0.005"/>
  </testsuite>
</testsuites>
"""
    xml_path = tmp_path / "junit_cls.xml"
    xml_path.write_text(junit_xml, encoding="utf-8")

    cases = parse_junit_xml(
        xml_path,
        eval_case_by_nodeid={
            "tests/test_suite.py::TestIncidentSuite::test_case_one": "GC-CLS-1",
            "tests/test_module_only.py": "GC-MOD-2",
        },
    )
    by_id = {c.eval_case_id: c for c in cases}
    assert (
        by_id["GC-CLS-1"].pytest_nodeid == "tests/test_suite.py::TestIncidentSuite::test_case_one"
    )
    assert by_id["GC-MOD-2"].pytest_nodeid == "tests/test_module_only.py::test_case_two"


def test_run_pytest_subprocess_fails_closed_on_empty_collection(tmp_path: Path) -> None:
    empty_test = tmp_path / "test_empty.py"
    empty_test.write_text("VALUE = 1\n", encoding="utf-8")
    with pytest.raises(UntrustedScanError, match=r"exit code 5|zero test cases"):
        run_pytest_subprocess(tmp_path, ["test_empty.py"], basetemp=tmp_path / ".tmp")
