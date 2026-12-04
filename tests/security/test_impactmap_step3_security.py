from __future__ import annotations

import ast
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
from impactmap.core.errors import UntrustedScanError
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
from impactmap.core.storage import (
    EvaluationRunRow,
    FailureRecordRow,
    RegistryRepository,
)
from impactmap.evaluation.runner import (
    parse_junit_xml,
    run_pytest_subprocess,
    validate_pytest_targets,
)
from impactmap.interfaces.cli import app
from impactmap.interfaces.reporting import render_html_report
from sqlalchemy import select
from typer.testing import CliRunner

pytestmark = pytest.mark.security


def test_html_report_escapes_xss_and_enforces_strict_csp() -> None:
    xss_script = "<script>alert(1)</script>"
    xss_img = "<img src=x onerror=alert(1)>"
    report = ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=str(uuid.uuid4()),
        candidate_snapshot_id=str(uuid.uuid4()),
        changes=[
            ChangeEventRecord(
                artifact_key="mcp_tool:svc/op",
                artifact_type=ArtifactType.MCP_TOOL,
                change_kind=ChangeKind.MODIFIED,
                compatibility_class=CompatibilityClass.BREAKING,
                summary=f"Malicious summary {xss_script}",
            )
        ],
        affected_workflows=[f"workflow:{xss_img}"],
        direct_workflows=[f"workflow:{xss_img}"],
        selected_eval_cases=[
            EvalSelectionItem(
                eval_case_id="GC-XSS",
                pytest_nodeid="tests/test_xss.py::test_it",
                covering_artifact_key="mcp_tool:svc/op",
                reason=f"Reason {xss_img}",
            )
        ],
        fallback_triggered=True,
        fallback_reason=f"Fallback {xss_script}",
        created_at=datetime(2026, 12, 4, 3, 0, 0, tzinfo=UTC),
    )
    eval_run = EvaluationRunRecord(
        run_id=str(uuid.uuid4()),
        impact_report_id=report.report_id,
        candidate_snapshot_id=report.candidate_snapshot_id,
        mode=EvaluationMode.FULL_SUITE_FALLBACK,
        total_cases=1,
        passed_cases=0,
        failed_cases=1,
        skipped_cases=0,
        duration_ms=10.0,
        gate_passed=False,
        failures=[
            FailureRecordItem(
                failure_id=str(uuid.uuid4()),
                eval_case_id="GC-XSS",
                pytest_nodeid="tests/test_xss.py::test_it",
                root_cause_category=RootCauseCategory.MCP_CONTRACT_FAILURE,
                broad_category=BroadCategory.TOOL,
                attribution_status=AttributionStatus.DETERMINISTIC,
                confidence=0.9,
                evidence={"error_summary": f"Error {xss_script} {xss_img}"},
                suggested_investigation=f"Check {xss_script}",
            )
        ],
        created_at=datetime(2026, 12, 4, 3, 1, 0, tzinfo=UTC),
    )

    html = render_html_report(
        report,
        eval_run,
        benchmark_summary={xss_script: xss_img},
    )
    assert '<meta http-equiv="Content-Security-Policy"' in html
    assert "default-src &#39;none&#39;" in html or "default-src 'none'" in html
    assert "base-uri &#39;none&#39;" in html or "base-uri 'none'" in html
    assert "form-action &#39;none&#39;" in html or "form-action 'none'" in html
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_cli_report_blocks_path_traversal_outside_repo(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    outside_target = tmp_path / "outside.html"

    db_url = f"sqlite:///{(repo_dir / '.impactmap' / 'registry.sqlite3').as_posix()}"
    registry = RegistryRepository(db_url)
    snap = registry.create_snapshot(
        project_slug="sec-report",
        project_name="Sec Report",
        repository_name="repo",
        root_path_or_url=str(repo_dir),
        discovery=ArtifactDiscoveryResult(
            artifacts=[
                DiscoveredArtifact(
                    artifact_key="workflow:wf_sec",
                    artifact_type=ArtifactType.WORKFLOW,
                    display_name="wf_sec",
                    content_hash=canonical_sha256({"wf": "sec"}),
                    source_path="agents/wf_sec.py",
                    provenance=Provenance.DISCOVERED,
                    certainty=Certainty.CERTAIN,
                    coverage_status=CoverageStatus.COMPLETE,
                )
            ]
        ),
        ref_name="base",
    )
    report = ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=snap.snapshot_id,
        candidate_snapshot_id=snap.snapshot_id,
        created_at=datetime.now(tz=UTC),
    )
    registry.save_impact_report(report)

    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "report",
            "--format",
            "html",
            "--output",
            "../outside.html",
            "--repo",
            str(repo_dir),
        ],
    )
    assert res.exit_code != 0
    assert not outside_target.exists()


@pytest.mark.parametrize(
    "bad_target",
    [
        "-k evil",
        "-k",
        "--rootdir=/tmp",
        "../escape.py",
        "tests/../outside.py",
        "tests/test_a.py -x",
        "tests/test_a.py\n--evil",
        "tests/test_a.py;rm -rf /",
        "C:evil.py",
        "::test_only",
        "/abs/path.py",
        "",
    ],
)
def test_validate_pytest_targets_rejects_flags_traversal_and_whitespace(
    tmp_path: Path,
    bad_target: str,
) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    with pytest.raises(UntrustedScanError):
        validate_pytest_targets(repo_dir, [bad_target])


def test_validate_pytest_targets_allows_safe_nodeid(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    targets = ["tests/test_wf.py::test_case[param-1]"]
    assert validate_pytest_targets(repo_dir, targets) == targets


def test_persisted_evaluation_run_and_failure_records_redact_all_secrets(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite:///{(tmp_path / 'sec_eval.sqlite3').as_posix()}"
    repo = RegistryRepository(db_url)
    snap = repo.create_snapshot(
        project_slug="sec-eval",
        project_name="Sec Eval",
        repository_name="repo",
        root_path_or_url=str(tmp_path),
        discovery=ArtifactDiscoveryResult(
            artifacts=[
                DiscoveredArtifact(
                    artifact_key="workflow:wf_sec",
                    artifact_type=ArtifactType.WORKFLOW,
                    display_name="wf_sec",
                    content_hash=canonical_sha256({"wf": "sec"}),
                    source_path="agents/wf_sec.py",
                    provenance=Provenance.DISCOVERED,
                    certainty=Certainty.CERTAIN,
                    coverage_status=CoverageStatus.COMPLETE,
                )
            ]
        ),
    )

    bearer_tok = "tok-eval-secret-abc123"
    dsn_str = "postgresql://db_admin:verySecretPw@pg.internal:5432/prod"
    raw_api_key = "ak-live-987654321"

    case = CaseExecutionRecord(
        eval_case_id="GC-SEC-01",
        pytest_nodeid="tests/test_sec.py::test_leak",
        outcome=CaseOutcome.FAILED,
        duration_ms=11.0,
        redacted_error_summary=f"Auth failed Bearer {bearer_tok} on {dsn_str}",
        signal_payload={
            "api_key": raw_api_key,
            "authorization": f"Bearer {bearer_tok}",
            "dsn": dsn_str,
        },
    )
    failure = FailureRecordItem(
        failure_id=str(uuid.uuid4()),
        eval_case_id="GC-SEC-01",
        pytest_nodeid="tests/test_sec.py::test_leak",
        root_cause_category=RootCauseCategory.AUTHORIZATION_FAILURE,
        broad_category=BroadCategory.TOOL,
        attribution_status=AttributionStatus.DETERMINISTIC,
        confidence=0.95,
        expected_behavior={"token": "expected-secret-token", "status": "ok"},
        actual_behavior={"dsn": dsn_str},
        redacted_tool_io={"x-api-key": raw_api_key, "payload": f"Bearer {bearer_tok}"},
        evidence={"secret_key": "raw-secret-val", "error_summary": f"Bearer {bearer_tok}"},
        suggested_investigation=f"Do not leak {dsn_str} or Bearer {bearer_tok}",
    )
    run = EvaluationRunRecord(
        run_id=str(uuid.uuid4()),
        candidate_snapshot_id=snap.snapshot_id,
        mode=EvaluationMode.AFFECTED,
        total_cases=1,
        passed_cases=0,
        failed_cases=1,
        skipped_cases=0,
        duration_ms=11.0,
        gate_passed=False,
        cases=[case],
        failures=[failure],
        created_at=datetime.now(tz=UTC),
    )
    repo.save_evaluation_run(run)

    loaded = repo.get_evaluation_run(run.run_id)
    loaded_json = loaded.model_dump_json()
    for secret in (
        bearer_tok,
        "verySecretPw",
        raw_api_key,
        "expected-secret-token",
        "raw-secret-val",
    ):
        assert secret not in loaded_json

    with repo.session_scope() as session:
        run_row = session.scalar(select(EvaluationRunRow).where(EvaluationRunRow.id == run.run_id))
        assert run_row is not None
        raw_run_payload: dict[str, Any] = run_row.run_payload
        raw_run_text = str(raw_run_payload)
        assert bearer_tok not in raw_run_text
        assert "verySecretPw" not in raw_run_text
        assert raw_api_key not in raw_run_text

        fail_row = session.scalar(
            select(FailureRecordRow).where(FailureRecordRow.evaluation_run_id == run.run_id)
        )
        assert fail_row is not None
        raw_fail_text = str(fail_row.failure_payload)
        assert bearer_tok not in raw_fail_text
        assert "verySecretPw" not in raw_fail_text
        assert raw_api_key not in raw_fail_text
        assert "expected-secret-token" not in raw_fail_text
        assert "raw-secret-val" not in raw_fail_text


def test_evaluation_and_interfaces_never_import_reference_app_via_ast() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    target_dirs = [
        repo_root / "packages" / "evaluation",
        repo_root / "packages" / "interfaces",
    ]
    violations: list[str] = []
    for base_dir in target_dirs:
        assert base_dir.is_dir(), f"Missing directory: {base_dir}"
        for py_file in sorted(base_dir.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.startswith(("reference_app", "acmecloud_ops_agent")):
                            violations.append(f"{py_file}:{node.lineno}: import {alias.name}")
                elif (
                    isinstance(node, ast.ImportFrom)
                    and node.module
                    and node.module.startswith(("reference_app", "acmecloud_ops_agent"))
                ):
                    violations.append(f"{py_file}:{node.lineno}: from {node.module}")

    assert violations == []


def test_untrusted_redacted_tool_io_scrubbed_while_failure_field_preserved(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite:///{(tmp_path / 'sec_s3_003.sqlite3').as_posix()}"
    repo = RegistryRepository(db_url)
    snap = repo.create_snapshot(
        project_slug="sec-s3-003",
        project_name="Sec S3 003",
        repository_name="repo",
        root_path_or_url=str(tmp_path),
        discovery=ArtifactDiscoveryResult(
            artifacts=[
                DiscoveredArtifact(
                    artifact_key="workflow:wf_s3",
                    artifact_type=ArtifactType.WORKFLOW,
                    display_name="wf_s3",
                    content_hash=canonical_sha256({"wf": "s3"}),
                    source_path="agents/wf_s3.py",
                    provenance=Provenance.DISCOVERED,
                    certainty=Certainty.CERTAIN,
                    coverage_status=CoverageStatus.COMPLETE,
                    structured_payload={
                        "redacted_tool_io": {"raw_secret": "do-not-keep"},
                        "safe": "ok",
                    },
                )
            ]
        ),
    )
    snap_detail = repo.get_snapshot(snap.snapshot_id)
    assert snap_detail.artifacts[0].structured_payload["redacted_tool_io"] == "[REDACTED]"
    assert snap_detail.artifacts[0].structured_payload["safe"] == "ok"

    bearer_tok = "tok-s3-003-secret"
    failure = FailureRecordItem(
        failure_id=str(uuid.uuid4()),
        eval_case_id="GC-S3-003",
        pytest_nodeid="tests/test_s3.py::test_io",
        root_cause_category=RootCauseCategory.TOOL_RUNTIME_FAILURE,
        broad_category=BroadCategory.TOOL,
        attribution_status=AttributionStatus.DETERMINISTIC,
        confidence=0.9,
        redacted_tool_io={"authorization": f"Bearer {bearer_tok}", "tool": "get_service"},
        evidence={
            "redacted_tool_io": {"nested": "must-collapse"},
            "error_summary": "Tool error",
        },
        suggested_investigation="Inspect runtime",
    )
    assert failure.redacted_tool_io == {"authorization": "[REDACTED]", "tool": "get_service"}
    assert failure.evidence["redacted_tool_io"] == "[REDACTED]"

    run = EvaluationRunRecord(
        run_id=str(uuid.uuid4()),
        candidate_snapshot_id=snap.snapshot_id,
        mode=EvaluationMode.AFFECTED,
        total_cases=1,
        passed_cases=0,
        failed_cases=1,
        skipped_cases=0,
        duration_ms=5.0,
        gate_passed=False,
        failures=[failure],
        created_at=datetime.now(tz=UTC),
    )
    saved = repo.save_evaluation_run(run)
    assert saved.failures[0].redacted_tool_io == {
        "authorization": "[REDACTED]",
        "tool": "get_service",
    }
    assert saved.failures[0].evidence["redacted_tool_io"] == "[REDACTED]"

    loaded = repo.get_evaluation_run(run.run_id)
    assert loaded.failures[0].redacted_tool_io == {
        "authorization": "[REDACTED]",
        "tool": "get_service",
    }
    assert loaded.failures[0].evidence["redacted_tool_io"] == "[REDACTED]"


def test_cli_report_rejects_symlink_dir_and_symlink_target(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "repo"
    outside_dir = tmp_path / "outside"
    repo_dir.mkdir()
    outside_dir.mkdir()
    outside_file = outside_dir / "pwn.html"
    outside_file.write_text("KEEP_ME", encoding="utf-8")

    db_url = f"sqlite:///{(repo_dir / '.impactmap' / 'registry.sqlite3').as_posix()}"
    registry = RegistryRepository(db_url)
    snap = registry.create_snapshot(
        project_slug="sec-sym",
        project_name="Sec Sym",
        repository_name="repo",
        root_path_or_url=str(repo_dir),
        discovery=ArtifactDiscoveryResult(
            artifacts=[
                DiscoveredArtifact(
                    artifact_key="workflow:wf_sym",
                    artifact_type=ArtifactType.WORKFLOW,
                    display_name="wf_sym",
                    content_hash=canonical_sha256({"wf": "sym"}),
                    source_path="agents/wf_sym.py",
                    provenance=Provenance.DISCOVERED,
                    certainty=Certainty.CERTAIN,
                    coverage_status=CoverageStatus.COMPLETE,
                )
            ]
        ),
    )
    registry.save_impact_report(
        ImpactReportRecord(
            report_id=str(uuid.uuid4()),
            base_snapshot_id=snap.snapshot_id,
            candidate_snapshot_id=snap.snapshot_id,
            created_at=datetime.now(tz=UTC),
        )
    )

    sym_dir = repo_dir / "sym_reports"
    sym_target = repo_dir / "sym_out.html"
    try:
        sym_dir.symlink_to(outside_dir, target_is_directory=True)
        sym_target.symlink_to(outside_file)
    except OSError:
        sym_dir.mkdir()
        sym_target.write_text("stub", encoding="utf-8")
        orig_is_symlink = Path.is_symlink

        def _fake_is_symlink(self: Path) -> bool:
            if self in {sym_dir, sym_target}:
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)

    runner = CliRunner()
    dir_res = runner.invoke(
        app,
        [
            "report",
            "--format",
            "html",
            "--output",
            "sym_reports/nested/out.html",
            "--repo",
            str(repo_dir),
        ],
    )
    assert dir_res.exit_code != 0
    assert not (outside_dir / "nested").exists()

    file_res = runner.invoke(
        app,
        [
            "report",
            "--format",
            "html",
            "--output",
            "sym_out.html",
            "--repo",
            str(repo_dir),
        ],
    )
    assert file_res.exit_code != 0
    assert outside_file.read_text(encoding="utf-8") == "KEEP_ME"

    trav_res = runner.invoke(
        app,
        [
            "report",
            "--format",
            "html",
            "--output",
            "nonexistent_sub/../sym_out.html",
            "--repo",
            str(repo_dir),
        ],
    )
    assert trav_res.exit_code != 0
    assert outside_file.read_text(encoding="utf-8") == "KEEP_ME"


def test_parse_junit_xml_rejects_lowercase_dtd_malformed_and_oversized(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import impactmap.evaluation.runner as runner_mod

    for idx, content in enumerate(
        (
            '<?xml version="1.0"?><!doctype foo><testsuites/>',
            '<?xml version="1.0"?><!entity xxe SYSTEM "file:///etc/passwd"><testsuites/>',
            "<testsuites><testcase></testsuites>",
        )
    ):
        xml_path = tmp_path / f"bad_{idx}.xml"
        xml_path.write_text(content, encoding="utf-8")
        with pytest.raises(UntrustedScanError):
            parse_junit_xml(xml_path)

    oversized_path = tmp_path / "oversized.xml"
    oversized_path.write_text(
        "<testsuites>" + ("a" * 200) + "</testsuites>",
        encoding="utf-8",
    )
    monkeypatch.setattr(runner_mod, "_MAX_JUNIT_XML_BYTES", 64)
    with pytest.raises(UntrustedScanError):
        parse_junit_xml(oversized_path)


def test_run_pytest_subprocess_strips_secret_env_vars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_env_isolation.py").write_text(
        """
import os


def test_child_env_strips_secrets():
    assert os.environ.get("OPENAI_API_KEY") is None
    assert os.environ.get("ACMECLOUD_INCIDENT_MCP_TOKEN") is None
    assert os.environ.get("IMPACTMAP_API_AUTH_TOKEN") is None
    assert os.environ.get("IMPACTMAP_ENV") == "local"
    assert os.environ.get("ACMECLOUD_LLM_PROVIDER") == "deterministic_stub"
    assert os.environ.get("HF_HUB_OFFLINE") == "1"
""",
        encoding="utf-8",
    )

    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-openai-123")
    monkeypatch.setenv("ACMECLOUD_INCIDENT_MCP_TOKEN", "tok-secret-mcp-456")
    monkeypatch.setenv("IMPACTMAP_API_AUTH_TOKEN", "tok-secret-api-789")

    cases, _ = run_pytest_subprocess(
        tmp_path,
        ["tests/test_env_isolation.py"],
        basetemp=tmp_path / ".inner_tmp",
    )
    assert len(cases) == 1
    assert cases[0].outcome == CaseOutcome.PASSED
