"""Typer CLI for Impact Map (init, scan, snapshot, impact)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
import yaml  # type: ignore[import-untyped]
from impactmap.analysis.impact_analyzer import ImpactAnalyzer
from impactmap.core.errors import ImpactMapError
from impactmap.core.models import (
    EvaluationRunRecord,
    ImpactMapManifest,
    ImpactReportRecord,
    ManifestProject,
)
from impactmap.core.security import ImpactMapSettings, redact_sensitive_value
from impactmap.core.storage import RegistryRepository
from impactmap.evaluation.runner import execute_evaluation_run
from impactmap.integrations.git_adapter import get_git_head_sha
from impactmap.integrations.manifest import load_impactmap_manifest
from impactmap.integrations.scanner import scan_repository
from impactmap.interfaces.reporting import (
    render_html_report,
    render_json_report,
    render_markdown_report,
)

app = typer.Typer(
    name="impactmap",
    help="Impact Map: change-impact intelligence CLI for agentic applications.",
    no_args_is_help=True,
)
snapshot_app = typer.Typer(
    name="snapshot",
    help="Inspect immutable Impact Map repository snapshots.",
    no_args_is_help=True,
)
app.add_typer(snapshot_app, name="snapshot")


def _resolve_db_url(repo: Path, db: str | None) -> str:
    if db:
        return db
    settings = ImpactMapSettings()
    if settings.database_url != "sqlite:///.impactmap/registry.sqlite3":
        return settings.database_url
    sqlite_path = (repo.resolve() / ".impactmap" / "registry.sqlite3").as_posix()
    return f"sqlite:///{sqlite_path}"


def _resolve_project_identity(repo: Path, manifest_file: Path | None) -> tuple[str, str]:
    manifest_target = manifest_file or Path("impactmap.yaml")
    full = manifest_target if manifest_target.is_absolute() else (repo.resolve() / manifest_target)
    if full.exists():
        manifest = load_impactmap_manifest(manifest_target, repo_root=repo)
        return manifest.project.slug, manifest.project.name
    slug = repo.resolve().name.lower().replace("_", "-").replace(" ", "-")
    return slug or "impactmap-repo", repo.resolve().name


@app.command("init")
def init_cmd(
    repo: Annotated[
        Path,
        typer.Option("--repo", help="Target repository directory."),
    ] = Path("."),
    slug: Annotated[
        str | None,
        typer.Option("--slug", help="Project slug."),
    ] = None,
    name: Annotated[
        str | None,
        typer.Option("--name", help="Project display name."),
    ] = None,
    db: Annotated[
        str | None,
        typer.Option(
            "--db", help="Registry SQLAlchemy URL (defaults to .impactmap/registry.sqlite3)."
        ),
    ] = None,
    force_manifest: Annotated[
        bool,
        typer.Option("--force-manifest", help="Overwrite existing impactmap.yaml if present."),
    ] = False,
) -> None:
    """Initialize Impact Map registry storage and an impactmap.yaml scaffold."""
    root = repo.resolve()
    resolved_slug = slug or root.name.lower().replace("_", "-").replace(" ", "-") or "my-agent-app"
    resolved_name = name or root.name
    db_url = _resolve_db_url(root, db)
    RegistryRepository(db_url)

    manifest_path = root / "impactmap.yaml"
    wrote_manifest = False
    if force_manifest or not manifest_path.exists():
        manifest = ImpactMapManifest(
            schema_version=1,
            project=ManifestProject(slug=resolved_slug, name=resolved_name),
        )
        manifest_path.write_text(
            yaml.safe_dump(manifest.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        wrote_manifest = True

    typer.echo(
        json.dumps(
            {
                "status": "initialized",
                "repo": str(root),
                "database_url": str(redact_sensitive_value(db_url)),
                "manifest_path": str(manifest_path),
                "manifest_created": wrote_manifest,
            },
            indent=2,
            ensure_ascii=True,
        )
    )


@app.command("scan")
def scan_cmd(
    repo: Annotated[
        Path,
        typer.Option("--repo", help="Repository directory to scan."),
    ] = Path("."),
    manifest: Annotated[
        Path | None,
        typer.Option("--manifest", help="Path to impactmap.yaml relative to repo root."),
    ] = None,
    ref_name: Annotated[
        str | None,
        typer.Option("--ref", help="Optional snapshot label or git ref name."),
    ] = None,
    db: Annotated[
        str | None,
        typer.Option("--db", help="Registry SQLAlchemy URL."),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option("--json", help="Emit JSON output."),
    ] = False,
) -> None:
    """Safely scan a repository (AST + YAML + static schemas) and save an immutable snapshot."""
    root = repo.resolve()
    try:
        project_slug, project_name = _resolve_project_identity(root, manifest)
        discovery = scan_repository(root, manifest_path=manifest)
        registry = RegistryRepository(_resolve_db_url(root, db))
        commit_sha = get_git_head_sha(root)
        snap = registry.create_snapshot(
            project_slug=project_slug,
            project_name=project_name,
            repository_name=root.name,
            root_path_or_url=str(root),
            discovery=discovery,
            commit_sha=commit_sha,
            ref_name=ref_name,
        )
    except ImpactMapError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(snap.model_dump(mode="json"), indent=2, ensure_ascii=True))
        return

    typer.echo(
        f"[SCAN] snapshot={snap.snapshot_id} project={snap.project_slug} "
        f"artifacts={snap.artifact_count} edges={snap.edge_count} "
        f"coverage={snap.coverage_status.value}"
    )
    for warn in snap.discovery_warnings:
        typer.echo(f"  - WARNING [{warn.code}] {warn.message}")


@snapshot_app.command("list")
def snapshot_list_cmd(
    repo: Annotated[Path, typer.Option("--repo")] = Path("."),
    project: Annotated[str | None, typer.Option("--project")] = None,
    db: Annotated[str | None, typer.Option("--db")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List immutable snapshots stored in the registry."""
    registry = RegistryRepository(_resolve_db_url(repo.resolve(), db))
    snapshots = registry.list_snapshots(project_slug=project)
    if json_output:
        typer.echo(
            json.dumps(
                [s.model_dump(mode="json") for s in snapshots],
                indent=2,
                ensure_ascii=True,
            )
        )
        return
    if not snapshots:
        typer.echo("No snapshots recorded.")
        return
    for s in snapshots:
        typer.echo(
            f"{s.snapshot_id} | project={s.project_slug} | artifacts={s.artifact_count} | "
            f"edges={s.edge_count} | coverage={s.coverage_status.value} | ref={s.ref_name or '-'}"
        )


@snapshot_app.command("show")
def snapshot_show_cmd(
    snapshot_id: Annotated[str, typer.Argument(help="Snapshot UUID to inspect.")],
    repo: Annotated[Path, typer.Option("--repo")] = Path("."),
    db: Annotated[str | None, typer.Option("--db")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Show artifacts, dependency edges, and discovery warnings for one snapshot."""
    registry = RegistryRepository(_resolve_db_url(repo.resolve(), db))
    try:
        detail = registry.get_snapshot(snapshot_id)
    except ImpactMapError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(detail.model_dump(mode="json"), indent=2, ensure_ascii=True))
        return
    snap = detail.snapshot
    typer.echo(
        f"Snapshot {snap.snapshot_id} ({snap.project_slug}) "
        f"coverage={snap.coverage_status.value} "
        f"artifacts={len(detail.artifacts)} edges={len(detail.edges)}"
    )
    for art in detail.artifacts:
        typer.echo(
            f"  - {art.artifact_key} [{art.artifact_type.value}] "
            f"prov={art.provenance.value} cov={art.coverage_status.value}"
        )


@app.command("impact")
def impact_cmd(
    base: Annotated[
        str | None,
        typer.Option("--base", help="Base snapshot UUID (defaults to previous snapshot)."),
    ] = None,
    candidate: Annotated[
        str | None,
        typer.Option("--candidate", help="Candidate snapshot UUID (defaults to latest snapshot)."),
    ] = None,
    changed_file: Annotated[
        list[str] | None,
        typer.Option(
            "--changed-file", help="Optional changed file path(s) to check for unmapped coverage."
        ),
    ] = None,
    project: Annotated[str | None, typer.Option("--project")] = None,
    repo: Annotated[Path, typer.Option("--repo")] = Path("."),
    db: Annotated[str | None, typer.Option("--db")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Compute change impact between two snapshots and determine selective tests or fallback."""
    root = repo.resolve()
    registry = RegistryRepository(_resolve_db_url(root, db))
    try:
        base_id = base
        cand_id = candidate
        if base_id is None or cand_id is None:
            snaps = registry.list_snapshots(project_slug=project)
            if len(snaps) < 2:
                raise ImpactMapError(
                    "Need at least two snapshots (or explicit --base and --candidate IDs)"
                )
            cand_id = cand_id or snaps[0].snapshot_id
            base_id = base_id or snaps[1].snapshot_id

        analyzer = ImpactAnalyzer(registry)
        report = analyzer.analyze_snapshots(
            base_snapshot_id=base_id,
            candidate_snapshot_id=cand_id,
            changed_files=changed_file,
        )
    except ImpactMapError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(json.dumps(report.model_dump(mode="json"), indent=2, ensure_ascii=True))
        return

    mode = "FULL_SUITE_FALLBACK" if report.fallback_triggered else "SELECTIVE"
    typer.echo(f"[IMPACT] report={report.report_id} mode={mode}")
    typer.echo(f"  Base:      {report.base_snapshot_id}")
    typer.echo(f"  Candidate: {report.candidate_snapshot_id}")
    if report.fallback_triggered:
        typer.echo(f"  [FALLBACK] Reason: {report.fallback_reason}")
    typer.echo(f"  Changed artifacts ({len(report.changes)}):")
    for chg in report.changes:
        typer.echo(
            f"    - {chg.artifact_key} [{chg.change_kind.value} | "
            f"{chg.compatibility_class.value}]: {chg.summary}"
        )
    typer.echo(
        f"  Affected workflows ({len(report.affected_workflows)}): {report.affected_workflows}"
    )
    typer.echo(f"    - DIRECT:     {report.direct_workflows}")
    typer.echo(f"    - TRANSITIVE: {report.transitive_workflows}")
    typer.echo(
        f"  Unaffected workflows ({len(report.unaffected_workflows)}): "
        f"{report.unaffected_workflows}"
    )
    typer.echo(f"  Selected eval cases ({len(report.selected_eval_cases)}):")
    for sel in report.selected_eval_cases:
        typer.echo(f"    - {sel.eval_case_id} ({sel.pytest_nodeid}) <- {sel.covering_artifact_key}")


@app.command("test")
def test_cmd(
    affected: Annotated[
        bool,
        typer.Option("--affected/--full", help="Run selective affected tests vs full suite."),
    ] = True,
    base: Annotated[str | None, typer.Option("--base")] = None,
    candidate: Annotated[str | None, typer.Option("--candidate")] = None,
    changed_file: Annotated[list[str] | None, typer.Option("--changed-file")] = None,
    tests_dir: Annotated[str, typer.Option("--tests-dir")] = "tests",
    basetemp: Annotated[Path | None, typer.Option("--basetemp")] = None,
    full_suite_count: Annotated[int | None, typer.Option("--full-suite-count")] = None,
    seed: Annotated[int, typer.Option("--seed")] = 42,
    project: Annotated[str | None, typer.Option("--project")] = None,
    repo: Annotated[Path, typer.Option("--repo")] = Path("."),
    db: Annotated[str | None, typer.Option("--db")] = None,
    json_output: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Execute selective (or full-suite fallback) pytest validation with failure attribution."""
    root = repo.resolve()
    registry = RegistryRepository(_resolve_db_url(root, db))
    try:
        base_id = base
        cand_id = candidate
        if base_id is None or cand_id is None:
            snaps = registry.list_snapshots(project_slug=project)
            if len(snaps) < 2:
                raise ImpactMapError(
                    "Need at least two snapshots (or explicit --base and --candidate IDs)"
                )
            cand_id = cand_id or snaps[0].snapshot_id
            base_id = base_id or snaps[1].snapshot_id

        analyzer = ImpactAnalyzer(registry)
        report = analyzer.analyze_snapshots(
            base_snapshot_id=base_id,
            candidate_snapshot_id=cand_id,
            changed_files=changed_file,
        )
        run = execute_evaluation_run(
            repo_root=root,
            report=report,
            repository=registry,
            force_full=not affected,
            fallback_dir=tests_dir,
            full_suite_total_cases=full_suite_count,
            seed=seed,
            basetemp=basetemp,
        )
    except ImpactMapError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc

    if json_output:
        typer.echo(
            json.dumps(
                {
                    "impact_report_id": report.report_id,
                    "evaluation_run": run.model_dump(mode="json"),
                },
                indent=2,
                ensure_ascii=True,
            )
        )
        if not run.gate_passed:
            raise typer.Exit(code=1)
        return

    verdict = "PASSED" if run.gate_passed else "BLOCKED"
    typer.echo(
        f"[TEST] run={run.run_id} mode={run.mode.value} verdict={verdict} "
        f"cases={run.total_cases} passed={run.passed_cases} failed={run.failed_cases}"
    )
    if run.test_reduction_ratio is not None:
        typer.echo(f"  Test reduction ratio: {run.test_reduction_ratio * 100:.1f}%")
    if run.failures:
        typer.echo(f"  Failure attributions ({len(run.failures)}):")
        for fail in run.failures:
            typer.echo(
                f"    - {fail.eval_case_id} -> {fail.root_cause_category.value} "
                f"({fail.broad_category.value}, conf={fail.confidence:.2f})"
            )
    if not run.gate_passed:
        raise typer.Exit(code=1)


@app.command("report")
def report_cmd(
    output_format: Annotated[
        str,
        typer.Option("--format", help="Output format: html, markdown, or json."),
    ] = "html",
    report_id: Annotated[str | None, typer.Option("--report-id")] = None,
    run_id: Annotated[str | None, typer.Option("--run-id")] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    repo: Annotated[Path, typer.Option("--repo")] = Path("."),
    db: Annotated[str | None, typer.Option("--db")] = None,
) -> None:
    """Render an HTML (autoescape + strict CSP), Markdown, or JSON Impact Map report."""
    root = repo.resolve()
    registry = RegistryRepository(_resolve_db_url(root, db))
    try:
        report: ImpactReportRecord
        if report_id is not None:
            report = registry.get_impact_report(report_id)
        else:
            reports = registry.list_impact_reports()
            if not reports:
                raise ImpactMapError(
                    "No persisted impact reports found; run 'impactmap impact' first."
                )
            report = reports[0]

        eval_run: EvaluationRunRecord | None = None
        if run_id is not None:
            eval_run = registry.get_evaluation_run(run_id)
        else:
            runs = [
                r for r in registry.list_evaluation_runs() if r.impact_report_id == report.report_id
            ]
            if runs:
                eval_run = runs[0]

        fmt = output_format.strip().lower()
        if fmt == "html":
            rendered = render_html_report(report, eval_run)
        elif fmt in {"md", "markdown"}:
            rendered = render_markdown_report(report, eval_run)
        elif fmt == "json":
            rendered = render_json_report(report, eval_run)
        else:
            raise ImpactMapError(
                f"Unsupported report format '{output_format}'; expected html|markdown|json"
            )

        if output is not None:
            if output.is_symlink():
                raise ImpactMapError(f"Refusing to write report through symlink: {output}")
            target = output if output.is_absolute() else (root / output)
            try:
                unresolved_rel = (
                    target.relative_to(repo)
                    if output.is_absolute() and not str(target).startswith(str(root))
                    else target.relative_to(root)
                )
            except ValueError as exc:
                raise ImpactMapError(
                    f"Output path '{target}' must stay within repository root '{root}'"
                ) from exc

            if ".." in unresolved_rel.parts:
                raise ImpactMapError(
                    f"Parent directory traversal ('..') is not allowed in output path: {output}"
                )

            # Verify no existing parent directory along the target path is a symlink before creation
            cur = root
            for part in unresolved_rel.parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ImpactMapError(f"Refusing to traverse or overwrite symlink: {cur}")

            try:
                resolved = target.resolve()
            except (OSError, RuntimeError) as exc:
                raise ImpactMapError(f"Invalid report output path '{output}': {exc}") from exc

            try:
                resolved.relative_to(root)
            except ValueError as exc:
                raise ImpactMapError(
                    f"Output path '{resolved}' must stay within repository root '{root}'"
                ) from exc
            if resolved.exists() and not resolved.is_file():
                raise ImpactMapError(
                    f"Report output target must be a regular file path: {resolved}"
                )
            resolved.parent.mkdir(parents=True, exist_ok=True)
            resolved.write_text(rendered, encoding="utf-8")
            typer.echo(f"[REPORT] wrote {fmt} report to {resolved}")
        else:
            typer.echo(rendered)
    except ImpactMapError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=1) from exc


if __name__ == "__main__":
    app()
