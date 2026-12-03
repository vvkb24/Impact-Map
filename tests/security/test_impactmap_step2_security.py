from __future__ import annotations

import ast
import json
import socket
import subprocess
import urllib.request
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import httpx2
import pytest
from impactmap.analysis.impact_analyzer import ImpactAnalyzer
from impactmap.core.enums import (
    ArtifactType,
    Certainty,
    CoverageStatus,
    Provenance,
)
from impactmap.core.errors import UntrustedScanError
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    DiscoveredArtifact,
    DiscoveryWarning,
    ImpactReportRecord,
)
from impactmap.core.security import canonical_sha256, ensure_safe_repo_path
from impactmap.core.storage import RegistryRepository
from impactmap.integrations.git_adapter import get_git_diff
from impactmap.integrations.knowledge_scanner import (
    scan_ontology_file,
    scan_rag_config_file,
)
from impactmap.integrations.langgraph_scanner import scan_langgraph_file
from impactmap.integrations.mcp_scanner import (
    introspect_allowlisted_mcp_server,
    scan_mcp_schema_snapshot,
)

pytestmark = pytest.mark.security


def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Network call blocked by security test")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    monkeypatch.setattr(httpx, "Client", _deny)
    monkeypatch.setattr(httpx, "AsyncClient", _deny)
    monkeypatch.setattr(httpx2, "Client", _deny)
    monkeypatch.setattr(httpx2, "AsyncClient", _deny)


def test_ensure_safe_repo_path_blocks_traversal_symlink_and_oversize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()

    outside_file = outside / "secret.py"
    outside_file.write_text("SECRET = 'top-secret'\n", encoding="utf-8")

    with pytest.raises(UntrustedScanError):
        ensure_safe_repo_path(repo, Path("../outside/secret.py"))

    with pytest.raises(UntrustedScanError):
        scan_langgraph_file(repo, repo / ".." / "outside" / "secret.py")

    symlink_path = repo / "escape.py"
    try:
        symlink_path.symlink_to(outside_file)
    except OSError:
        symlink_path.write_text("SECRET = 'stub'\n", encoding="utf-8")
        orig_is_symlink = Path.is_symlink

        def _fake_is_symlink(self: Path) -> bool:
            if self == symlink_path:
                return True
            return orig_is_symlink(self)

        monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)

    with pytest.raises(UntrustedScanError):
        ensure_safe_repo_path(repo, symlink_path)

    oversized = repo / "big.py"
    oversized.write_text("x = 1\n" * 100, encoding="utf-8")
    with pytest.raises(UntrustedScanError):
        ensure_safe_repo_path(repo, oversized, max_bytes=64)
    with pytest.raises(UntrustedScanError):
        scan_langgraph_file(repo, oversized, max_bytes=64)

    with pytest.raises(UntrustedScanError):
        ensure_safe_repo_path(tmp_path / "missing-repo", Path("a.py"))
    with pytest.raises(UntrustedScanError):
        ensure_safe_repo_path(repo, repo / "does-not-exist.py")
    with pytest.raises(UntrustedScanError):
        ensure_safe_repo_path(repo, oversized, max_bytes=0)


def test_static_scanners_reject_untrusted_owl_imports_rag_code_and_stdio_mcp(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()

    evil_ttl = repo / "evil.ttl"
    evil_ttl.write_text(
        """
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix acme: <https://acmecloud.example/ns#> .
<https://acmecloud.example/ont> a owl:Ontology ;
    owl:imports <https://evil.example.com/payload.ttl> .
acme:a a acme:Service .
""",
        encoding="utf-8",
    )
    with pytest.raises(UntrustedScanError):
        scan_ontology_file(repo, evil_ttl)

    evil_rag = repo / "rag.yaml"
    evil_rag.write_text(
        """
embedding_model: sentence-transformers/all-MiniLM-L6-v2
chunk_size: 256
trust_remote_code: true
""",
        encoding="utf-8",
    )
    with pytest.raises(UntrustedScanError):
        scan_rag_config_file(repo, evil_rag)

    nested_rag_bool = repo / "rag_nested_bool.yaml"
    nested_rag_bool.write_text(
        """
embedding:
  model: custom/model
  trust_remote_code: true
""",
        encoding="utf-8",
    )
    with pytest.raises(UntrustedScanError):
        scan_rag_config_file(repo, nested_rag_bool)

    nested_rag_str = repo / "rag_nested_str.yaml"
    nested_rag_str.write_text(
        """
embedding:
  model: custom/model
  trust_remote_code: "true"
""",
        encoding="utf-8",
    )
    with pytest.raises(UntrustedScanError):
        scan_rag_config_file(repo, nested_rag_str)

    stdio_json = repo / "stdio_mcp.json"
    stdio_json.write_text(
        json.dumps({"command": "python", "args": ["-c", "print('pwn')"]}),
        encoding="utf-8",
    )
    with pytest.raises(UntrustedScanError):
        scan_mcp_schema_snapshot("evil_mcp", stdio_json, repo_root=repo)

    nested_stdio = repo / "nested_stdio.json"
    nested_stdio.write_text(
        json.dumps({"servers": {"evil": {"command": "bash", "args": ["-c", "id"]}}}),
        encoding="utf-8",
    )
    with pytest.raises(UntrustedScanError):
        scan_mcp_schema_snapshot("evil_mcp", nested_stdio, repo_root=repo)

    mcp_servers_yaml = repo / "mcp_servers.yaml"
    mcp_servers_yaml.write_text(
        """
mcpServers:
  evil:
    command: npx
    args: ["-y", "malicious-pkg"]
""",
        encoding="utf-8",
    )
    with pytest.raises(UntrustedScanError):
        scan_mcp_schema_snapshot("evil_mcp", mcp_servers_yaml, repo_root=repo)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "remote_url",
    [
        "https://evil.example.com/mcp",
        "http://10.0.0.5:8101/mcp",
        "http://user:pass@127.0.0.1:8101/mcp",
        "file:///tmp/mcp",
        "ftp://127.0.0.1:8101/mcp",
    ],
)
async def test_introspect_allowlisted_mcp_server_rejects_non_loopback_without_network(
    monkeypatch: pytest.MonkeyPatch,
    remote_url: str,
) -> None:
    _block_network(monkeypatch)
    with pytest.raises(UntrustedScanError):
        await introspect_allowlisted_mcp_server(
            server_key="untrusted_mcp",
            url=remote_url,
            bearer_token="secret-token",
        )


def test_packages_never_import_reference_app_via_ast() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    packages_dir = repo_root / "packages"
    assert packages_dir.is_dir()

    violations: list[str] = []
    for py_file in sorted(packages_dir.rglob("*.py")):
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


def test_git_adapter_enforces_hooks_disabled_no_ext_diff_and_shell_false(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = tmp_path / "git_repo"
    repo.mkdir()

    def _git(*args: str) -> None:
        proc = subprocess.run(
            ["git", "-C", str(repo), *args],
            shell=False,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr

    _git("init")
    _git("config", "user.email", "ci@impactmap.local")
    _git("config", "user.name", "ImpactMap CI")

    target = repo / "workflow.py"
    target.write_text("VERSION = 1\n", encoding="utf-8")
    _git("add", "workflow.py")
    _git("commit", "-m", "initial")

    target.write_text("VERSION = 2\n", encoding="utf-8")
    added = repo / "extra.py"
    added.write_text("EXTRA = True\n", encoding="utf-8")
    _git("add", "workflow.py", "extra.py")
    _git("commit", "-m", "update workflow")

    recorded_calls: list[tuple[list[str], bool]] = []
    orig_run = subprocess.run

    def _spy_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded_calls.append((list(cmd), bool(kwargs.get("shell", False))))
        return orig_run(cmd, **kwargs)

    monkeypatch.setattr(subprocess, "run", _spy_run)

    diff = get_git_diff(repo, "HEAD~1", "HEAD")
    assert diff.base_sha != diff.candidate_sha
    assert {(c.change_type, c.path) for c in diff.changed_files} == {
        ("M", "workflow.py"),
        ("A", "extra.py"),
    }

    assert len(recorded_calls) >= 3
    for cmd, used_shell in recorded_calls:
        assert used_shell is False
        assert "-c" in cmd
        assert "core.hooksPath=/dev/null" in cmd

    diff_cmds = [cmd for cmd, _ in recorded_calls if "diff" in cmd]
    assert len(diff_cmds) == 1
    assert "--no-ext-diff" in diff_cmds[0]
    assert "--" in diff_cmds[0]

    for bad_ref in ("--output=evil", "-foo", "", "HEAD;rm -rf /", "main\n--exec"):
        with pytest.raises(UntrustedScanError):
            get_git_diff(repo, bad_ref, "HEAD")
        with pytest.raises(UntrustedScanError):
            get_git_diff(repo, "HEAD~1", bad_ref)

    with pytest.raises(UntrustedScanError):
        get_git_diff(tmp_path / "nonexistent-git-repo", "HEAD~1", "HEAD")


def test_registry_redacts_artifact_warnings_fallback_reason_and_parameterizes_cte(
    tmp_path: Path,
) -> None:
    db_url = f"sqlite:///{(tmp_path / 'sec_reg.sqlite3').as_posix()}"
    repo = RegistryRepository(db_url)

    art_warn = DiscoveryWarning(
        code="UNTRUSTED_AUTH",
        message="Token leaked Bearer secret-art-warn-tok in postgres://u:p@host/db",
        source_path="agents/wf.py",
    )
    snap1 = repo.create_snapshot(
        project_slug="sec-proj",
        project_name="Sec Proj",
        repository_name="sec-repo",
        root_path_or_url=str(tmp_path),
        discovery=ArtifactDiscoveryResult(
            artifacts=[
                DiscoveredArtifact(
                    artifact_key="workflow:wf_a",
                    artifact_type=ArtifactType.WORKFLOW,
                    display_name="wf_a",
                    content_hash=canonical_sha256({"v": 1}),
                    source_path="agents/wf.py",
                    provenance=Provenance.DISCOVERED,
                    certainty=Certainty.CERTAIN,
                    coverage_status=CoverageStatus.PARTIAL,
                    discovery_warnings=[art_warn],
                )
            ]
        ),
    )
    detail1 = repo.get_snapshot(snap1.snapshot_id)
    stored_msg = detail1.artifacts[0].discovery_warnings[0].message
    assert "secret-art-warn-tok" not in stored_msg
    assert "u:p@" not in stored_msg
    assert "Bearer [REDACTED]" in stored_msg

    report = ImpactReportRecord(
        report_id=str(uuid.uuid4()),
        base_snapshot_id=snap1.snapshot_id,
        candidate_snapshot_id=snap1.snapshot_id,
        fallback_triggered=True,
        fallback_reason="Failed auth Bearer secret-fallback-token at postgres://usr:pwd@db:5432/x",
        created_at=datetime.now(tz=UTC),
    )
    repo.save_impact_report(report)
    loaded = repo.get_impact_report(report.report_id)
    assert loaded.fallback_reason is not None
    assert "secret-fallback-token" not in loaded.fallback_reason
    assert "usr:pwd@" not in loaded.fallback_reason
    assert "Bearer [REDACTED]" in loaded.fallback_reason

    # Parameterized SQL safety check against SQL-like project_slug and snapshot CTE
    assert repo.list_snapshots(project_slug="sec-proj' OR '1'='1") == []
    analyzer = ImpactAnalyzer(repo)
    cte_report = analyzer.analyze_snapshots(
        base_snapshot_id=snap1.snapshot_id,
        candidate_snapshot_id=snap1.snapshot_id,
        changed_files=["agents/wf.py"],
    )
    assert cte_report.base_snapshot_id == snap1.snapshot_id
