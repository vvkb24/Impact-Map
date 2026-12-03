"""Git subprocess adapter with hooks disabled, shell=False, and containment checks."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Literal

from impactmap.core.errors import UntrustedScanError
from impactmap.core.models import ImpactBaseModel
from pydantic import Field

_SAFE_GIT_REF_RE = re.compile(r"\A(?!-)[A-Za-z0-9._/~^@{}@-]{1,256}\Z")


def _validate_git_ref(ref: str, label: str) -> str:
    if not ref or not _SAFE_GIT_REF_RE.match(ref):
        raise UntrustedScanError(f"Invalid or unsafe {label} git reference: {ref!r}")
    return ref


class ChangedFile(ImpactBaseModel):
    path: str = Field(min_length=1, max_length=1024)
    change_type: Literal["A", "M", "D", "R"]
    previous_path: str | None = Field(default=None, max_length=1024)


class GitDiffResult(ImpactBaseModel):
    base_ref: str
    candidate_ref: str
    base_sha: str
    candidate_sha: str
    changed_files: list[ChangedFile] = Field(default_factory=list)


def _run_git(repo_root: Path, args: list[str], *, timeout_s: float = 10.0) -> str:
    try:
        root_resolved = repo_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise UntrustedScanError(f"Invalid git repository path '{repo_root}': {exc}") from exc
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-C",
        str(root_resolved),
        *args,
    ]
    try:
        proc = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UntrustedScanError(f"Git invocation failed: {exc}") from exc

    if proc.returncode != 0:
        raise UntrustedScanError(
            f"Git command {args!r} exited {proc.returncode}: {proc.stderr.strip()}"
        )
    return proc.stdout


def get_git_head_sha(repo_root: Path) -> str | None:
    """Return HEAD commit SHA if repo_root is a git repository, else None."""
    try:
        return _run_git(repo_root, ["rev-parse", "HEAD"]).strip()
    except UntrustedScanError:
        return None


def get_git_diff(
    repo_root: Path,
    base_ref: str,
    candidate_ref: str = "HEAD",
) -> GitDiffResult:
    """Compute changed files between base_ref and candidate_ref without executing hooks."""
    safe_base = _validate_git_ref(base_ref, "base_ref")
    safe_cand = _validate_git_ref(candidate_ref, "candidate_ref")
    base_sha = _run_git(repo_root, ["rev-parse", "--verify", safe_base]).strip()
    cand_sha = _run_git(repo_root, ["rev-parse", "--verify", safe_cand]).strip()
    raw = _run_git(
        repo_root,
        ["diff", "--name-status", "--no-ext-diff", base_sha, cand_sha, "--"],
    )
    changed: list[ChangedFile] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        status_code = parts[0][0]
        if status_code == "R" and len(parts) >= 3:
            changed.append(
                ChangedFile(
                    change_type="R",
                    previous_path=parts[1],
                    path=parts[2],
                )
            )
        elif status_code in {"A", "M", "D"} and len(parts) >= 2:
            ctype: Literal["A", "M", "D"] = status_code  # type: ignore[assignment]
            changed.append(ChangedFile(change_type=ctype, path=parts[1]))

    return GitDiffResult(
        base_ref=base_ref,
        candidate_ref=candidate_ref,
        base_sha=base_sha,
        candidate_sha=cand_sha,
        changed_files=changed,
    )
