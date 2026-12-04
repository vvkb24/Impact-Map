"""Security utilities: fail-closed settings, payload redaction, hashing, and safe paths."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from impactmap.core.errors import UntrustedScanError
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_DSN_CRED_RE = re.compile(r"://[^:\s/@]+:[^@\s/]+@")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SENSITIVE_KEY_TOKENS = (
    "authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "api_key",
    "api-key",
    "password",
    "passwd",
    "secret",
    "token",
    "signature",
    "signing_key",
    "credential",
    "prompt",
    "completion",
    "tool_io",
)


def _is_weak_or_placeholder(val: str | None) -> bool:
    if not val or not val.strip() or len(val.strip()) < 8:
        return True
    lower = val.lower()
    return "replace-" in lower or "local-dev-" in lower


def is_sensitive_key(key: str) -> bool:
    """Return True if a key name matches any sensitive credential/payload token."""
    lower = key.lower()
    return any(tok in lower for tok in _SENSITIVE_KEY_TOKENS)


def _is_sensitive_key(key: str) -> bool:
    return is_sensitive_key(key)


class ImpactMapSettings(BaseSettings):
    """Fail-closed runtime settings for Impact Map Control Plane."""

    model_config = SettingsConfigDict(
        env_prefix="IMPACTMAP_",
        extra="ignore",
        case_sensitive=False,
    )

    env: str = "local"
    database_url: str = "sqlite:///.impactmap/registry.sqlite3"
    api_auth_token: str | None = None
    api_host: str = "127.0.0.1"
    api_port: int = 8080
    redact_payloads: bool = True
    seed: int = 42
    max_scan_file_bytes: int = 1_048_576

    @model_validator(mode="after")
    def _enforce_security_invariants(self) -> ImpactMapSettings:
        if self.env != "local" and not self.redact_payloads:
            raise ValueError("IMPACTMAP_REDACT_PAYLOADS=false is forbidden outside env='local'")
        if self.api_host not in _LOOPBACK_HOSTS and _is_weak_or_placeholder(self.api_auth_token):
            raise ValueError(
                "api_auth_token must be explicitly configured (>=8 chars, non-placeholder) "
                "when api_host is not loopback"
            )
        if self.env != "local":
            if _is_weak_or_placeholder(self.api_auth_token):
                raise ValueError(
                    "api_auth_token must be explicitly configured (>=8 chars, non-placeholder) "
                    "outside env='local'"
                )
            db_lower = self.database_url.lower()
            if any(marker in db_lower for marker in ("replace_", "replace-", "local-dev-")):
                raise ValueError("database_url cannot use placeholder credentials outside local")
        return self


def redact_sensitive_value(value: Any) -> Any:
    """Recursively scrub secret keys, Bearer strings, and DSN credentials."""
    if isinstance(value, Mapping):
        return {
            str(k): ("[REDACTED]" if _is_sensitive_key(str(k)) else redact_sensitive_value(v))
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact_sensitive_value(item) for item in value]
    if isinstance(value, str):
        scrubbed = _BEARER_RE.sub("Bearer [REDACTED]", value)
        scrubbed = _DSN_CRED_RE.sub("://[REDACTED]@", scrubbed)
        return scrubbed
    return value


def redact_sensitive_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Return a deep-redacted dict safe for registry JSON columns and CLI/API output."""
    redacted = redact_sensitive_value(dict(data))
    if isinstance(redacted, dict):
        return redacted
    return {}


def canonical_sha256(obj: Any) -> str:
    """Return deterministic SHA-256 hex digest of sorted JSON-canonicalized data."""
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


def canonical_text_sha256(text: str) -> str:
    """Return SHA-256 hex digest with LF-normalized line endings."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def ensure_safe_repo_path(
    repo_root: Path,
    candidate: Path,
    *,
    max_bytes: int = 1_048_576,
) -> Path:
    """Validate candidate stays inside repo_root, has no symlink escape, and fits byte cap."""
    if max_bytes <= 0:
        raise UntrustedScanError("max_bytes must be a positive integer")
    try:
        root_resolved = repo_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise UntrustedScanError(f"Invalid repository root '{repo_root}': {exc}") from exc

    raw = candidate if candidate.is_absolute() else (root_resolved / candidate)

    # Check unresolved path components inside root_resolved to block symlinks before resolution
    try:
        unresolved_rel = (
            raw.relative_to(repo_root)
            if candidate.is_absolute() and not str(raw).startswith(str(root_resolved))
            else raw.relative_to(root_resolved)
        )
    except ValueError:
        unresolved_rel = None

    if raw.is_symlink():
        raise UntrustedScanError(f"Symlink file rejected during static scan: {candidate}")

    if unresolved_rel is not None:
        base_check = (
            repo_root
            if candidate.is_absolute() and not str(raw).startswith(str(root_resolved))
            else root_resolved
        )
        cur = base_check
        for part in unresolved_rel.parts:
            cur = cur / part
            if os.path.islink(cur):
                raise UntrustedScanError(f"Symlink segment rejected during static scan: {cur}")

    try:
        resolved = raw.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise UntrustedScanError(f"Unresolvable or missing file '{candidate}': {exc}") from exc

    try:
        rel = resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise UntrustedScanError(
            f"Path escapes repository root '{root_resolved}': {candidate}"
        ) from exc

    check_path = root_resolved
    for part in rel.parts:
        check_path = check_path / part
        if os.path.islink(check_path):
            raise UntrustedScanError(f"Symlink segment rejected during static scan: {check_path}")

    if not resolved.is_file():
        raise UntrustedScanError(f"Expected regular file inside repository root: {candidate}")

    size = resolved.stat().st_size
    if size > max_bytes:
        raise UntrustedScanError(
            f"File exceeds {max_bytes}-byte static scan limit ({size} bytes): {candidate}"
        )
    return resolved


def read_safe_utf8(repo_root: Path, candidate: Path, *, max_bytes: int = 1_048_576) -> str:
    """Read a validated repository file safely as UTF-8 with bounded byte read."""
    safe_path = ensure_safe_repo_path(repo_root, candidate, max_bytes=max_bytes)
    try:
        with safe_path.open("rb") as fh:
            raw_bytes = fh.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise UntrustedScanError(
                f"File exceeds {max_bytes}-byte static scan limit during read: {candidate}"
            )
        return raw_bytes.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise UntrustedScanError(f"Failed to read UTF-8 file {candidate}: {exc}") from exc
