"""Typed domain exceptions for Impact Map Core."""

from __future__ import annotations


class ImpactMapError(Exception):
    """Base exception for all Impact Map platform errors."""


class ConfigurationError(ImpactMapError):
    """Raised when settings or manifests fail fail-closed validation."""


class UntrustedScanError(ImpactMapError):
    """Raised when static scanning detects unsafe paths, symlinks, or blocked patterns."""


class RegistryError(ImpactMapError):
    """Raised on artifact registry persistence or lookup violations."""


class AnalysisError(ImpactMapError):
    """Raised on invalid snapshot comparison or dependency traversal errors."""
