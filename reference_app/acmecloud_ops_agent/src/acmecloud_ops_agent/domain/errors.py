"""Typed domain errors for the AcmeCloud reference application."""


class AcmeCloudError(Exception):
    """Base exception for all AcmeCloud domain and provider errors."""


class ProviderInputError(AcmeCloudError):
    """Raised when a provider receives invalid configuration or input."""


class UntrustedOntologyError(AcmeCloudError):
    """Raised when an untrusted ontology input violates security boundaries."""


class OntologyValidationError(AcmeCloudError):
    """Raised when SHACL or structural ontology validation fails unexpectedly."""


class AuthorizationError(AcmeCloudError):
    """Raised when bearer authentication or approval-receipt checks fail."""


class MCPClientError(AcmeCloudError):
    """Raised when an MCP server call fails protocol or transport constraints."""


class WorkflowResumeError(AcmeCloudError):
    """Raised when resuming a LangGraph thread fails validation."""
