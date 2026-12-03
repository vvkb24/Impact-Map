"""Protocol interfaces for AcmeCloud LLM, embedding, and policy providers."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Protocol, runtime_checkable

from pydantic import Field

from acmecloud_ops_agent.domain.models import AcmeBaseModel


class LLMResponse(AcmeBaseModel):
    """Normalized response emitted by an LLMProvider."""

    content: str = Field(min_length=1)
    model_id: str = Field(min_length=1)
    is_deterministic_stub: bool = False


@runtime_checkable
class LLMProvider(Protocol):
    """Abstract text-generation interface decoupled from LangGraph."""

    model_id: str
    is_test_stub: bool

    def generate(
        self,
        prompt: str,
        *,
        context: Mapping[str, str] | None = None,
    ) -> LLMResponse:
        """Generate a response for the given prompt and optional metadata context."""
        ...


@runtime_checkable
class EmbeddingProvider(Protocol):
    """Abstract text-embedding interface for retrieval and offline tests."""

    model_id: str
    is_test_stub: bool
    is_semantic: bool

    @property
    def dimensions(self) -> int:
        """Return fixed embedding vector dimensionality."""
        ...

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Encode non-empty texts into fixed-dimension float vectors."""
        ...
