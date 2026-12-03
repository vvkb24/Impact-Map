"""Deterministic keyword-overlap runbook retriever (zero external ML/API dependencies)."""

from __future__ import annotations

import re
from collections.abc import Sequence

from pydantic import Field

from acmecloud_ops_agent.domain.errors import ProviderInputError
from acmecloud_ops_agent.domain.models import AcmeBaseModel, Runbook

_TOKEN_RE = re.compile(r"[a-z0-9-]+")


class RetrievedChunk(AcmeBaseModel):
    """Ranked runbook excerpt returned by DeterministicRunbookRetriever."""

    document_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    service_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    excerpt: str = Field(min_length=1)
    score: float


def _tokenize(text: str) -> set[str]:
    return {tok for tok in _TOKEN_RE.findall(text.lower()) if len(tok) >= 2}


class DeterministicRunbookRetriever:
    """Offline deterministic runbook retriever for reproducible MVP tests."""

    def __init__(self, runbooks: Sequence[Runbook]) -> None:
        self._runbooks = list(runbooks)

    def retrieve(
        self,
        query: str,
        *,
        service_id: str | None = None,
        top_k: int = 3,
    ) -> list[RetrievedChunk]:
        """Rank runbooks deterministically by lexical overlap and service match."""
        if not query.strip():
            raise ProviderInputError("query must not be empty or whitespace")
        if top_k < 1:
            raise ProviderInputError("top_k must be at least 1")

        query_tokens = _tokenize(query)
        scored: list[RetrievedChunk] = []
        for rb in self._runbooks:
            doc_tokens = _tokenize(f"{rb.title} {rb.service_id} {' '.join(rb.tags)} {rb.content}")
            overlap = len(query_tokens & doc_tokens)
            base_score = overlap / max(len(query_tokens), 1)
            service_bonus = 1.0 if (service_id is not None and rb.service_id == service_id) else 0.0
            total_score = round(base_score + service_bonus, 6)
            excerpt = rb.content.strip().splitlines()[0:6]
            scored.append(
                RetrievedChunk(
                    document_id=rb.document_id,
                    title=rb.title,
                    service_id=rb.service_id,
                    version=rb.version,
                    excerpt="\n".join(excerpt),
                    score=total_score,
                )
            )

        scored.sort(key=lambda item: (-item.score, item.document_id))
        return scored[:top_k]
