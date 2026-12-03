"""Offline deterministic LLM and embedding stubs for reproducible tests."""

from __future__ import annotations

import hashlib
import math
import struct
from collections.abc import Mapping, Sequence

from acmecloud_ops_agent.domain.errors import ProviderInputError
from acmecloud_ops_agent.providers.protocols import LLMResponse

_MIN_DIMENSIONS = 4
_MAX_DIMENSIONS = 8192


class DeterministicLLMProvider:
    """Offline fixture-backed LLM stub with zero network or random behavior."""

    is_test_stub: bool = True

    def __init__(
        self,
        *,
        responses: Mapping[str, str] | None = None,
        default_response: str = "DETERMINISTIC_STUB_RESPONSE",
        model_id: str = "deterministic-stub-v1",
    ) -> None:
        if not default_response.strip():
            raise ProviderInputError("default_response must not be empty")
        if not model_id.strip():
            raise ProviderInputError("model_id must not be empty")
        validated_responses: dict[str, str] = {}
        for key, value in (responses or {}).items():
            if not key.strip() or not value.strip():
                raise ProviderInputError("responses keys and values must not be empty")
            validated_responses[key] = value
        self._responses = validated_responses
        self._default_response = default_response
        self.model_id = model_id

    def generate(
        self,
        prompt: str,
        *,
        context: Mapping[str, str] | None = None,
    ) -> LLMResponse:
        """Return a deterministic fixture response without network access."""
        normalized = prompt.strip()
        if not normalized:
            raise ProviderInputError("prompt must not be empty or whitespace")

        # Keep context argument accepted cleanly for protocol parity without mutating output
        _ = context

        if normalized in self._responses:
            output = self._responses[normalized]
        else:
            output = self._default_response
            for key in sorted(self._responses, key=lambda item: (-len(item), item)):
                if key in normalized:
                    output = self._responses[key]
                    break

        return LLMResponse(
            content=output,
            model_id=self.model_id,
            is_deterministic_stub=True,
        )


class DeterministicEmbeddingProvider:
    """Deterministic SHA-256 projection stub for reproducible test vectors only.

    Note: Hash-projected vectors provide zero semantic similarity and MUST NOT be
    used to evaluate production retrieval quality.
    """

    is_test_stub: bool = True
    is_semantic: bool = False

    def __init__(
        self,
        *,
        dimensions: int = 16,
        model_id: str = "deterministic-sha256-proj-v1",
    ) -> None:
        if not (_MIN_DIMENSIONS <= dimensions <= _MAX_DIMENSIONS):
            raise ProviderInputError(
                f"dimensions must be between {_MIN_DIMENSIONS} and {_MAX_DIMENSIONS}"
            )
        if not model_id.strip():
            raise ProviderInputError("model_id must not be empty")
        self._dimensions = dimensions
        self.model_id = model_id

    @property
    def dimensions(self) -> int:
        """Return fixed vector dimensionality."""
        return self._dimensions

    def embed_texts(self, texts: Sequence[str]) -> list[list[float]]:
        """Project each non-empty text into a deterministic L2-normalized vector."""
        if isinstance(texts, str | bytes):
            raise ProviderInputError("texts must be a sequence of strings, not str or bytes")
        if not texts:
            raise ProviderInputError("texts must not be empty")
        vectors: list[list[float]] = []
        for idx, text in enumerate(texts):
            if not text.strip():
                raise ProviderInputError(f"texts[{idx}] must not be empty or whitespace")
            vectors.append(self._project_text(text))
        return vectors

    def _project_text(self, text: str) -> list[float]:
        raw_values: list[float] = []
        counter = 0
        encoded = text.encode("utf-8")
        while len(raw_values) < self._dimensions:
            digest = hashlib.sha256(encoded + b":" + str(counter).encode("ascii")).digest()
            for offset in range(0, len(digest), 4):
                chunk = struct.unpack(">I", digest[offset : offset + 4])[0]
                # Map unsigned 32-bit int into [-1.0, 1.0]
                raw_values.append((chunk / 2_147_483_647.5) - 1.0)
                if len(raw_values) == self._dimensions:
                    break
            counter += 1

        norm = math.sqrt(sum(val * val for val in raw_values))
        if norm == 0.0:
            unit = [0.0] * self._dimensions
            unit[0] = 1.0
            return unit
        return [val / norm for val in raw_values]
