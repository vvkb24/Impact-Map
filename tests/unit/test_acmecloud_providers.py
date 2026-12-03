from __future__ import annotations

import math
import socket
import urllib.request
from typing import Any

import httpx
import pytest
from acmecloud_ops_agent.domain.errors import ProviderInputError
from acmecloud_ops_agent.providers.deterministic.stubs import (
    DeterministicEmbeddingProvider,
    DeterministicLLMProvider,
)
from acmecloud_ops_agent.providers.protocols import (
    EmbeddingProvider,
    LLMProvider,
    LLMResponse,
)

pytestmark = pytest.mark.unit


def _extract_response_text(response: LLMResponse) -> str:
    for attr in ("content", "text"):
        value = getattr(response, attr, None)
        if isinstance(value, str):
            return value
    raise AssertionError(f"LLMResponse missing string content/text attribute: {response!r}")


def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Deterministic stub attempted unexpected network access")

    monkeypatch.setattr(socket, "socket", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    monkeypatch.setattr(httpx, "Client", _deny)
    monkeypatch.setattr(httpx, "AsyncClient", _deny)
    monkeypatch.setattr(httpx, "get", _deny)
    monkeypatch.setattr(httpx, "post", _deny)


def test_protocols_are_importable_and_runtime_compatible() -> None:
    llm: LLMProvider = DeterministicLLMProvider()
    emb: EmbeddingProvider = DeterministicEmbeddingProvider()
    assert callable(llm.generate)
    assert callable(emb.embed_texts)


def test_deterministic_llm_provider_defaults_and_repeated_determinism(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_network(monkeypatch)
    provider = DeterministicLLMProvider()

    assert provider.is_test_stub is True
    assert provider.model_id == "deterministic-stub-v1"

    first = provider.generate("Classify severity for payments outage")
    second = provider.generate("Classify severity for payments outage")

    assert isinstance(first, LLMResponse)
    assert first == second
    assert _extract_response_text(first) == "DETERMINISTIC_STUB_RESPONSE"

    with_context = provider.generate(
        "Classify severity for payments outage",
        context={"service_id": "payments-api", "criticality": "CRITICAL"},
    )
    assert isinstance(with_context, LLMResponse)
    assert _extract_response_text(with_context) == "DETERMINISTIC_STUB_RESPONSE"


def test_deterministic_llm_provider_fixture_lookup_and_custom_default() -> None:
    provider = DeterministicLLMProvider(
        responses={"triage payments-api": "SEV1: escalate to payments-oncall"},
        default_response="FALLBACK_STUB",
        model_id="custom-stub-v2",
    )

    assert provider.model_id == "custom-stub-v2"
    matched = provider.generate("triage payments-api")
    unmatched = provider.generate("unknown operational question")

    assert _extract_response_text(matched) == "SEV1: escalate to payments-oncall"
    assert _extract_response_text(unmatched) == "FALLBACK_STUB"


@pytest.mark.parametrize("bad_prompt", ["", "   ", "\n\t  "])
def test_deterministic_llm_provider_rejects_empty_or_whitespace_prompt(bad_prompt: str) -> None:
    provider = DeterministicLLMProvider()
    with pytest.raises(ProviderInputError):
        provider.generate(bad_prompt)


def test_deterministic_embedding_provider_vectors_and_normalization(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_network(monkeypatch)
    provider = DeterministicEmbeddingProvider()

    assert provider.is_test_stub is True
    assert provider.is_semantic is False
    assert provider.dimensions == 16
    assert provider.model_id == "deterministic-sha256-proj-v1"

    texts = ["payments outage 503", "auth token rotation failure"]
    first = provider.embed_texts(texts)
    second = provider.embed_texts(texts)
    other_instance = DeterministicEmbeddingProvider().embed_texts(texts)

    assert first == second
    assert first == other_instance
    assert len(first) == 2
    assert first[0] != first[1]

    for vec in first:
        assert len(vec) == 16
        assert all(isinstance(val, float) for val in vec)
        norm = math.sqrt(sum(val * val for val in vec))
        assert norm == pytest.approx(1.0, abs=1e-6)


def test_deterministic_embedding_provider_accepts_min_boundary_dimension_4() -> None:
    provider = DeterministicEmbeddingProvider(dimensions=4)
    vectors = provider.embed_texts(["boundary dimension check"])
    assert len(vectors) == 1
    assert len(vectors[0]) == 4
    norm = math.sqrt(sum(val * val for val in vectors[0]))
    assert norm == pytest.approx(1.0, abs=1e-6)


@pytest.mark.parametrize("bad_dimensions", [3, 1, 0, -5])
def test_deterministic_embedding_provider_rejects_invalid_dimensions(bad_dimensions: int) -> None:
    with pytest.raises(ProviderInputError):
        DeterministicEmbeddingProvider(dimensions=bad_dimensions)


def test_deterministic_embedding_provider_rejects_empty_inputs() -> None:
    provider = DeterministicEmbeddingProvider()

    with pytest.raises(ProviderInputError):
        provider.embed_texts([])

    with pytest.raises(ProviderInputError):
        provider.embed_texts([""])

    with pytest.raises(ProviderInputError):
        provider.embed_texts(["valid text", ""])

    with pytest.raises(ProviderInputError):
        provider.embed_texts(["   "])

    with pytest.raises(ProviderInputError):
        provider.embed_texts(["valid text", "\t\n"])

    with pytest.raises(ProviderInputError):
        provider.embed_texts("bare string")

    with pytest.raises(ProviderInputError):
        provider.embed_texts(b"bare bytes")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "bad_responses",
    [
        {"": "valid response"},
        {"   ": "valid response"},
        {"valid key": ""},
        {"valid key": "   "},
    ],
)
def test_deterministic_llm_provider_rejects_empty_response_keys_or_values(
    bad_responses: dict[str, str],
) -> None:
    with pytest.raises(ProviderInputError):
        DeterministicLLMProvider(responses=bad_responses)


def test_deterministic_llm_provider_breaks_equal_length_substring_ties_deterministically() -> None:
    provider_a = DeterministicLLMProvider(
        responses={"bbb": "RESP_BBB", "aaa": "RESP_AAA"},
    )
    provider_b = DeterministicLLMProvider(
        responses={"aaa": "RESP_AAA", "bbb": "RESP_BBB"},
    )

    resp_a = provider_a.generate("incident mentioning bbb and aaa together")
    resp_b = provider_b.generate("incident mentioning bbb and aaa together")

    assert resp_a == resp_b
    assert _extract_response_text(resp_a) == "RESP_AAA"
