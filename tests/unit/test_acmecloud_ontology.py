from __future__ import annotations

import socket
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from acmecloud_ops_agent.data.fixtures import (
    get_default_ontology_paths,
    load_acmecloud_dataset,
)
from acmecloud_ops_agent.domain.errors import OntologyValidationError, UntrustedOntologyError
from acmecloud_ops_agent.knowledge.ontology.loader import (
    OntologyValidationResult,
    load_ontology_graph,
    query_service_dependencies,
    query_service_owner,
    query_team_services,
    validate_ontology_conformance,
)
from rdflib import Graph, Literal, URIRef

pytestmark = pytest.mark.unit


def _block_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("External network access is forbidden during ontology operations")

    monkeypatch.setattr(urllib.request, "urlopen", _deny)
    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "socket", _deny)


def _clone_graph(source: Graph) -> Graph:
    cloned = Graph()
    for prefix, namespace in source.namespace_manager.namespaces():
        cloned.bind(prefix, namespace)
    for triple in source:
        cloned.add(triple)
    return cloned


def _local_name(term: object) -> str:
    text = str(term)
    if "#" in text:
        return text.rsplit("#", 1)[-1]
    return text.rstrip("/").rsplit("/", 1)[-1]


def test_load_ontology_graph_parses_valid_turtle_string_and_file(tmp_path: Path) -> None:
    turtle_content = """
    @prefix ex: <https://acmecloud.example/ns#> .
    ex:service-a a ex:Service ;
        ex:serviceId "service-a" .
    """
    from_string = load_ontology_graph(turtle_content)
    assert isinstance(from_string, Graph)
    assert len(from_string) == 2

    ttl_file = tmp_path / "valid.ttl"
    ttl_file.write_text(turtle_content, encoding="utf-8")
    from_file = load_ontology_graph(ttl_file, allowed_root=tmp_path)
    assert isinstance(from_file, Graph)
    assert len(from_file) == 2


@pytest.mark.parametrize(
    "import_target",
    [
        "<https://evil.example.com/remote.ttl>",
        "<./local-import.ttl>",
    ],
)
def test_load_ontology_graph_rejects_owl_imports(
    tmp_path: Path,
    import_target: str,
) -> None:
    malicious_ttl = f"""
    @prefix owl: <http://www.w3.org/2002/07/owl#> .
    @prefix ex: <https://acmecloud.example/ns#> .
    <https://acmecloud.example/ontology> a owl:Ontology ;
        owl:imports {import_target} .
    ex:svc a ex:Service .
    """
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(malicious_ttl)

    ttl_file = tmp_path / "imports.ttl"
    ttl_file.write_text(malicious_ttl, encoding="utf-8")
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(ttl_file, allowed_root=tmp_path)


def test_load_ontology_graph_enforces_max_bytes_and_allowed_root(tmp_path: Path) -> None:
    allowed_dir = tmp_path / "allowed"
    outside_dir = tmp_path / "outside"
    allowed_dir.mkdir()
    outside_dir.mkdir()

    valid_ttl = """
    @prefix ex: <https://acmecloud.example/ns#> .
    ex:svc a ex:Service .
    """
    large_file = allowed_dir / "oversized.ttl"
    large_file.write_text(valid_ttl, encoding="utf-8")
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(large_file, max_bytes=10, allowed_root=allowed_dir)

    outside_file = outside_dir / "secret.ttl"
    outside_file.write_text(valid_ttl, encoding="utf-8")
    traversal_path = allowed_dir / ".." / "outside" / "secret.ttl"
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(traversal_path, allowed_root=allowed_dir)


def test_bundled_ontology_conforms_without_network_access(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_network(monkeypatch)
    ontology_path, shapes_path = get_default_ontology_paths()

    data_graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    shapes_graph = load_ontology_graph(shapes_path, allowed_root=shapes_path.parent)

    explicit_result = validate_ontology_conformance(data_graph, shapes_graph=shapes_graph)
    assert isinstance(explicit_result, OntologyValidationResult)
    assert explicit_result.conforms is True
    assert explicit_result.violation_count == 0

    default_result = validate_ontology_conformance(data_graph)
    assert default_result.conforms is True
    assert default_result.violation_count == 0


def test_shacl_validation_fails_on_missing_owned_by(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_network(monkeypatch)
    ontology_path, shapes_path = get_default_ontology_paths()
    base_graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    shapes_graph = load_ontology_graph(shapes_path, allowed_root=shapes_path.parent)

    mutated = _clone_graph(base_graph)
    owned_by_triples = [
        triple
        for triple in mutated
        if isinstance(triple[1], URIRef) and _local_name(triple[1]) == "ownedBy"
    ]
    assert owned_by_triples, "Expected ownedBy triples in bundled ontology"

    target_subject = owned_by_triples[0][0]
    for s, p, o in owned_by_triples:
        if s == target_subject:
            mutated.remove((s, p, o))

    result = validate_ontology_conformance(mutated, shapes_graph=shapes_graph)
    assert result.conforms is False
    assert result.violation_count >= 1


def test_shacl_validation_fails_on_invalid_criticality_enum(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_network(monkeypatch)
    ontology_path, shapes_path = get_default_ontology_paths()
    base_graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    shapes_graph = load_ontology_graph(shapes_path, allowed_root=shapes_path.parent)

    mutated = _clone_graph(base_graph)
    crit_triples = [
        triple
        for triple in mutated
        if isinstance(triple[1], URIRef) and _local_name(triple[1]) == "hasCriticality"
    ]
    assert crit_triples, "Expected hasCriticality triples in bundled ontology"

    s, p, o = crit_triples[0]
    mutated.remove((s, p, o))
    mutated.add((s, p, Literal("INVALID_CRITICALITY_LEVEL")))

    result = validate_ontology_conformance(mutated, shapes_graph=shapes_graph)
    assert result.conforms is False
    assert result.violation_count >= 1


def test_shacl_validation_fails_on_missing_team_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_network(monkeypatch)
    ontology_path, shapes_path = get_default_ontology_paths()
    base_graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    shapes_graph = load_ontology_graph(shapes_path, allowed_root=shapes_path.parent)

    mutated = _clone_graph(base_graph)
    team_id_triples = [
        triple
        for triple in mutated
        if isinstance(triple[1], URIRef) and _local_name(triple[1]) == "teamId"
    ]
    assert team_id_triples, "Expected teamId triples in bundled ontology"

    target_team = team_id_triples[0][0]
    for s, p, o in team_id_triples:
        if s == target_team:
            mutated.remove((s, p, o))

    result = validate_ontology_conformance(mutated, shapes_graph=shapes_graph)
    assert result.conforms is False
    assert result.violation_count >= 1


def test_sparql_queries_return_expected_structures_and_empty_for_unknown(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _block_network(monkeypatch)
    ontology_path, _ = get_default_ontology_paths()
    graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    dataset = load_acmecloud_dataset()

    first_service = dataset.services[0]
    owner = query_service_owner(graph, first_service.service_id)
    assert owner is not None
    assert set(owner.keys()) >= {
        "service_id",
        "team_id",
        "team_name",
        "primary_role",
        "escalation_role",
    }
    assert owner["service_id"] == first_service.service_id
    assert owner["team_id"] == first_service.owner_team_id

    assert query_service_owner(graph, "unknown-nonexistent-service") is None

    service_with_deps = next(
        (
            svc.service_id
            for svc in dataset.services
            if any(dep.source_service_id == svc.service_id for dep in dataset.dependencies)
        ),
        first_service.service_id,
    )
    deps = query_service_dependencies(graph, service_with_deps)
    assert isinstance(deps, list)
    for item in deps:
        assert set(item.keys()) >= {"service_id", "name", "criticality"}
    assert query_service_dependencies(graph, "unknown-nonexistent-service") == []

    first_team = dataset.teams[0]
    team_services = query_team_services(graph, first_team.team_id)
    assert isinstance(team_services, list)
    assert len(team_services) >= 1
    for item in team_services:
        assert set(item.keys()) >= {"service_id", "name", "criticality"}
    assert query_team_services(graph, "unknown-nonexistent-team") == []


def test_load_ontology_graph_rejects_non_utf8_bytes_in_ttl_file(tmp_path: Path) -> None:
    bad_utf8 = tmp_path / "bad-encoding.ttl"
    bad_utf8.write_bytes(b"\xff\xfe\xfa\x00\x80\x81")
    with pytest.raises(OntologyValidationError):
        load_ontology_graph(bad_utf8, allowed_root=tmp_path)


def test_load_ontology_graph_rejects_invalid_turtle_syntax(tmp_path: Path) -> None:
    invalid_ttl = "@prefix ex: <https://acmecloud.example/ns#> .\nex:broken ;;; [ ."
    with pytest.raises(OntologyValidationError):
        load_ontology_graph(invalid_ttl)

    bad_file = tmp_path / "syntax-error.ttl"
    bad_file.write_text(invalid_ttl, encoding="utf-8")
    with pytest.raises(OntologyValidationError):
        load_ontology_graph(bad_file, allowed_root=tmp_path)


def test_load_ontology_graph_rejects_non_positive_max_bytes_missing_file_and_oversized_str(
    tmp_path: Path,
) -> None:
    valid_ttl = "@prefix ex: <https://acmecloud.example/ns#> .\nex:svc a ex:Service .\n"

    for invalid_limit in (0, -1):
        with pytest.raises(UntrustedOntologyError):
            load_ontology_graph(valid_ttl, max_bytes=invalid_limit)

    missing_file = tmp_path / "does-not-exist.ttl"
    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(missing_file, allowed_root=tmp_path)

    with pytest.raises(UntrustedOntologyError):
        load_ontology_graph(valid_ttl, max_bytes=10)


def test_validate_ontology_conformance_rejects_invalid_shacl_shapes_graph() -> None:
    ontology_path, _ = get_default_ontology_paths()
    data_graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)

    invalid_shapes_ttl = """
    @prefix sh: <http://www.w3.org/ns/shacl#> .
    @prefix acme: <https://acmecloud.example/ontology/ops#> .
    acme:BrokenShape a sh:NodeShape ;
        sh:targetClass acme:Service ;
        sh:property [
            sh:path acme:serviceId ;
            sh:minCount "not-an-integer" ;
        ] .
    """
    invalid_shapes = load_ontology_graph(invalid_shapes_ttl)
    with pytest.raises(OntologyValidationError):
        validate_ontology_conformance(data_graph, shapes_graph=invalid_shapes)
