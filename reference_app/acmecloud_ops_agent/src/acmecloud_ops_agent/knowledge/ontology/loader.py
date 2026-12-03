"""Untrusted-safe Turtle loader, SHACL validator, and SPARQL queries."""

from __future__ import annotations

from pathlib import Path

from pyshacl import validate as shacl_validate
from rdflib import OWL, Graph, Literal, Namespace

from acmecloud_ops_agent.domain.errors import (
    OntologyValidationError,
    UntrustedOntologyError,
)
from acmecloud_ops_agent.domain.models import AcmeBaseModel

ACME_NS = Namespace("https://acmecloud.example/ontology/ops#")
_DEFAULT_SHAPES_PATH = Path(__file__).resolve().parent / "shapes.ttl"


class OntologyValidationResult(AcmeBaseModel):
    """Structured result of SHACL conformance validation."""

    conforms: bool
    report_text: str
    violation_count: int


def _assert_no_owl_imports(graph: Graph) -> None:
    if any(graph.triples((None, OWL.imports, None))):
        raise UntrustedOntologyError(
            "Untrusted ontology rejected: owl:imports directives are forbidden"
        )


def load_ontology_graph(
    source: Path | str,
    *,
    max_bytes: int = 1_048_576,
    allowed_root: Path | None = None,
) -> Graph:
    """Safely load a Turtle ontology from a contained local path or string without network I/O.

    Requires allowed_root whenever loading from a filesystem Path (fail-closed),
    blocks symlinks and path traversal, enforces byte limits, and rejects owl:imports.
    """
    if max_bytes <= 0:
        raise UntrustedOntologyError("max_bytes must be positive")

    if isinstance(source, Path):
        if allowed_root is None:
            raise UntrustedOntologyError(
                "allowed_root is required when loading an ontology from a filesystem path"
            )
        raw_text = _read_contained_turtle_file(
            source,
            max_bytes=max_bytes,
            allowed_root=allowed_root,
        )
    else:
        try:
            encoded = source.encode("utf-8")
        except UnicodeError as exc:
            raise OntologyValidationError(f"Ontology string is not valid UTF-8: {exc}") from exc
        if len(encoded) > max_bytes:
            raise UntrustedOntologyError(
                f"Ontology payload exceeds max_bytes limit ({len(encoded)} > {max_bytes})"
            )
        raw_text = source

    graph = Graph()
    try:
        graph.parse(
            data=raw_text,
            format="turtle",
            publicID="https://acmecloud.example/local/",
        )
    except Exception as exc:
        raise OntologyValidationError(f"Failed to parse Turtle ontology: {exc}") from exc

    _assert_no_owl_imports(graph)
    return graph


def _read_contained_turtle_file(
    path: Path,
    *,
    max_bytes: int,
    allowed_root: Path,
) -> str:
    if path.is_symlink():
        raise UntrustedOntologyError(f"Symlink ontology path is forbidden: '{path}'")

    resolved_root = allowed_root.resolve()
    resolved_path = path.resolve()
    if not resolved_path.is_relative_to(resolved_root):
        raise UntrustedOntologyError(
            f"Ontology path '{path}' escapes allowed_root '{allowed_root}'"
        )

    if not resolved_path.is_file():
        raise UntrustedOntologyError(f"Ontology file does not exist: '{path}'")

    file_size = resolved_path.stat().st_size
    if file_size > max_bytes:
        raise UntrustedOntologyError(
            f"Ontology file '{path}' exceeds max_bytes ({file_size} > {max_bytes})"
        )

    with resolved_path.open("rb") as handle:
        raw_bytes = handle.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise UntrustedOntologyError(
            f"Ontology file '{path}' exceeds max_bytes ({len(raw_bytes)} > {max_bytes})"
        )

    try:
        return raw_bytes.decode("utf-8")
    except UnicodeError as exc:
        raise OntologyValidationError(f"Ontology file '{path}' is not valid UTF-8: {exc}") from exc


def validate_ontology_conformance(
    data_graph: Graph,
    shapes_graph: Graph | None = None,
) -> OntologyValidationResult:
    """Validate an RDF graph against SHACL shapes strictly offline."""
    _assert_no_owl_imports(data_graph)
    resolved_shapes = (
        shapes_graph
        if shapes_graph is not None
        else load_ontology_graph(_DEFAULT_SHAPES_PATH, allowed_root=_DEFAULT_SHAPES_PATH.parent)
    )
    _assert_no_owl_imports(resolved_shapes)

    try:
        conforms, results_graph, report_text = shacl_validate(
            data_graph,
            shacl_graph=resolved_shapes,
            advanced=False,
            js=False,
            inference="none",
            abort_on_first=False,
        )
        violation_query = """
        PREFIX sh: <http://www.w3.org/ns/shacl#>
        SELECT (COUNT(?result) AS ?cnt)
        WHERE {
            ?result a sh:ValidationResult .
        }
        """
        rows = list(results_graph.query(violation_query))
    except Exception as exc:
        raise OntologyValidationError(f"SHACL validation failed: {exc}") from exc

    violation_count = 0
    if rows:
        first_row = rows[0]
        if isinstance(first_row, tuple | list) or hasattr(first_row, "__getitem__"):
            violation_count = int(str(first_row[0]))
    return OntologyValidationResult(
        conforms=bool(conforms),
        report_text=str(report_text),
        violation_count=violation_count,
    )


def query_service_owner(graph: Graph, service_id: str) -> dict[str, str] | None:
    """Retrieve owning team and escalation roles for a service via SPARQL."""
    sparql = """
    PREFIX acme: <https://acmecloud.example/ontology/ops#>
    SELECT ?service_id ?team_id ?team_name ?primary_role ?escalation_role
    WHERE {
        ?svc a acme:Service ;
             acme:serviceId ?service_id ;
             acme:ownedBy ?team ;
             acme:hasPrimaryRole ?p_role ;
             acme:hasEscalationRole ?e_role .
        ?team a acme:Team ;
              acme:teamId ?team_id ;
              acme:name ?team_name .
        ?p_role acme:roleId ?primary_role .
        ?e_role acme:roleId ?escalation_role .
    }
    ORDER BY ?team_id ?primary_role ?escalation_role
    LIMIT 1
    """
    rows = list(graph.query(sparql, initBindings={"service_id": Literal(service_id)}))
    if not rows:
        return None
    row_vals = [str(cell) for cell in rows[0]]  # type: ignore[union-attr]
    return {
        "service_id": row_vals[0],
        "team_id": row_vals[1],
        "team_name": row_vals[2],
        "primary_role": row_vals[3],
        "escalation_role": row_vals[4],
    }


def query_service_dependencies(graph: Graph, service_id: str) -> list[dict[str, str]]:
    """Retrieve direct service dependencies for a service via SPARQL."""
    sparql = """
    PREFIX acme: <https://acmecloud.example/ontology/ops#>
    SELECT ?dep_id ?dep_name ?criticality
    WHERE {
        ?svc a acme:Service ;
             acme:serviceId ?target_service_id ;
             acme:dependsOn ?dep .
        ?dep a acme:Service ;
             acme:serviceId ?dep_id ;
             acme:name ?dep_name ;
             acme:hasCriticality ?criticality .
    }
    ORDER BY ?dep_id
    """
    rows = list(graph.query(sparql, initBindings={"target_service_id": Literal(service_id)}))
    results: list[dict[str, str]] = []
    for row in rows:
        vals = [str(cell) for cell in row]  # type: ignore[union-attr]
        results.append(
            {
                "service_id": vals[0],
                "name": vals[1],
                "criticality": vals[2],
            }
        )
    return results


def query_team_services(graph: Graph, team_id: str) -> list[dict[str, str]]:
    """Retrieve all services owned by a given team via SPARQL."""
    sparql = """
    PREFIX acme: <https://acmecloud.example/ontology/ops#>
    SELECT ?service_id ?name ?criticality
    WHERE {
        ?team a acme:Team ;
              acme:teamId ?target_team_id .
        ?svc a acme:Service ;
             acme:ownedBy ?team ;
             acme:serviceId ?service_id ;
             acme:name ?name ;
             acme:hasCriticality ?criticality .
    }
    ORDER BY ?service_id
    """
    rows = list(graph.query(sparql, initBindings={"target_team_id": Literal(team_id)}))
    results: list[dict[str, str]] = []
    for row in rows:
        vals = [str(cell) for cell in row]  # type: ignore[union-attr]
        results.append(
            {
                "service_id": vals[0],
                "name": vals[1],
                "criticality": vals[2],
            }
        )
    return results
