"""RDF/OWL ontology loader, SHACL validator, and SPARQL competency queries."""

from acmecloud_ops_agent.knowledge.ontology.loader import (
    ACME_NS,
    OntologyValidationResult,
    load_ontology_graph,
    query_service_dependencies,
    query_service_owner,
    query_team_services,
    validate_ontology_conformance,
)

__all__ = [
    "ACME_NS",
    "OntologyValidationResult",
    "load_ontology_graph",
    "query_service_dependencies",
    "query_service_owner",
    "query_team_services",
    "validate_ontology_conformance",
]
