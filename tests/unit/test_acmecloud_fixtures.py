from __future__ import annotations

from enum import Enum
from pathlib import Path

import pytest
from acmecloud_ops_agent.data.fixtures import (
    get_default_ontology_paths,
    load_acmecloud_dataset,
)
from acmecloud_ops_agent.knowledge.ontology.loader import (
    load_ontology_graph,
    query_service_dependencies,
    query_service_owner,
    query_team_services,
    validate_ontology_conformance,
)

pytestmark = pytest.mark.unit


def _as_str(value: object) -> str:
    if isinstance(value, Enum):
        return str(value.value)
    return str(value)


def test_get_default_ontology_paths_returns_existing_conforming_turtle_files() -> None:
    paths = get_default_ontology_paths()
    assert isinstance(paths, tuple)
    assert len(paths) == 2
    ontology_path, shapes_path = paths

    assert isinstance(ontology_path, Path)
    assert isinstance(shapes_path, Path)
    assert ontology_path.is_file()
    assert shapes_path.is_file()
    assert ontology_path.suffix == ".ttl"
    assert shapes_path.suffix == ".ttl"

    data_graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)
    shapes_graph = load_ontology_graph(shapes_path, allowed_root=shapes_path.parent)
    result = validate_ontology_conformance(data_graph, shapes_graph=shapes_graph)
    assert result.conforms is True
    assert result.violation_count == 0


def test_acmecloud_dataset_referential_integrity() -> None:
    dataset = load_acmecloud_dataset()

    assert len(dataset.services) > 0
    assert len(dataset.teams) > 0
    assert len(dataset.ownerships) > 0
    assert len(dataset.dependencies) > 0
    assert len(dataset.incidents) > 0
    assert len(dataset.policies) > 0
    assert len(dataset.runbooks) > 0

    services_by_id = {svc.service_id: svc for svc in dataset.services}
    teams_by_id = {team.team_id: team for team in dataset.teams}
    ownerships_by_service = {own.service_id: own for own in dataset.ownerships}

    assert len(services_by_id) == len(dataset.services)
    assert len(teams_by_id) == len(dataset.teams)
    assert len(ownerships_by_service) == len(dataset.ownerships)

    for service in dataset.services:
        assert service.owner_team_id in teams_by_id
        assert service.service_id in ownerships_by_service
        ownership = ownerships_by_service[service.service_id]
        assert ownership.team_id == service.owner_team_id

    for ownership in dataset.ownerships:
        assert ownership.service_id in services_by_id
        assert ownership.team_id in teams_by_id

    for dep in dataset.dependencies:
        assert dep.source_service_id in services_by_id
        assert dep.target_service_id in services_by_id
        assert dep.source_service_id != dep.target_service_id

    for incident in dataset.incidents:
        assert incident.service_id in services_by_id

    for runbook in dataset.runbooks:
        assert runbook.service_id in services_by_id

    for policy in dataset.policies:
        assert len(policy.role_permissions) > 0


def test_acmecloud_dataset_has_one_to_one_parity_with_ontology_sparql() -> None:
    dataset = load_acmecloud_dataset()
    ontology_path, _ = get_default_ontology_paths()
    graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)

    services_by_id = {svc.service_id: svc for svc in dataset.services}
    teams_by_id = {team.team_id: team for team in dataset.teams}
    ownerships_by_service = {own.service_id: own for own in dataset.ownerships}

    for service in dataset.services:
        expected_ownership = ownerships_by_service[service.service_id]
        expected_team = teams_by_id[expected_ownership.team_id]

        sparql_owner = query_service_owner(graph, service.service_id)
        assert sparql_owner is not None
        assert sparql_owner["service_id"] == service.service_id
        assert sparql_owner["team_id"] == expected_ownership.team_id
        assert sparql_owner["team_name"] == expected_team.name
        assert sparql_owner["primary_role"] == _as_str(expected_ownership.primary_role)
        assert sparql_owner["escalation_role"] == _as_str(expected_ownership.escalation_role)

        expected_dep_ids = {
            dep.target_service_id
            for dep in dataset.dependencies
            if dep.source_service_id == service.service_id
        }
        sparql_deps = query_service_dependencies(graph, service.service_id)
        actual_dep_ids = {item["service_id"] for item in sparql_deps}
        assert actual_dep_ids == expected_dep_ids
        assert len(sparql_deps) == len(expected_dep_ids)

        for dep_item in sparql_deps:
            target_svc = services_by_id[dep_item["service_id"]]
            assert dep_item["name"] == target_svc.name
            assert dep_item["criticality"] == _as_str(target_svc.criticality)

    for team in dataset.teams:
        expected_team_service_ids = {
            svc.service_id for svc in dataset.services if svc.owner_team_id == team.team_id
        }
        sparql_team_services = query_team_services(graph, team.team_id)
        actual_team_service_ids = {item["service_id"] for item in sparql_team_services}
        assert actual_team_service_ids == expected_team_service_ids
        assert len(sparql_team_services) == len(expected_team_service_ids)

        for svc_item in sparql_team_services:
            svc = services_by_id[svc_item["service_id"]]
            assert svc_item["name"] == svc.name
            assert svc_item["criticality"] == _as_str(svc.criticality)


def test_acmecloud_dataset_has_bidirectional_sparql_parity_for_services_teams_and_roles() -> None:
    dataset = load_acmecloud_dataset()
    ontology_path, _ = get_default_ontology_paths()
    graph = load_ontology_graph(ontology_path, allowed_root=ontology_path.parent)

    service_rows = list(
        graph.query(
            """
            PREFIX acme: <https://acmecloud.example/ontology/ops#>
            SELECT ?id
            WHERE { ?s a acme:Service ; acme:serviceId ?id . }
            """
        )
    )
    team_rows = list(
        graph.query(
            """
            PREFIX acme: <https://acmecloud.example/ontology/ops#>
            SELECT ?id
            WHERE { ?t a acme:Team ; acme:teamId ?id . }
            """
        )
    )
    role_rows = list(
        graph.query(
            """
            PREFIX acme: <https://acmecloud.example/ontology/ops#>
            SELECT ?id
            WHERE { ?r a acme:Role ; acme:roleId ?id . }
            """
        )
    )

    ttl_service_ids = [str(row[0]) for row in service_rows]  # type: ignore[index]
    ttl_team_ids = [str(row[0]) for row in team_rows]  # type: ignore[index]
    ttl_role_ids = [str(row[0]) for row in role_rows]  # type: ignore[index]

    assert len(ttl_service_ids) == len(dataset.services)
    assert set(ttl_service_ids) == {svc.service_id for svc in dataset.services}

    assert len(ttl_team_ids) == len(dataset.teams)
    assert set(ttl_team_ids) == {team.team_id for team in dataset.teams}

    assert len(ttl_role_ids) == len(dataset.roles)
    assert set(ttl_role_ids) == {_as_str(role.role_id) for role in dataset.roles}
