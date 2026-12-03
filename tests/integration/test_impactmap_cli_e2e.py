from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from impactmap.interfaces.cli import app
from typer.testing import CliRunner

pytestmark = pytest.mark.integration


def _write_sample_repo(repo_root: Path) -> Path:
    (repo_root / "agents").mkdir(parents=True)
    (repo_root / "schemas").mkdir(parents=True)
    (repo_root / "knowledge" / "runbooks").mkdir(parents=True)

    (repo_root / "agents" / "incident_wf.py").write_text(
        """
def intake(state):
    return state

def create(state):
    return state

def build_incident_graph():
    g = StateGraph(IncidentState)
    g.add_node("intake", intake)
    g.add_node("create", create)
    g.add_edge(START, "intake")
    g.add_edge("intake", "create")
    g.add_edge("create", END)
    return g
""",
        encoding="utf-8",
    )

    (repo_root / "agents" / "audit_wf.py").write_text(
        """
def inspect(state):
    return state

def build_audit_graph():
    g = StateGraph(AuditState)
    g.add_node("inspect", inspect)
    g.add_edge(START, "inspect")
    g.add_edge("inspect", END)
    return g
""",
        encoding="utf-8",
    )

    (repo_root / "knowledge" / "ops.ttl").write_text(
        """
@prefix acme: <https://acmecloud.example/ns#> .
acme:payment-api a acme:Service ;
    acme:serviceId "payment-api" .
""",
        encoding="utf-8",
    )

    (repo_root / "knowledge" / "runbooks" / "rb-incident.md").write_text(
        "# Incident Recovery Runbook\nVerify service health before escalation.\n",
        encoding="utf-8",
    )

    schema_path = repo_root / "schemas" / "incident_mcp.json"
    schema_payload: dict[str, Any] = {
        "tools": [
            {
                "name": "create_incident",
                "description": "Create an incident record.",
                "inputSchema": {
                    "type": "object",
                    "required": ["service_id", "title"],
                    "properties": {
                        "service_id": {"type": "string"},
                        "title": {"type": "string"},
                    },
                },
                "annotations": {"readOnlyHint": False},
            }
        ]
    }
    schema_path.write_text(json.dumps(schema_payload, indent=2), encoding="utf-8")

    registry_schema_path = repo_root / "schemas" / "registry_mcp.json"
    registry_schema_path.write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "list_services",
                        "description": "List registered services.",
                        "inputSchema": {"type": "object", "properties": {}},
                        "annotations": {"readOnlyHint": True},
                    }
                ]
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    (repo_root / "impactmap.yaml").write_text(
        """
schema_version: 1
project:
  slug: acme-sample
  name: Acme Sample
mcp_servers:
  - server_key: incident_mcp
    schema_snapshot_path: schemas/incident_mcp.json
  - server_key: registry_mcp
    schema_snapshot_path: schemas/registry_mcp.json
workflows:
  - workflow_key: workflow:incident_wf
    archetype: approval_gated_ops
    source_path: agents/incident_wf.py
    nodes:
      - node_key: workflow_node:incident_wf/intake
        retrieves_from:
          - document:rb-incident
        uses_ontologies:
          - ontology:ops
      - node_key: workflow_node:incident_wf/create
        calls_mcp:
          - incident_mcp/create_incident
  - workflow_key: workflow:audit_wf
    archetype: read_only_audit
    source_path: agents/audit_wf.py
    nodes:
      - node_key: workflow_node:audit_wf/inspect
        calls_mcp:
          - registry_mcp/list_services
evaluation_coverage:
  - eval_case_id: eval_incident
    pytest_nodeid: tests/test_incident_wf.py::test_create_incident
    covers_artifacts:
      - workflow:incident_wf
  - eval_case_id: eval_audit
    pytest_nodeid: tests/test_audit_wf.py::test_audit_log
    covers_artifacts:
      - workflow:audit_wf
""",
        encoding="utf-8",
    )
    return schema_path


def test_impactmap_cli_init_scan_snapshot_and_impact_e2e(tmp_path: Path) -> None:
    schema_path = _write_sample_repo(tmp_path)
    runner = CliRunner()

    init_res = runner.invoke(app, ["init", "--repo", str(tmp_path)])
    assert init_res.exit_code == 0, init_res.output
    init_body = json.loads(init_res.stdout)
    assert init_body["status"] == "initialized"
    assert init_body["manifest_created"] is False

    base_res = runner.invoke(app, ["scan", "--repo", str(tmp_path), "--ref", "base", "--json"])
    assert base_res.exit_code == 0, base_res.output
    base_snap = json.loads(base_res.stdout)
    assert base_snap["ref_name"] == "base"
    assert base_snap["coverage_status"] == "COMPLETE"

    # Mutate create_incident MCP schema with a BREAKING change (new required parameter)
    updated_schema = json.loads(schema_path.read_text(encoding="utf-8"))
    updated_schema["tools"][0]["inputSchema"]["properties"]["escalation_channel"] = {
        "type": "string"
    }
    updated_schema["tools"][0]["inputSchema"]["required"].append("escalation_channel")
    schema_path.write_text(json.dumps(updated_schema, indent=2), encoding="utf-8")

    cand_res = runner.invoke(app, ["scan", "--repo", str(tmp_path), "--ref", "cand", "--json"])
    assert cand_res.exit_code == 0, cand_res.output
    cand_snap = json.loads(cand_res.stdout)
    assert cand_snap["ref_name"] == "cand"

    list_res = runner.invoke(app, ["snapshot", "list", "--repo", str(tmp_path), "--json"])
    assert list_res.exit_code == 0, list_res.output
    listed = json.loads(list_res.stdout)
    assert len(listed) == 2
    assert {s["snapshot_id"] for s in listed} == {
        base_snap["snapshot_id"],
        cand_snap["snapshot_id"],
    }

    show_res = runner.invoke(
        app,
        ["snapshot", "show", cand_snap["snapshot_id"], "--repo", str(tmp_path), "--json"],
    )
    assert show_res.exit_code == 0, show_res.output
    shown = json.loads(show_res.stdout)
    assert shown["snapshot"]["snapshot_id"] == cand_snap["snapshot_id"]
    assert len(shown["artifacts"]) >= 8
    assert len(shown["edges"]) >= 6

    impact_res = runner.invoke(app, ["impact", "--repo", str(tmp_path), "--json"])
    assert impact_res.exit_code == 0, impact_res.output
    report = json.loads(impact_res.stdout)
    assert report["affected_workflows"] == ["workflow:incident_wf"]
    assert report["unaffected_workflows"] == ["workflow:audit_wf"]
    assert report["fallback_triggered"] is False
    assert [c["eval_case_id"] for c in report["selected_eval_cases"]] == ["eval_incident"]
    assert any(
        chg["artifact_key"] == "mcp_tool:incident_mcp/create_incident"
        and chg["compatibility_class"] == "BREAKING"
        for chg in report["changes"]
    )

    fallback_res = runner.invoke(
        app,
        [
            "impact",
            "--repo",
            str(tmp_path),
            "--changed-file",
            "pyproject.toml",
            "--json",
        ],
    )
    assert fallback_res.exit_code == 0, fallback_res.output
    fb_report = json.loads(fallback_res.stdout)
    assert fb_report["fallback_triggered"] is True
    assert "pyproject.toml" in fb_report["unmapped_changed_files"]
    assert fb_report["fallback_reason"]

    text_fallback_res = runner.invoke(
        app,
        [
            "impact",
            "--repo",
            str(tmp_path),
            "--changed-file",
            "pyproject.toml",
        ],
    )
    assert text_fallback_res.exit_code == 0, text_fallback_res.output
    assert "FULL_SUITE_FALLBACK" in text_fallback_res.stdout
