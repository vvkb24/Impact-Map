from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from impactmap.analysis.impact_analyzer import ImpactAnalyzer
from impactmap.core.enums import (
    ArtifactType,
    Certainty,
    CompatibilityClass,
    CoverageStatus,
    Provenance,
    RelationshipType,
)
from impactmap.core.errors import ConfigurationError
from impactmap.core.models import (
    ArtifactDiscoveryResult,
    DiscoveredArtifact,
    DiscoveredEdge,
    DiscoveryWarning,
)
from impactmap.core.security import canonical_sha256
from impactmap.core.storage import RegistryRepository
from impactmap.integrations.knowledge_scanner import scan_ontology_file
from impactmap.integrations.langgraph_scanner import (
    scan_langgraph_file,
    scan_langgraph_repository,
)
from impactmap.integrations.manifest import load_impactmap_manifest, manifest_to_discovery
from impactmap.integrations.mcp_scanner import normalize_tool_contract
from mcp.types import Tool, ToolAnnotations

pytestmark = pytest.mark.contract


def _sqlite_url(tmp_path: Path, name: str = "cte.sqlite3") -> str:
    return f"sqlite:///{(tmp_path / name).as_posix()}"


def _make_multi_workflow_discovery(
    *,
    triage_node_rev: str = "v1",
    shared_ont_rev: str = "v1",
    billing_doc_rev: str = "v1",
    partial_node: bool = False,
    include_triage_eval: bool = True,
    include_billing_tool: bool = True,
) -> ArtifactDiscoveryResult:
    artifacts: list[DiscoveredArtifact] = [
        DiscoveredArtifact(
            artifact_key="workflow:triage",
            artifact_type=ArtifactType.WORKFLOW,
            display_name="triage",
            content_hash=canonical_sha256({"wf": "triage"}),
            source_path="agents/triage.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            coverage_status=CoverageStatus.PARTIAL if partial_node else CoverageStatus.COMPLETE,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:triage/intake",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="intake",
            content_hash=canonical_sha256({"node": "intake", "rev": triage_node_rev}),
            source_path="agents/triage.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            coverage_status=CoverageStatus.PARTIAL if partial_node else CoverageStatus.COMPLETE,
        ),
        DiscoveredArtifact(
            artifact_key="workflow:billing",
            artifact_type=ArtifactType.WORKFLOW,
            display_name="billing",
            content_hash=canonical_sha256({"wf": "billing"}),
            source_path="agents/billing.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            coverage_status=CoverageStatus.COMPLETE,
        ),
        DiscoveredArtifact(
            artifact_key="workflow_node:billing/charge",
            artifact_type=ArtifactType.WORKFLOW_NODE,
            display_name="charge",
            content_hash=canonical_sha256({"node": "charge"}),
            source_path="agents/billing.py",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            coverage_status=CoverageStatus.COMPLETE,
        ),
        DiscoveredArtifact(
            artifact_key="ontology:shared_ops",
            artifact_type=ArtifactType.ONTOLOGY,
            display_name="shared_ops.ttl",
            content_hash=canonical_sha256({"ont": "shared_ops", "rev": shared_ont_rev}),
            source_path="knowledge/shared_ops.ttl",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            coverage_status=CoverageStatus.COMPLETE,
        ),
        DiscoveredArtifact(
            artifact_key="document:billing_guide",
            artifact_type=ArtifactType.DOCUMENT,
            display_name="billing_guide.md",
            content_hash=canonical_sha256({"doc": "billing", "rev": billing_doc_rev}),
            source_path="knowledge/runbooks/billing_guide.md",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
            coverage_status=CoverageStatus.COMPLETE,
        ),
        DiscoveredArtifact(
            artifact_key="eval_case:eval_billing",
            artifact_type=ArtifactType.EVALUATION_CASE,
            display_name="eval_billing",
            content_hash=canonical_sha256({"eval": "billing"}),
            provenance=Provenance.DECLARED,
            certainty=Certainty.CERTAIN,
            structured_payload={"pytest_nodeid": "tests/test_billing.py::test_billing_ok"},
        ),
    ]
    if include_triage_eval:
        artifacts.append(
            DiscoveredArtifact(
                artifact_key="eval_case:eval_triage",
                artifact_type=ArtifactType.EVALUATION_CASE,
                display_name="eval_triage",
                content_hash=canonical_sha256({"eval": "triage"}),
                provenance=Provenance.DECLARED,
                certainty=Certainty.CERTAIN,
                structured_payload={"pytest_nodeid": "tests/test_triage.py::test_triage_ok"},
            )
        )
    if include_billing_tool:
        artifacts.append(
            DiscoveredArtifact(
                artifact_key="mcp_tool:billing/refund",
                artifact_type=ArtifactType.MCP_TOOL,
                display_name="refund",
                content_hash=canonical_sha256({"tool": "refund"}),
                source_path="schemas/billing.json",
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
            )
        )

    edges: list[DiscoveredEdge] = [
        DiscoveredEdge(
            source_key="workflow:triage",
            relationship_type=RelationshipType.HAS_NODE,
            target_key="workflow_node:triage/intake",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredEdge(
            source_key="workflow_node:triage/intake",
            relationship_type=RelationshipType.USES_ONTOLOGY,
            target_key="ontology:shared_ops",
            provenance=Provenance.DECLARED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredEdge(
            source_key="workflow:billing",
            relationship_type=RelationshipType.HAS_NODE,
            target_key="workflow_node:billing/charge",
            provenance=Provenance.DISCOVERED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredEdge(
            source_key="workflow_node:billing/charge",
            relationship_type=RelationshipType.USES_ONTOLOGY,
            target_key="ontology:shared_ops",
            provenance=Provenance.DECLARED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredEdge(
            source_key="workflow_node:billing/charge",
            relationship_type=RelationshipType.RETRIEVES_FROM,
            target_key="document:billing_guide",
            provenance=Provenance.DECLARED,
            certainty=Certainty.CERTAIN,
        ),
        DiscoveredEdge(
            source_key="workflow:billing",
            relationship_type=RelationshipType.COVERED_BY,
            target_key="eval_case:eval_billing",
            provenance=Provenance.DECLARED,
            certainty=Certainty.CERTAIN,
        ),
    ]
    if include_triage_eval:
        edges.append(
            DiscoveredEdge(
                source_key="workflow:triage",
                relationship_type=RelationshipType.COVERED_BY,
                target_key="eval_case:eval_triage",
                provenance=Provenance.DECLARED,
                certainty=Certainty.CERTAIN,
            )
        )
    if include_billing_tool:
        edges.append(
            DiscoveredEdge(
                source_key="workflow_node:billing/charge",
                relationship_type=RelationshipType.CALLS,
                target_key="mcp_tool:billing/refund",
                provenance=Provenance.DISCOVERED,
                certainty=Certainty.CERTAIN,
            )
        )

    warnings = (
        [
            DiscoveryWarning(
                code="DYNAMIC_ROUTING_UNRESOLVED",
                message="Dynamic routing inside triage",
                source_path="agents/triage.py",
                artifact_key="workflow:triage",
            )
        ]
        if partial_node
        else []
    )
    return ArtifactDiscoveryResult(artifacts=artifacts, edges=edges, warnings=warnings)


def test_normalize_tool_contract_matches_camelcase_and_snakecase() -> None:
    in_schema: dict[str, Any] = {
        "type": "object",
        "required": ["service_id"],
        "properties": {"service_id": {"type": "string"}},
    }
    out_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"ok": {"type": "boolean"}},
    }
    ann_camel: dict[str, Any] = {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    ann_snake: dict[str, Any] = {
        "title": None,
        "read_only_hint": True,
        "destructive_hint": False,
        "idempotent_hint": True,
        "open_world_hint": False,
    }

    wire_camel = {
        "name": "get_service",
        "description": "Lookup service",
        "inputSchema": in_schema,
        "outputSchema": out_schema,
        "annotations": ann_camel,
    }
    sdk_snake_dict = {
        "name": "get_service",
        "description": "Lookup service",
        "input_schema": in_schema,
        "output_schema": out_schema,
        "annotations": ann_snake,
    }
    sdk_tool_obj = Tool(
        name="get_service",
        description="Lookup service",
        input_schema=in_schema,
        output_schema=out_schema,
        annotations=ToolAnnotations(
            read_only_hint=True,
            destructive_hint=False,
            idempotent_hint=True,
            open_world_hint=False,
        ),
    )

    c_camel = normalize_tool_contract("registry_mcp", wire_camel)
    c_snake = normalize_tool_contract("registry_mcp", sdk_snake_dict)
    c_obj = normalize_tool_contract("registry_mcp", sdk_tool_obj)

    assert c_camel.schema_fingerprint == c_snake.schema_fingerprint == c_obj.schema_fingerprint
    assert c_camel.annotations == c_snake.annotations == c_obj.annotations == ann_camel
    assert c_camel.input_schema == in_schema
    assert c_camel.output_schema == out_schema


def test_langgraph_ast_scanner_extracts_static_and_partial_without_executing_code(
    tmp_path: Path,
) -> None:
    pwned_file = tmp_path / "pwned.txt"
    static_wf = tmp_path / "agents" / "incident_flow.py"
    static_wf.parent.mkdir(parents=True)
    static_wf.write_text(
        f"""
from pathlib import Path
Path({pwned_file.as_posix()!r}).write_text("executed", encoding="utf-8")
raise RuntimeError("EXECUTED_UNTRUSTED_MODULE")

def intake_node(state):
    return state

def mcp_node(state):
    client.call_write_tool("create_incident", {{}})
    return state

def route_fn(state):
    return "mcp"

def build_graph():
    builder = StateGraph(AgentState)
    builder.add_node("intake", intake_node)
    builder.add_node("mcp", mcp_node)
    builder.add_edge(START, "intake")
    builder.add_conditional_edges("intake", route_fn, {{"mcp": "mcp", "end": END}})
    builder.add_edge("mcp", END)
    return builder
""",
        encoding="utf-8",
    )

    res = scan_langgraph_file(tmp_path, static_wf)
    assert not pwned_file.exists()
    assert res.warnings == []
    by_key = {a.artifact_key: a for a in res.artifacts}
    assert by_key["workflow:incident_flow"].artifact_type == ArtifactType.WORKFLOW
    assert by_key["workflow:incident_flow"].coverage_status == CoverageStatus.COMPLETE
    assert len(by_key["workflow:incident_flow"].structured_payload["control_edges"]) == 4
    assert by_key["workflow_node:incident_flow/intake"].artifact_type == ArtifactType.WORKFLOW_NODE
    assert by_key["workflow_node:incident_flow/mcp"].artifact_type == ArtifactType.WORKFLOW_NODE
    assert by_key["mcp_tool:create_incident"].artifact_type == ArtifactType.MCP_TOOL

    edge_triples = {(e.source_key, e.relationship_type, e.target_key) for e in res.edges}
    assert (
        "workflow:incident_flow",
        RelationshipType.HAS_NODE,
        "workflow_node:incident_flow/intake",
    ) in edge_triples
    assert (
        "workflow_node:incident_flow/mcp",
        RelationshipType.CALLS,
        "mcp_tool:create_incident",
    ) in edge_triples

    dynamic_wf = tmp_path / "agents" / "dynamic_flow.py"
    dynamic_wf.write_text(
        """
def node_a(state):
    next_step = "node_b"
    return Command(goto=next_step)

def router(state):
    return "node_a"

def build_dynamic():
    g = StateGraph(MyState)
    dynamic_name = "node_x"
    g.add_node(dynamic_name, node_a)
    g.add_node("node_a", node_a)
    g.add_conditional_edges("node_a", router)
    return g
""",
        encoding="utf-8",
    )
    repo_res = scan_langgraph_repository(tmp_path)
    assert not pwned_file.exists()
    repo_by_key = {a.artifact_key: a for a in repo_res.artifacts}
    assert repo_by_key["workflow:dynamic_flow"].coverage_status == CoverageStatus.PARTIAL
    warning_codes = {w.code for w in repo_res.warnings}
    assert "DYNAMIC_NODE_FACTORY" in warning_codes
    assert "DYNAMIC_ROUTING_UNRESOLVED" in warning_codes


def test_load_impactmap_manifest_and_discovery_mapping(tmp_path: Path) -> None:
    bad_manifest = tmp_path / "bad.yaml"
    bad_manifest.write_text(
        """
schema_version: 1
project:
  slug: acme
  name: Acme
extra_forbidden_key: true
""",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError):
        load_impactmap_manifest(bad_manifest, repo_root=tmp_path)

    wf_file = tmp_path / "agents" / "triage.py"
    wf_file.parent.mkdir(parents=True)
    wf_file.write_text("# placeholder workflow\n", encoding="utf-8")

    good_manifest = tmp_path / "impactmap.yaml"
    good_manifest.write_text(
        """
schema_version: 1
project:
  slug: acmecloud
  name: AcmeCloud Ops
mcp_servers:
  - server_key: incident_mcp
    schema_snapshot_path: schemas/incident.json
workflows:
  - workflow_key: workflow:triage
    archetype: approval_gated_ops
    source_path: agents/triage.py
    nodes:
      - node_key: workflow_node:triage/intake
        calls_mcp:
          - incident_mcp/create_incident
        retrieves_from:
          - document:rb-pay
        uses_prompts:
          - triage-system
        uses_ontologies:
          - ontology:ops
evaluation_coverage:
  - eval_case_id: eval_triage_happy
    pytest_nodeid: tests/test_e2e.py::test_happy
    covers_artifacts:
      - workflow:triage
  - eval_case_id: eval_missing_target
    pytest_nodeid: tests/test_e2e.py::test_missing
    covers_artifacts:
      - workflow:nonexistent
""",
        encoding="utf-8",
    )

    manifest = load_impactmap_manifest(good_manifest, repo_root=tmp_path)
    discovery = manifest_to_discovery(manifest, tmp_path)

    keys = {a.artifact_key for a in discovery.artifacts}
    assert {
        "mcp_server:incident_mcp",
        "workflow:triage",
        "workflow_node:triage/intake",
        "mcp_tool:incident_mcp/create_incident",
        "document:rb-pay",
        "prompt:triage-system",
        "ontology:ops",
        "eval_case:eval_triage_happy",
    }.issubset(keys)

    edge_triples = {(e.source_key, e.relationship_type, e.target_key) for e in discovery.edges}
    assert (
        "workflow:triage",
        RelationshipType.HAS_NODE,
        "workflow_node:triage/intake",
    ) in edge_triples
    assert (
        "workflow_node:triage/intake",
        RelationshipType.CALLS,
        "mcp_tool:incident_mcp/create_incident",
    ) in edge_triples
    assert (
        "workflow_node:triage/intake",
        RelationshipType.RETRIEVES_FROM,
        "document:rb-pay",
    ) in edge_triples
    assert (
        "workflow_node:triage/intake",
        RelationshipType.USES_PROMPT,
        "prompt:triage-system",
    ) in edge_triples
    assert (
        "workflow_node:triage/intake",
        RelationshipType.USES_ONTOLOGY,
        "ontology:ops",
    ) in edge_triples
    assert (
        "workflow:triage",
        RelationshipType.COVERED_BY,
        "eval_case:eval_triage_happy",
    ) in edge_triples
    assert any(w.code == "DECLARED_COVERAGE_TARGET_MISSING" for w in discovery.warnings)


def test_impact_analyzer_cte_direct_transitive_fallback_and_removed(tmp_path: Path) -> None:
    repo = RegistryRepository(_sqlite_url(tmp_path))
    analyzer = ImpactAnalyzer(repo)

    base_snap = repo.create_snapshot(
        project_slug="acme",
        project_name="Acme",
        repository_name="acme-repo",
        root_path_or_url=str(tmp_path),
        discovery=_make_multi_workflow_discovery(),
        ref_name="base",
    )

    # 1. Modify triage node only -> triage DIRECT, billing unaffected, selective eval_triage only
    cand_node_mod = repo.create_snapshot(
        project_slug="acme",
        project_name="Acme",
        repository_name="acme-repo",
        root_path_or_url=str(tmp_path),
        discovery=_make_multi_workflow_discovery(triage_node_rev="v2"),
        ref_name="node-mod",
    )
    node_report = analyzer.analyze_snapshots(
        base_snapshot_id=base_snap.snapshot_id,
        candidate_snapshot_id=cand_node_mod.snapshot_id,
    )
    assert node_report.direct_workflows == ["workflow:triage"]
    assert node_report.affected_workflows == ["workflow:triage"]
    assert node_report.unaffected_workflows == ["workflow:billing"]
    assert [s.eval_case_id for s in node_report.selected_eval_cases] == ["eval_triage"]
    assert node_report.fallback_triggered is False

    # 2. Modify shared ontology -> both triage and billing TRANSITIVE, both evals selected
    cand_shared = repo.create_snapshot(
        project_slug="acme",
        project_name="Acme",
        repository_name="acme-repo",
        root_path_or_url=str(tmp_path),
        discovery=_make_multi_workflow_discovery(shared_ont_rev="v2"),
        ref_name="shared-ont",
    )
    shared_report = analyzer.analyze_snapshots(
        base_snapshot_id=base_snap.snapshot_id,
        candidate_snapshot_id=cand_shared.snapshot_id,
    )
    assert shared_report.transitive_workflows == ["workflow:billing", "workflow:triage"]
    assert shared_report.affected_workflows == ["workflow:billing", "workflow:triage"]
    assert shared_report.unaffected_workflows == []
    assert [s.eval_case_id for s in shared_report.selected_eval_cases] == [
        "eval_billing",
        "eval_triage",
    ]
    assert shared_report.fallback_triggered is False

    # 3. Modify unshared billing doc -> billing TRANSITIVE, triage unaffected, eval_billing only
    cand_doc = repo.create_snapshot(
        project_slug="acme",
        project_name="Acme",
        repository_name="acme-repo",
        root_path_or_url=str(tmp_path),
        discovery=_make_multi_workflow_discovery(billing_doc_rev="v2"),
        ref_name="doc-mod",
    )
    doc_report = analyzer.analyze_snapshots(
        base_snapshot_id=base_snap.snapshot_id,
        candidate_snapshot_id=cand_doc.snapshot_id,
    )
    assert doc_report.affected_workflows == ["workflow:billing"]
    assert doc_report.unaffected_workflows == ["workflow:triage"]
    assert [s.eval_case_id for s in doc_report.selected_eval_cases] == ["eval_billing"]
    assert doc_report.fallback_triggered is False

    # 4. Partial coverage artifact modified -> FULL_SUITE_FALLBACK
    cand_partial = repo.create_snapshot(
        project_slug="acme",
        project_name="Acme",
        repository_name="acme-repo",
        root_path_or_url=str(tmp_path),
        discovery=_make_multi_workflow_discovery(triage_node_rev="v3", partial_node=True),
        ref_name="partial",
    )
    partial_report = analyzer.analyze_snapshots(
        base_snapshot_id=base_snap.snapshot_id,
        candidate_snapshot_id=cand_partial.snapshot_id,
    )
    assert partial_report.fallback_triggered is True
    assert partial_report.fallback_reason is not None
    assert "partial" in partial_report.fallback_reason.lower()

    # 5. Unmapped changed files -> FULL_SUITE_FALLBACK
    unmapped_report = analyzer.analyze_snapshots(
        base_snapshot_id=base_snap.snapshot_id,
        candidate_snapshot_id=cand_node_mod.snapshot_id,
        changed_files=["packages/unknown.py", "pyproject.toml"],
    )
    assert unmapped_report.fallback_triggered is True
    assert unmapped_report.unmapped_changed_files == ["packages/unknown.py", "pyproject.toml"]
    assert unmapped_report.fallback_reason is not None

    # 6. Impacted workflow with zero COVERED_BY tests -> FULL_SUITE_FALLBACK
    cand_no_eval = repo.create_snapshot(
        project_slug="acme",
        project_name="Acme",
        repository_name="acme-repo",
        root_path_or_url=str(tmp_path),
        discovery=_make_multi_workflow_discovery(
            triage_node_rev="v4",
            include_triage_eval=False,
        ),
        ref_name="no-eval",
    )
    no_eval_report = analyzer.analyze_snapshots(
        base_snapshot_id=base_snap.snapshot_id,
        candidate_snapshot_id=cand_no_eval.snapshot_id,
    )
    assert no_eval_report.affected_workflows == ["workflow:triage"]
    assert no_eval_report.selected_eval_cases == []
    assert no_eval_report.fallback_triggered is True
    assert no_eval_report.fallback_reason is not None

    # 7. Multi-workflow partial coverage: shared ontology changes, billing covered, triage uncovered
    cand_shared_partial_cov = repo.create_snapshot(
        project_slug="acme",
        project_name="Acme",
        repository_name="acme-repo",
        root_path_or_url=str(tmp_path),
        discovery=_make_multi_workflow_discovery(
            shared_ont_rev="v3",
            include_triage_eval=False,
        ),
        ref_name="shared-partial-cov",
    )
    shared_partial_report = analyzer.analyze_snapshots(
        base_snapshot_id=base_snap.snapshot_id,
        candidate_snapshot_id=cand_shared_partial_cov.snapshot_id,
    )
    assert shared_partial_report.affected_workflows == ["workflow:billing", "workflow:triage"]
    assert [s.eval_case_id for s in shared_partial_report.selected_eval_cases] == ["eval_billing"]
    assert shared_partial_report.fallback_triggered is True
    assert shared_partial_report.fallback_reason is not None
    assert "workflow:triage" in shared_partial_report.fallback_reason

    # 8. REMOVED artifact (mcp_tool:billing/refund removed) traces reverse dependents in base
    cand_removed = repo.create_snapshot(
        project_slug="acme",
        project_name="Acme",
        repository_name="acme-repo",
        root_path_or_url=str(tmp_path),
        discovery=_make_multi_workflow_discovery(include_billing_tool=False),
        ref_name="removed-tool",
    )
    removed_report = analyzer.analyze_snapshots(
        base_snapshot_id=base_snap.snapshot_id,
        candidate_snapshot_id=cand_removed.snapshot_id,
    )
    assert any(
        c.artifact_key == "mcp_tool:billing/refund"
        and c.compatibility_class == CompatibilityClass.BREAKING
        for c in removed_report.changes
    )
    assert "workflow:billing" in removed_report.affected_workflows
    assert removed_report.unaffected_workflows == ["workflow:triage"]


def test_scan_ontology_file_canonicalizes_blank_nodes_deterministically() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    ont_dir = (
        repo_root
        / "reference_app"
        / "acmecloud_ops_agent"
        / "src"
        / "acmecloud_ops_agent"
        / "knowledge"
        / "ontology"
    )
    shapes_rel = Path("shapes.ttl")
    assert "_:" in (ont_dir / shapes_rel).read_text(encoding="utf-8") or "[" in (
        ont_dir / shapes_rel
    ).read_text(encoding="utf-8")

    first = scan_ontology_file(ont_dir, shapes_rel, is_shacl=True)
    second = scan_ontology_file(ont_dir, shapes_rel, is_shacl=True)
    assert first.artifact_key == "shacl_shape:shapes"
    assert first.artifact_type == ArtifactType.SHACL_SHAPE
    assert first.content_hash == second.content_hash
