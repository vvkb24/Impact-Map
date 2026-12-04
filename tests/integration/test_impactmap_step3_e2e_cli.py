from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from impactmap.interfaces.cli import app
from typer.testing import CliRunner

pytestmark = pytest.mark.integration


def _setup_two_workflow_repo(repo_root: Path) -> Path:
    (repo_root / "agents").mkdir(parents=True)
    (repo_root / "schemas").mkdir(parents=True)
    (repo_root / "tests").mkdir(parents=True)

    (repo_root / "agents" / "wf_a.py").write_text(
        """
def step_a(state):
    return state

def build_wf_a():
    g = StateGraph(StateA)
    g.add_node("step_a", step_a)
    g.add_edge(START, "step_a")
    g.add_edge("step_a", END)
    return g
""",
        encoding="utf-8",
    )

    (repo_root / "agents" / "wf_b.py").write_text(
        """
def step_b(state):
    return state

def build_wf_b():
    g = StateGraph(StateB)
    g.add_node("step_b", step_b)
    g.add_edge(START, "step_b")
    g.add_edge("step_b", END)
    return g
""",
        encoding="utf-8",
    )

    mcp_a_path = repo_root / "schemas" / "mcp_a.json"
    mcp_a_payload: dict[str, Any] = {
        "tools": [
            {
                "name": "create_item",
                "description": "Create an item in workflow A.",
                "inputSchema": {
                    "type": "object",
                    "required": ["title"],
                    "properties": {"title": {"type": "string"}},
                },
                "annotations": {"readOnlyHint": False},
            }
        ]
    }
    mcp_a_path.write_text(json.dumps(mcp_a_payload, indent=2), encoding="utf-8")

    (repo_root / "schemas" / "mcp_b.json").write_text(
        json.dumps(
            {
                "tools": [
                    {
                        "name": "list_items",
                        "description": "List items in workflow B.",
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
  slug: step3-e2e-demo
  name: Step 3 E2E Demo
mcp_servers:
  - server_key: mcp_a
    schema_snapshot_path: schemas/mcp_a.json
  - server_key: mcp_b
    schema_snapshot_path: schemas/mcp_b.json
workflows:
  - workflow_key: workflow:wf_a
    archetype: approval_gated_ops
    source_path: agents/wf_a.py
    nodes:
      - node_key: workflow_node:wf_a/step_a
        calls_mcp:
          - mcp_a/create_item
  - workflow_key: workflow:wf_b
    archetype: read_only_audit
    source_path: agents/wf_b.py
    nodes:
      - node_key: workflow_node:wf_b/step_b
        calls_mcp:
          - mcp_b/list_items
evaluation_coverage:
  - eval_case_id: eval_wf_a
    pytest_nodeid: tests/test_wf_a.py::test_wf_a_contract
    covers_artifacts:
      - workflow:wf_a
  - eval_case_id: eval_wf_b
    pytest_nodeid: tests/test_wf_b.py::test_wf_b_contract
    covers_artifacts:
      - workflow:wf_b
""",
        encoding="utf-8",
    )

    (repo_root / "tests" / "test_wf_a.py").write_text(
        """
import json
from pathlib import Path


def test_wf_a_contract():
    schema_file = Path(__file__).resolve().parents[1] / "schemas" / "mcp_a.json"
    data = json.loads(schema_file.read_text(encoding="utf-8"))
    req = data["tools"][0]["inputSchema"]["required"]
    assert req == ["title"]
""",
        encoding="utf-8",
    )

    (repo_root / "tests" / "test_wf_b.py").write_text(
        """
from pathlib import Path


def test_wf_b_contract():
    marker = Path(__file__).resolve().parents[1] / ".wf_b_executed"
    marker.write_text("executed\\n", encoding="utf-8")
    assert True
""",
        encoding="utf-8",
    )

    return mcp_a_path


def test_impactmap_step3_full_cli_lifecycle_e2e(tmp_path: Path) -> None:
    mcp_a_path = _setup_two_workflow_repo(tmp_path)
    basetemp = tmp_path / ".inner_pytest_tmp"
    runner = CliRunner()

    # 1. init
    init_res = runner.invoke(app, ["init", "--repo", str(tmp_path)])
    assert init_res.exit_code == 0, init_res.output
    assert json.loads(init_res.stdout)["status"] == "initialized"

    # 2. scan --ref base
    base_res = runner.invoke(app, ["scan", "--repo", str(tmp_path), "--ref", "base", "--json"])
    assert base_res.exit_code == 0, base_res.output
    base_snap = json.loads(base_res.stdout)
    assert base_snap["ref_name"] == "base"

    # 3. Introduce breaking MCP schema change + failing assertion in test_wf_a.py
    mutated = json.loads(mcp_a_path.read_text(encoding="utf-8"))
    mutated["tools"][0]["inputSchema"]["properties"]["escalation_channel"] = {"type": "string"}
    mutated["tools"][0]["inputSchema"]["required"].append("escalation_channel")
    mcp_a_path.write_text(json.dumps(mutated, indent=2), encoding="utf-8")

    test_wf_a_path = tmp_path / "tests" / "test_wf_a.py"
    test_wf_a_path.write_text(
        """
import json
from pathlib import Path


def test_wf_a_contract():
    schema_file = Path(__file__).resolve().parents[1] / "schemas" / "mcp_a.json"
    data = json.loads(schema_file.read_text(encoding="utf-8"))
    req = data["tools"][0]["inputSchema"]["required"]
    assert "escalation_channel" not in req, (
        "Invalid create_item payload: missing escalation_channel"
    )
""",
        encoding="utf-8",
    )

    # 4. scan --ref cand
    cand_res = runner.invoke(app, ["scan", "--repo", str(tmp_path), "--ref", "cand", "--json"])
    assert cand_res.exit_code == 0, cand_res.output
    cand_snap = json.loads(cand_res.stdout)
    assert cand_snap["ref_name"] == "cand"

    # 5. impact --json
    impact_res = runner.invoke(app, ["impact", "--repo", str(tmp_path), "--json"])
    assert impact_res.exit_code == 0, impact_res.output
    impact_payload = json.loads(impact_res.stdout)
    assert impact_payload["affected_workflows"] == ["workflow:wf_a"]
    assert impact_payload["unaffected_workflows"] == ["workflow:wf_b"]
    assert impact_payload["fallback_triggered"] is False
    assert [c["eval_case_id"] for c in impact_payload["selected_eval_cases"]] == ["eval_wf_a"]

    # 6. test --affected -> fails on test_wf_a.py, attributes MCP_CONTRACT_FAILURE
    fail_test_res = runner.invoke(
        app,
        [
            "test",
            "--affected",
            "--full-suite-count",
            "2",
            "--basetemp",
            str(basetemp),
            "--repo",
            str(tmp_path),
            "--json",
        ],
    )
    assert fail_test_res.exit_code == 1, fail_test_res.output
    fail_body = json.loads(fail_test_res.stdout)
    fail_run = fail_body["evaluation_run"]
    assert fail_run["mode"] == "AFFECTED"
    assert fail_run["test_reduction_ratio"] == 0.5
    assert fail_run["total_cases"] == 1
    assert fail_run["passed_cases"] == 0
    assert fail_run["failed_cases"] == 1
    assert fail_run["gate_passed"] is False
    assert fail_run["cases"][0]["pytest_nodeid"].endswith("tests/test_wf_a.py::test_wf_a_contract")
    assert "test_wf_b" not in fail_run["cases"][0]["pytest_nodeid"]
    assert fail_run["failures"][0]["root_cause_category"] == "MCP_CONTRACT_FAILURE"
    assert not (tmp_path / ".wf_b_executed").exists()

    # 7. Fix test_wf_a.py -> test --affected exits 0
    test_wf_a_path.write_text(
        """
import json
from pathlib import Path


def test_wf_a_contract():
    schema_file = Path(__file__).resolve().parents[1] / "schemas" / "mcp_a.json"
    data = json.loads(schema_file.read_text(encoding="utf-8"))
    req = data["tools"][0]["inputSchema"]["required"]
    assert "escalation_channel" in req
""",
        encoding="utf-8",
    )

    pass_test_res = runner.invoke(
        app,
        [
            "test",
            "--affected",
            "--full-suite-count",
            "2",
            "--basetemp",
            str(basetemp),
            "--repo",
            str(tmp_path),
            "--json",
        ],
    )
    assert pass_test_res.exit_code == 0, pass_test_res.output
    pass_run = json.loads(pass_test_res.stdout)["evaluation_run"]
    assert pass_run["mode"] == "AFFECTED"
    assert pass_run["test_reduction_ratio"] == 0.5
    assert pass_run["total_cases"] == 1
    assert pass_run["passed_cases"] == 1
    assert pass_run["failed_cases"] == 0
    assert pass_run["gate_passed"] is True
    assert not (tmp_path / ".wf_b_executed").exists()

    # 8. test --affected --changed-file pyproject.toml triggers FULL_SUITE_FALLBACK
    fb_test_res = runner.invoke(
        app,
        [
            "test",
            "--affected",
            "--changed-file",
            "pyproject.toml",
            "--full-suite-count",
            "2",
            "--basetemp",
            str(basetemp),
            "--repo",
            str(tmp_path),
            "--json",
        ],
    )
    assert fb_test_res.exit_code == 0, fb_test_res.output
    fb_run = json.loads(fb_test_res.stdout)["evaluation_run"]
    assert fb_run["mode"] == "FULL_SUITE_FALLBACK"
    assert fb_run["total_cases"] == 2
    assert fb_run["passed_cases"] == 2
    assert fb_run["test_reduction_ratio"] == 0.0
    assert fb_run["gate_passed"] is True
    assert (tmp_path / ".wf_b_executed").exists()

    # 9. report --format html --output reports/impact.html writes valid self-contained HTML
    report_res = runner.invoke(
        app,
        [
            "report",
            "--format",
            "html",
            "--output",
            "reports/impact.html",
            "--repo",
            str(tmp_path),
        ],
    )
    assert report_res.exit_code == 0, report_res.output
    html_file = tmp_path / "reports" / "impact.html"
    assert html_file.is_file()
    html_content = html_file.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_content
    assert "default-src &#39;none&#39;" in html_content or "default-src 'none'" in html_content
    assert "<script" not in html_content.lower()
    assert "FULL_SUITE_FALLBACK" in html_content
