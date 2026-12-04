"""Deterministic rule-based failure attribution mapped to 11-category + rollup taxonomy."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from impactmap.core.enums import (
    AttributionStatus,
    BroadCategory,
    CompatibilityClass,
    RootCauseCategory,
)
from impactmap.core.models import (
    CaseExecutionRecord,
    ContributingCause,
    FailureRecordItem,
    ImpactReportRecord,
)
from impactmap.core.security import redact_sensitive_mapping, redact_sensitive_value

_BROAD_BY_ROOT: dict[RootCauseCategory, BroadCategory] = {
    RootCauseCategory.AGENT_LOGIC_FAILURE: BroadCategory.AGENT,
    RootCauseCategory.PROMPT_REGRESSION: BroadCategory.AGENT,
    RootCauseCategory.MCP_CONTRACT_FAILURE: BroadCategory.TOOL,
    RootCauseCategory.TOOL_RUNTIME_FAILURE: BroadCategory.TOOL,
    RootCauseCategory.AUTHORIZATION_FAILURE: BroadCategory.TOOL,
    RootCauseCategory.RETRIEVAL_FAILURE: BroadCategory.DATA,
    RootCauseCategory.KNOWLEDGE_CONFLICT: BroadCategory.DATA,
    RootCauseCategory.ONTOLOGY_FAILURE: BroadCategory.DATA,
    RootCauseCategory.DATASET_FAILURE: BroadCategory.DATA,
    RootCauseCategory.EVALUATOR_FAILURE: BroadCategory.EVALUATOR,
    RootCauseCategory.UNDETERMINED: BroadCategory.UNDETERMINED,
}

_INVESTIGATION_BY_ROOT: dict[RootCauseCategory, str] = {
    RootCauseCategory.AGENT_LOGIC_FAILURE: (
        "Inspect LangGraph state transitions, conditional edges, and interrupt/resume logic."
    ),
    RootCauseCategory.MCP_CONTRACT_FAILURE: (
        "Compare modified MCP tool input/output schemas and Pydantic validators against callers."
    ),
    RootCauseCategory.TOOL_RUNTIME_FAILURE: (
        "Inspect MCP server availability, bearer transport health, timeouts, and retry logs."
    ),
    RootCauseCategory.AUTHORIZATION_FAILURE: (
        "Check bearer scopes, token.subject binding, policy evaluator rules, and ApprovalReceipt."
    ),
    RootCauseCategory.RETRIEVAL_FAILURE: (
        "Inspect runbook corpus, retriever query matching, chunking config, and top_k settings."
    ),
    RootCauseCategory.KNOWLEDGE_CONFLICT: (
        "Reconcile conflicting ownership/tier metadata between Turtle ontology and runbooks."
    ),
    RootCauseCategory.ONTOLOGY_FAILURE: (
        "Run pySHACL shape validation and SPARQL competency queries on the modified .ttl ontology."
    ),
    RootCauseCategory.PROMPT_REGRESSION: (
        "Diff system/node prompt templates and verify deterministic synthesis output formatting."
    ),
    RootCauseCategory.DATASET_FAILURE: (
        "Validate golden evaluation fixture JSON schema and expected ground-truth labels."
    ),
    RootCauseCategory.EVALUATOR_FAILURE: (
        "Inspect evaluation runner harness/fixture setup rather than application code."
    ),
    RootCauseCategory.UNDETERMINED: (
        "Recorded deterministic evidence is insufficient; inspect full redacted test logs."
    ),
}


def _as_redacted_dict(val: Any) -> dict[str, Any]:
    if isinstance(val, Mapping):
        return redact_sensitive_mapping(val)
    if val is not None:
        return {"summary": str(redact_sensitive_value(val))}
    return {}


class FailureAttributor:
    """Assigns deterministic root-cause categories from execution and change-impact signals."""

    def attribute_case_failure(
        self,
        case: CaseExecutionRecord,
        *,
        report: ImpactReportRecord | None = None,
    ) -> FailureRecordItem:
        """Deterministically classify one failed/errored case using evidence rules only."""
        error_text = (case.redacted_error_summary or "").lower()
        primary_msg = error_text.splitlines()[0] if error_text.splitlines() else ""
        signals = dict(case.signal_payload or {})
        exc_type = str(signals.get("exception_type", "")).lower()
        node_name = signals.get("failed_node")
        selected_ids = (
            {item.eval_case_id for item in report.selected_eval_cases}
            if report is not None
            else set()
        )
        can_infer_from_report = report is not None and (
            not report.fallback_triggered or case.eval_case_id in selected_ids
        )
        workflow_key = signals.get("workflow_key")
        if (
            not workflow_key
            and can_infer_from_report
            and report is not None
            and len(report.affected_workflows) == 1
        ):
            workflow_key = report.affected_workflows[0]
        related_key = signals.get("related_artifact_key")
        if (
            not related_key
            and can_infer_from_report
            and report is not None
            and len(report.changes) == 1
        ):
            related_key = report.changes[0].artifact_key

        matched: list[tuple[RootCauseCategory, float, list[str]]] = []

        if (
            "golden fixture" in error_text
            or "dataset_failure" in error_text
            or "corrupt golden" in error_text
            or exc_type in {"goldenfixtureerror", "datasetvalidationerror"}
        ):
            matched.append(
                (RootCauseCategory.DATASET_FAILURE, 0.95, ["signal:dataset_fixture_validation"])
            )

        if "evaluatorerror" in exc_type or "evaluator harness" in error_text:
            matched.append(
                (RootCauseCategory.EVALUATOR_FAILURE, 0.95, ["signal:evaluator_harness_error"])
            )

        if (
            "authorizationerror" in exc_type
            or "authorization denied" in error_text
            or "policy denied" in error_text
            or "approval receipt" in error_text
            or "401 unauthorized" in error_text
            or "403 forbidden" in error_text
            or "action_digest" in error_text
            or "missing 'incident:write'" in error_text
            or ("scope" in error_text and "denied" in error_text)
        ):
            matched.append(
                (RootCauseCategory.AUTHORIZATION_FAILURE, 0.95, ["signal:policy_or_auth_gate"])
            )

        if (
            "invalid create_incident payload" in error_text
            or "invalid update_incident payload" in error_text
            or "mcp_contract_failure" in error_text
            or (
                "validationerror" in exc_type
                and ("tool" in error_text or "schema" in error_text or "mcp" in error_text)
            )
            or ("missing 1 required positional argument" in error_text and "mcp" in error_text)
            or (
                "mcp" in error_text
                and ("required property" in error_text or "schema" in error_text)
            )
        ):
            matched.append(
                (RootCauseCategory.MCP_CONTRACT_FAILURE, 0.92, ["signal:mcp_schema_validation"])
            )

        if (
            "mcpclienterror" in exc_type
            or "transport error" in error_text
            or "connecterror" in error_text
            or "timeout" in primary_msg
            or "failed after" in error_text
        ) and not any(cat == RootCauseCategory.MCP_CONTRACT_FAILURE for cat, _, _ in matched):
            matched.append(
                (RootCauseCategory.TOOL_RUNTIME_FAILURE, 0.9, ["signal:mcp_transport_runtime"])
            )

        if (
            "untrustedontologyerror" in exc_type
            or "ontologyvalidationerror" in exc_type
            or "shacl" in error_text
            or "sparql" in error_text
            or "owl:imports" in error_text
        ):
            matched.append(
                (RootCauseCategory.ONTOLOGY_FAILURE, 0.95, ["signal:ontology_shacl_sparql"])
            )

        if (
            "knowledge_conflict" in error_text
            or "knowledge conflict" in error_text
            or "ownership mismatch" in error_text
            or "team_id mismatch" in error_text
        ):
            matched.append(
                (RootCauseCategory.KNOWLEDGE_CONFLICT, 0.9, ["signal:knowledge_contradiction"])
            )

        if (
            "retrieval_failure" in error_text
            or "retriever" in primary_msg
            or "expected runbook" in error_text
            or "recall@" in error_text
            or "retrieved_runbooks" in error_text
        ):
            matched.append(
                (RootCauseCategory.RETRIEVAL_FAILURE, 0.9, ["signal:rag_retrieval_miss"])
            )

        if "prompt_regression" in error_text or (
            report is not None
            and any("prompt:" in chg.artifact_key for chg in report.changes)
            and "output mismatch" in error_text
        ):
            matched.append(
                (RootCauseCategory.PROMPT_REGRESSION, 0.85, ["signal:prompt_output_deviation"])
            )

        if (
            "workflowresumeerror" in exc_type
            or "trace_nodes" in error_text
            or "expected_visited_nodes" in error_text
            or "unexpected workflow status" in error_text
            or ("interrupt" in error_text and "missing" in error_text)
            or "routing" in primary_msg
        ):
            matched.append(
                (RootCauseCategory.AGENT_LOGIC_FAILURE, 0.9, ["signal:langgraph_state_transition"])
            )

        # Only correlate single breaking MCP change with explicit MCP/assertion corroboration.
        if (
            not matched
            and can_infer_from_report
            and report is not None
            and len(report.changes) == 1
        ):
            chg = report.changes[0]
            if (
                chg.compatibility_class == CompatibilityClass.BREAKING
                and "mcp_tool:" in chg.artifact_key
                and (
                    exc_type == "assertionerror"
                    or "assertionerror" in primary_msg
                    or "mcp" in primary_msg
                    or "schema" in primary_msg
                )
            ):
                matched.append(
                    (
                        RootCauseCategory.MCP_CONTRACT_FAILURE,
                        0.75,
                        [f"change:{chg.artifact_key}:BREAKING"],
                    )
                )

        if not matched:
            primary_root = RootCauseCategory.UNDETERMINED
            primary_broad = BroadCategory.UNDETERMINED
            status = AttributionStatus.UNDETERMINED
            confidence = 0.0
            contributing: list[ContributingCause] = []
        else:
            matched.sort(key=lambda item: (-item[1], item[0].value))
            primary_root, confidence, _ = matched[0]
            primary_broad = _BROAD_BY_ROOT[primary_root]
            status = AttributionStatus.DETERMINISTIC
            contributing = [
                ContributingCause(
                    root_cause_category=cat,
                    broad_category=_BROAD_BY_ROOT[cat],
                    evidence_refs=refs,
                    confidence=conf,
                )
                for cat, conf, refs in matched
            ]

        evidence: dict[str, Any] = redact_sensitive_mapping(
            {
                "error_summary": case.redacted_error_summary or "",
                "signals": signals,
                "changed_artifacts": [
                    f"{c.artifact_key}:{c.compatibility_class.value}"
                    for c in (report.changes if report else [])
                ],
            }
        )
        return FailureRecordItem(
            failure_id=str(uuid.uuid4()),
            eval_case_id=case.eval_case_id,
            pytest_nodeid=case.pytest_nodeid,
            workflow_artifact_key=str(workflow_key) if workflow_key else None,
            node_artifact_key=str(node_name) if node_name else None,
            related_artifact_key=str(related_key) if related_key else None,
            root_cause_category=primary_root,
            broad_category=primary_broad,
            contributing_causes=contributing,
            attribution_status=status,
            confidence=confidence,
            expected_behavior=_as_redacted_dict(signals.get("expected_behavior")),
            actual_behavior=_as_redacted_dict(signals.get("actual_behavior")),
            redacted_tool_io=_as_redacted_dict(signals.get("tool_io")),
            evidence=evidence,
            suggested_investigation=str(
                redact_sensitive_value(_INVESTIGATION_BY_ROOT[primary_root])
            ),
        )
