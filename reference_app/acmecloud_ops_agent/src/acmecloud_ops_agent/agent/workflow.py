"""Stateful LangGraph incident triage workflow using MemorySaver and interrupt()."""

from __future__ import annotations

import hmac
import uuid
from typing import Any

from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from acmecloud_ops_agent.agent.state import (
    AgentState,
    HumanApprovalInput,
    IncidentRunRequest,
)
from acmecloud_ops_agent.data.fixtures import (
    AcmeCloudDataset,
    get_default_ontology_paths,
    load_acmecloud_dataset,
)
from acmecloud_ops_agent.domain.enums import (
    ActionType,
    IncidentSeverity,
    ServiceCriticality,
)
from acmecloud_ops_agent.domain.errors import WorkflowResumeError
from acmecloud_ops_agent.knowledge.ontology.loader import (
    load_ontology_graph,
    query_service_dependencies,
    query_service_owner,
)
from acmecloud_ops_agent.knowledge.rag.retriever import DeterministicRunbookRetriever
from acmecloud_ops_agent.mcp_client.client import AcmeMCPClient
from acmecloud_ops_agent.policies.evaluator import (
    DeterministicPolicyEvaluator,
    PolicyEvaluationRequest,
)
from acmecloud_ops_agent.providers.deterministic.stubs import DeterministicLLMProvider
from acmecloud_ops_agent.providers.protocols import LLMProvider
from acmecloud_ops_agent.security.auth import (
    canonical_args_hash,
    issue_approval_receipt,
    redact_sensitive_mapping,
)


class IncidentWorkflowRunner:
    """Runs and resumes the AcmeCloud LangGraph workflow.

    Note: Uses LangGraph MemorySaver (InMemorySaver), which is ephemeral and
    NOT durable across process restarts in this MVP.
    """

    def __init__(
        self,
        registry_client: AcmeMCPClient,
        incident_client: AcmeMCPClient,
        *,
        signing_key: str,
        dataset: AcmeCloudDataset | None = None,
        llm_provider: LLMProvider | None = None,
        checkpointer: MemorySaver | None = None,
    ) -> None:
        self._registry_client = registry_client
        self._incident_client = incident_client
        self._signing_key = signing_key
        self._dataset = dataset if dataset is not None else load_acmecloud_dataset()
        self._llm = (
            llm_provider
            if llm_provider is not None
            else DeterministicLLMProvider(
                responses={
                    "payment": "service_outage_triage",
                    "checkout": "latency_degradation_triage",
                    "ledger": "database_saturation_triage",
                },
                default_response="general_incident_triage",
            )
        )
        self._retriever = DeterministicRunbookRetriever(self._dataset.runbooks)
        ontology_path, _ = get_default_ontology_paths()
        self._ontology_graph = load_ontology_graph(
            ontology_path,
            allowed_root=ontology_path.parent,
        )
        self._policy_evaluator = DeterministicPolicyEvaluator(self._dataset.policies[0])
        self._checkpointer = checkpointer if checkpointer is not None else MemorySaver()
        self._graph = self._build_graph()

    @property
    def checkpointer(self) -> MemorySaver:
        """Expose the configured ephemeral MemorySaver checkpointer."""
        return self._checkpointer

    def _build_graph(self) -> Any:
        builder = StateGraph(AgentState)
        builder.add_node("intake", self._node_intake)
        builder.add_node("classify_intent", self._node_classify_intent)
        builder.add_node("retrieve_knowledge", self._node_retrieve_knowledge)
        builder.add_node("evaluate_policy", self._node_evaluate_policy)
        builder.add_node("human_approval", self._node_human_approval)
        builder.add_node("execute_mcp_action", self._node_execute_mcp_action)
        builder.add_node("record_result", self._node_record_result)

        builder.add_edge(START, "intake")
        builder.add_edge("intake", "classify_intent")
        builder.add_edge("classify_intent", "retrieve_knowledge")
        builder.add_edge("retrieve_knowledge", "evaluate_policy")
        builder.add_conditional_edges(
            "evaluate_policy",
            self._route_after_policy,
            {
                "human_approval": "human_approval",
                "record_result": "record_result",
            },
        )
        builder.add_conditional_edges(
            "human_approval",
            self._route_after_approval,
            {
                "execute_mcp_action": "execute_mcp_action",
                "record_result": "record_result",
            },
        )
        builder.add_edge("execute_mcp_action", "record_result")
        builder.add_edge("record_result", END)
        return builder.compile(checkpointer=self._checkpointer)

    def _append_trace(
        self,
        state: AgentState,
        *,
        node: str,
        outcome: str,
        details: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        events = list(state.get("trace_events", []))
        events.append(
            redact_sensitive_mapping(
                {
                    "correlation_id": state.get("correlation_id", ""),
                    "thread_id": state.get("thread_id", ""),
                    "node": node,
                    "outcome": outcome,
                    "details": details or {},
                }
            )
        )
        return events

    async def _node_intake(self, state: AgentState) -> dict[str, Any]:
        return {
            "status": "IN_PROGRESS",
            "trace_events": self._append_trace(
                state,
                node="intake",
                outcome="OK",
                details={"service_id": state["service_id"]},
            ),
        }

    async def _node_classify_intent(self, state: AgentState) -> dict[str, Any]:
        llm_resp = self._llm.generate(
            state["incident_query"],
            context={"service_id": state["service_id"]},
        )
        return {
            "classified_intent": llm_resp.content,
            "trace_events": self._append_trace(
                state,
                node="classify_intent",
                outcome="OK",
                details={"intent": llm_resp.content, "model_id": llm_resp.model_id},
            ),
        }

    async def _node_retrieve_knowledge(self, state: AgentState) -> dict[str, Any]:
        service_id = state["service_id"]
        chunks = self._retriever.retrieve(
            state["incident_query"],
            service_id=service_id,
            top_k=2,
        )
        ontology_owner = query_service_owner(self._ontology_graph, service_id) or {}
        ontology_deps = query_service_dependencies(self._ontology_graph, service_id)

        service_info = await self._registry_client.call_read_tool(
            "get_service",
            {"service_id": service_id},
        )
        mcp_owner = await self._registry_client.call_read_tool(
            "get_service_owner",
            {"service_id": service_id},
        )
        mcp_deps = await self._registry_client.call_read_tool(
            "get_service_dependencies",
            {"service_id": service_id},
        )

        ownership_info = {
            "ontology": ontology_owner,
            "mcp_registry": mcp_owner,
        }
        return {
            "retrieved_runbooks": [chunk.model_dump(mode="json") for chunk in chunks],
            "service_info": service_info if isinstance(service_info, dict) else {},
            "ownership_info": ownership_info,
            "dependencies": mcp_deps if isinstance(mcp_deps, list) else ontology_deps,
            "trace_events": self._append_trace(
                state,
                node="retrieve_knowledge",
                outcome="OK",
                details={
                    "runbook_ids": [c.document_id for c in chunks],
                    "ontology_team": ontology_owner.get("team_id"),
                },
            ),
        }

    async def _node_evaluate_policy(self, state: AgentState) -> dict[str, Any]:
        criticality_raw = str(state.get("service_info", {}).get("criticality", "MEDIUM"))
        decision = self._policy_evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role=state["actor_role"],
                action=ActionType.CREATE_INCIDENT,
                severity=IncidentSeverity(state["proposed_severity"]),
                service_criticality=ServiceCriticality(criticality_raw),
                human_approved=True,
                approval_ticket_id="PENDING-CHECK",
            )
        )
        proposed_action = {
            "service_id": state["service_id"],
            "title": f"{state['service_id']} {state['classified_intent']}".replace("_", " ")[:180],
            "description": state["incident_query"],
            "severity": state["proposed_severity"],
            "reported_by_role": state["actor_role"],
        }
        idempotency_key = f"idem-{state['thread_id']}-create-incident"
        return {
            "policy_decision": decision.model_dump(mode="json"),
            "proposed_action": proposed_action,
            "idempotency_key": idempotency_key,
            "approved": False,
            "trace_events": self._append_trace(
                state,
                node="evaluate_policy",
                outcome="OK" if decision.allowed else "DENIED",
                details={
                    "policy_allowed": decision.allowed,
                    "requires_escalation": decision.requires_escalation,
                    "requires_human_approval": decision.requires_human_approval,
                },
            ),
        }

    def _route_after_policy(self, state: AgentState) -> str:
        if state.get("policy_decision", {}).get("allowed"):
            return "human_approval"
        return "record_result"

    async def _node_human_approval(self, state: AgentState) -> dict[str, Any]:
        # Note: LangGraph restarts this node from the beginning upon Command(resume=...).
        # Perform zero mutating calls or side effects prior to interrupt().
        proposed = state["proposed_action"]
        action_digest = canonical_args_hash("create_incident", proposed)
        interrupt_payload = {
            "thread_id": state["thread_id"],
            "action": "create_incident",
            "service_id": state["service_id"],
            "severity": state["proposed_severity"],
            "requires_escalation": state.get("policy_decision", {}).get(
                "requires_escalation", False
            ),
            "action_digest": action_digest,
            "idempotency_key": state["idempotency_key"],
        }
        raw_resume = interrupt(interrupt_payload)
        approval = HumanApprovalInput.model_validate(raw_resume)

        if not approval.approved:
            return {
                "approved": False,
                "approval_payload": approval.model_dump(mode="json"),
                "approval_receipt": None,
                "trace_events": self._append_trace(
                    state,
                    node="human_approval",
                    outcome="REJECTED",
                    details={"approver_id": approval.approver_id},
                ),
            }

        if not approval.action_digest or not hmac.compare_digest(
            approval.action_digest, action_digest
        ):
            return {
                "approved": False,
                "approval_payload": approval.model_dump(mode="json"),
                "approval_receipt": None,
                "trace_events": self._append_trace(
                    state,
                    node="human_approval",
                    outcome="DIGEST_MISMATCH",
                    details={"reason": "Approval action_digest missing or does not match."},
                ),
            }

        ticket_id = (approval.approval_ticket_id or "").strip()
        criticality_raw = str(state.get("service_info", {}).get("criticality", "MEDIUM"))
        approver_decision = self._policy_evaluator.evaluate(
            PolicyEvaluationRequest(
                actor_role=approval.approver_role.value,
                action=ActionType.CREATE_INCIDENT,
                severity=IncidentSeverity(state["proposed_severity"]),
                service_criticality=ServiceCriticality(criticality_raw),
                human_approved=True,
                approval_ticket_id=ticket_id,
            )
        )
        if not approver_decision.allowed:
            return {
                "approved": False,
                "approval_payload": approval.model_dump(mode="json"),
                "approval_receipt": None,
                "trace_events": self._append_trace(
                    state,
                    node="human_approval",
                    outcome="DENIED",
                    details={"reason": approver_decision.reason},
                ),
            }

        receipt = issue_approval_receipt(
            tool_name="create_incident",
            payload=proposed,
            approver_id=approval.approver_id,
            approver_role=approval.approver_role,
            approval_ticket_id=ticket_id,
            signing_key=self._signing_key,
        )
        return {
            "approved": True,
            "approval_payload": approval.model_dump(mode="json"),
            "approval_receipt": receipt.model_dump(mode="json"),
            "trace_events": self._append_trace(
                state,
                node="human_approval",
                outcome="APPROVED",
                details={
                    "approver_id": approval.approver_id,
                    "receipt_id": receipt.receipt_id,
                },
            ),
        }

    def _route_after_approval(self, state: AgentState) -> str:
        if state.get("approved") and state.get("approval_receipt") is not None:
            return "execute_mcp_action"
        return "record_result"

    async def _node_execute_mcp_action(self, state: AgentState) -> dict[str, Any]:
        proposed = state["proposed_action"]
        receipt = state["approval_receipt"]
        if not isinstance(receipt, dict):
            raise WorkflowResumeError("Missing approval receipt before MCP write")

        result = await self._incident_client.call_write_tool(
            "create_incident",
            {
                "service_id": proposed["service_id"],
                "title": proposed["title"],
                "description": proposed["description"],
                "severity": proposed["severity"],
                "reported_by_role": proposed["reported_by_role"],
                "idempotency_key": state["idempotency_key"],
                "approval_receipt": receipt,
            },
        )
        return {
            "execution_result": result if isinstance(result, dict) else {"result": result},
            "trace_events": self._append_trace(
                state,
                node="execute_mcp_action",
                outcome="OK",
                details={
                    "tool": "create_incident",
                    "idempotency_key": state["idempotency_key"],
                },
            ),
        }

    async def _node_record_result(self, state: AgentState) -> dict[str, Any]:
        if not state.get("policy_decision", {}).get("allowed", False):
            final_status = "DENIED_BY_POLICY"
            summary = (
                f"Policy denied incident workflow: {state.get('policy_decision', {}).get('reason')}"
            )
        elif not state.get("approved", False):
            final_status = "REJECTED"
            summary = f"Human approval rejected or denied for service {state['service_id']}."
        else:
            final_status = "COMPLETED"
            exec_result = state.get("execution_result")
            inc_id = "unknown"
            if isinstance(exec_result, dict):
                incident_obj = exec_result.get("incident")
                if isinstance(incident_obj, dict):
                    inc_id = str(incident_obj.get("incident_id", "unknown"))
            summary = (
                f"Created incident {inc_id} for {state['service_id']} "
                f"(severity={state['proposed_severity']})."
            )

        return {
            "status": final_status,
            "final_summary": summary,
            "trace_events": self._append_trace(
                state,
                node="record_result",
                outcome=final_status,
                details={"status": final_status},
            ),
        }

    async def start_incident_workflow(
        self,
        *,
        thread_id: str | None = None,
        service_id: str,
        incident_query: str,
        actor_role: str,
        proposed_severity: IncidentSeverity = IncidentSeverity.SEV2,
    ) -> dict[str, Any]:
        """Start an incident triage run until completion or human-approval interrupt."""
        validated = IncidentRunRequest(
            thread_id=thread_id,
            service_id=service_id,
            incident_query=incident_query,
            actor_role=actor_role,
            proposed_severity=proposed_severity,
        )
        resolved_thread = validated.thread_id or f"thr-{uuid.uuid4().hex[:12]}"
        correlation_id = f"corr-{uuid.uuid4().hex[:12]}"
        config = {"configurable": {"thread_id": resolved_thread}}
        initial_state: AgentState = {
            "thread_id": resolved_thread,
            "correlation_id": correlation_id,
            "service_id": validated.service_id,
            "incident_query": validated.incident_query,
            "actor_role": validated.actor_role,
            "proposed_severity": validated.proposed_severity.value,
            "trace_events": [],
        }
        result = await self._graph.ainvoke(initial_state, config=config)
        snapshot = await self._graph.aget_state(config)
        pending_interrupts = [
            intr.value
            for task in getattr(snapshot, "tasks", ())
            for intr in getattr(task, "interrupts", ())
        ]
        if pending_interrupts:
            return redact_sensitive_mapping(
                {
                    "thread_id": resolved_thread,
                    "status": "AWAITING_APPROVAL",
                    "interrupt_payload": pending_interrupts[0],
                    "retrieved_runbooks": result.get("retrieved_runbooks", []),
                    "ownership_info": result.get("ownership_info", {}),
                    "policy_decision": result.get("policy_decision", {}),
                    "trace_events": result.get("trace_events", []),
                }
            )
        return redact_sensitive_mapping(
            {
                "thread_id": resolved_thread,
                "status": result.get("status", "COMPLETED"),
                "final_summary": result.get("final_summary", ""),
                "execution_result": result.get("execution_result"),
                "trace_events": result.get("trace_events", []),
            }
        )

    async def resume_incident_workflow(
        self,
        *,
        thread_id: str,
        approval: HumanApprovalInput,
    ) -> dict[str, Any]:
        """Resume an interrupted workflow strictly on the same thread_id."""
        config = {"configurable": {"thread_id": thread_id}}
        snapshot = await self._graph.aget_state(config)
        if not snapshot or not getattr(snapshot, "values", None):
            raise WorkflowResumeError(f"Unknown or expired thread_id: '{thread_id}'")
        if snapshot.values.get("thread_id") != thread_id:
            raise WorkflowResumeError(f"Thread state mismatch for '{thread_id}'")

        pending = [
            intr
            for task in getattr(snapshot, "tasks", ())
            for intr in getattr(task, "interrupts", ())
        ]
        if not pending:
            raise WorkflowResumeError(
                f"Thread '{thread_id}' is not currently paused at an approval interrupt"
            )

        resumed = await self._graph.ainvoke(
            Command(resume=approval.model_dump(mode="json")),
            config=config,
        )
        return redact_sensitive_mapping(
            {
                "thread_id": thread_id,
                "status": resumed.get("status", "COMPLETED"),
                "final_summary": resumed.get("final_summary", ""),
                "execution_result": resumed.get("execution_result"),
                "trace_events": resumed.get("trace_events", []),
            }
        )
