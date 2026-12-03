"""Two-phase recursive CTE impact analyzer with mandatory FULL_SUITE_FALLBACK."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from impactmap.analysis.change_detector import detect_snapshot_changes
from impactmap.core.enums import (
    ArtifactType,
    ChangeKind,
    CompatibilityClass,
    CoverageStatus,
    ImpactDepth,
    Provenance,
    RelationshipType,
)
from impactmap.core.models import (
    ChangeEventRecord,
    EvalSelectionItem,
    ImpactedArtifactItem,
    ImpactReportRecord,
    SnapshotDetail,
    StoredArtifactVersion,
)
from impactmap.core.storage import RegistryRepository
from sqlalchemy import bindparam, text

_STRUCTURAL_REVERSE_RELS = (
    RelationshipType.HAS_NODE.value,
    RelationshipType.CALLS.value,
    RelationshipType.RETRIEVES_FROM.value,
    RelationshipType.USES_PROMPT.value,
    RelationshipType.USES_ONTOLOGY.value,
)

_REVERSE_CLOSURE_SQL = text(
    """
WITH RECURSIVE impact_closure(
    version_id,
    hop_distance,
    path_guard,
    key_chain,
    prov_chain
) AS (
    SELECT
        av.id AS version_id,
        0 AS hop_distance,
        ',' || av.id || ',' AS path_guard,
        a.artifact_key AS key_chain,
        av.provenance AS prov_chain
    FROM artifact_versions av
    JOIN artifacts a ON a.id = av.artifact_id
    WHERE av.snapshot_id = :snapshot_id
      AND av.id IN :seed_ids

    UNION ALL

    SELECT
        src_av.id AS version_id,
        ic.hop_distance + 1 AS hop_distance,
        ic.path_guard || src_av.id || ',' AS path_guard,
        ic.key_chain || ' -> ' || src_a.artifact_key AS key_chain,
        ic.prov_chain || ',' || e.provenance AS prov_chain
    FROM impact_closure ic
    JOIN dependency_edges e
      ON e.snapshot_id = :snapshot_id
     AND e.target_artifact_version_id = ic.version_id
    JOIN artifact_versions src_av
      ON src_av.id = e.source_artifact_version_id
    JOIN artifacts src_a
      ON src_a.id = src_av.artifact_id
    WHERE e.relationship_type IN :rel_types
      AND ic.path_guard NOT LIKE '%,' || src_av.id || ',%'
      AND ic.hop_distance < 16
)
SELECT version_id, hop_distance, key_chain, prov_chain
FROM impact_closure
ORDER BY hop_distance ASC
"""
).bindparams(
    bindparam("seed_ids", expanding=True),
    bindparam("rel_types", expanding=True),
)

_CONTAINER_FORWARD_SQL = text(
    """
SELECT DISTINCT e.target_artifact_version_id
FROM dependency_edges e
WHERE e.snapshot_id = :snapshot_id
  AND e.source_artifact_version_id IN :seed_ids
  AND e.relationship_type IN ('CONTAINS', 'EXPOSES')
"""
).bindparams(bindparam("seed_ids", expanding=True))

_TOOL_REVERSE_FROM_SCHEMA_SQL = text(
    """
SELECT DISTINCT e.source_artifact_version_id
FROM dependency_edges e
WHERE e.snapshot_id = :snapshot_id
  AND e.target_artifact_version_id IN :seed_ids
  AND e.relationship_type = 'EXPOSES'
"""
).bindparams(bindparam("seed_ids", expanding=True))


class ImpactAnalyzer:
    """Computes direct/transitive impact closure, evaluation selection, and fallback gates."""

    def __init__(self, repository: RegistryRepository) -> None:
        self._repo = repository

    def analyze_snapshots(
        self,
        *,
        base_snapshot_id: str,
        candidate_snapshot_id: str,
        changed_files: list[str] | None = None,
        persist: bool = True,
    ) -> ImpactReportRecord:
        """Analyze impact between base and candidate snapshots via CTE graph traversal."""
        base = self._repo.get_snapshot(base_snapshot_id)
        candidate = self._repo.get_snapshot(candidate_snapshot_id)

        changes, unmapped_files = detect_snapshot_changes(
            base, candidate, changed_files=changed_files
        )

        cand_by_id: dict[str, StoredArtifactVersion] = {
            a.version_id: a for a in candidate.artifacts
        }
        cand_by_key: dict[str, StoredArtifactVersion] = {
            a.artifact_key: a for a in candidate.artifacts
        }

        seed_ids: list[str] = []
        for chg in changes:
            if chg.candidate_version_id is not None:
                seed_ids.append(chg.candidate_version_id)

        # Also handle REMOVED artifacts by tracing dependents in base snapshot and mapping keys
        removed_workflow_keys: set[str] = set()
        removed_ids = [
            chg.base_version_id
            for chg in changes
            if chg.change_kind == ChangeKind.REMOVED and chg.base_version_id is not None
        ]
        if removed_ids:
            base_rows = self._run_reverse_cte(base_snapshot_id, removed_ids)
            base_by_id = {a.version_id: a for a in base.artifacts}
            for ver_id, _dist, _keys, _provs in base_rows:
                art = base_by_id.get(ver_id)
                if art is None:
                    continue
                if art.artifact_type == ArtifactType.WORKFLOW:
                    removed_workflow_keys.add(art.artifact_key)
                cand_match = cand_by_key.get(art.artifact_key)
                if cand_match is not None:
                    seed_ids.append(cand_match.version_id)

        server_seed_ids = [
            chg.candidate_version_id
            for chg in changes
            if chg.candidate_version_id is not None
            and chg.artifact_type == ArtifactType.MCP_SERVER
            and chg.change_kind in {ChangeKind.ADDED, ChangeKind.MODIFIED}
        ]

        # Expand MCP_SERVER (server-level change only) -> MCP_TOOL, and TOOL_SCHEMA -> MCP_TOOL
        if seed_ids:
            with self._repo.session_scope() as session:
                forward_rows = (
                    session.execute(
                        _CONTAINER_FORWARD_SQL,
                        {
                            "snapshot_id": candidate_snapshot_id,
                            "seed_ids": list(set(server_seed_ids)),
                        },
                    ).all()
                    if server_seed_ids
                    else []
                )
                reverse_schema_rows = session.execute(
                    _TOOL_REVERSE_FROM_SCHEMA_SQL,
                    {"snapshot_id": candidate_snapshot_id, "seed_ids": list(set(seed_ids))},
                ).all()
            for (tgt_id,) in forward_rows:
                seed_ids.append(str(tgt_id))
            for (src_id,) in reverse_schema_rows:
                seed_ids.append(str(src_id))

        best_by_version: dict[str, tuple[int, list[str], list[Provenance]]] = {}
        if seed_ids:
            cte_rows = self._run_reverse_cte(candidate_snapshot_id, list(set(seed_ids)))
            for ver_id, dist, key_chain_str, prov_chain_str in cte_rows:
                ver_key = str(ver_id)
                dist_int = int(dist)
                keys = [k.strip() for k in str(key_chain_str).split("->")]
                provs = [Provenance(p.strip()) for p in str(prov_chain_str).split(",")]
                prev = best_by_version.get(ver_key)
                if prev is None or dist_int < prev[0]:
                    best_by_version[ver_key] = (dist_int, keys, provs)

        impacted_items: list[ImpactedArtifactItem] = []
        for ver_id, (dist_int, keys, provs) in sorted(
            best_by_version.items(), key=lambda kv: (kv[1][0], kv[0])
        ):
            art = cand_by_id.get(ver_id)
            if art is None:
                continue
            depth = ImpactDepth.DIRECT if dist_int <= 1 else ImpactDepth.TRANSITIVE
            impacted_items.append(
                ImpactedArtifactItem(
                    artifact_key=art.artifact_key,
                    artifact_type=art.artifact_type,
                    display_name=art.display_name,
                    depth=depth,
                    hop_distance=dist_int,
                    dependency_path=keys,
                    provenance_chain=provs,
                    coverage_status=art.coverage_status,
                )
            )

        all_workflows = sorted(
            a.artifact_key for a in candidate.artifacts if a.artifact_type == ArtifactType.WORKFLOW
        )
        direct_wf_set: set[str] = set()
        transitive_wf_set: set[str] = set()
        for item in impacted_items:
            if item.artifact_type == ArtifactType.WORKFLOW:
                if item.depth == ImpactDepth.DIRECT:
                    direct_wf_set.add(item.artifact_key)
                else:
                    transitive_wf_set.add(item.artifact_key)
        for rwf in removed_workflow_keys:
            if rwf in all_workflows:
                direct_wf_set.add(rwf)

        transitive_wf_set -= direct_wf_set
        affected_workflows = sorted(direct_wf_set | transitive_wf_set)
        unaffected_workflows = sorted(set(all_workflows) - set(affected_workflows))

        # Phase 2: Forward COVERED_BY selection from all impacted artifact version IDs
        selected_eval_cases = self._select_eval_cases(
            candidate, set(best_by_version.keys()), changes
        )

        covered_impacted_keys = {sel.covering_artifact_key for sel in selected_eval_cases}
        uncovered_workflows = self._find_uncovered_workflows(
            candidate=candidate,
            affected_workflows=affected_workflows,
            impacted_keys={item.artifact_key for item in impacted_items},
            covered_impacted_keys=covered_impacted_keys,
        )

        # Conservative FULL_SUITE_FALLBACK decision (ADR-006)
        fallback_triggered, fallback_reason = self._evaluate_fallback(
            candidate=candidate,
            changes=changes,
            impacted_items=impacted_items,
            unmapped_files=unmapped_files,
            affected_workflows=affected_workflows,
            uncovered_workflows=uncovered_workflows,
        )

        report = ImpactReportRecord(
            report_id=str(uuid.uuid4()),
            base_snapshot_id=base_snapshot_id,
            candidate_snapshot_id=candidate_snapshot_id,
            changes=changes,
            impacted_items=impacted_items,
            affected_workflows=affected_workflows,
            unaffected_workflows=unaffected_workflows,
            direct_workflows=sorted(direct_wf_set),
            transitive_workflows=sorted(transitive_wf_set),
            fallback_triggered=fallback_triggered,
            fallback_reason=fallback_reason,
            unmapped_changed_files=unmapped_files,
            warnings=list(candidate.snapshot.discovery_warnings),
            selected_eval_cases=selected_eval_cases,
            created_at=datetime.now(tz=UTC),
        )
        if persist:
            self._repo.save_impact_report(report)
        return report

    def _run_reverse_cte(
        self, snapshot_id: str, seed_ids: list[str]
    ) -> list[tuple[str, int, str, str]]:
        with self._repo.session_scope() as session:
            rows = session.execute(
                _REVERSE_CLOSURE_SQL,
                {
                    "snapshot_id": snapshot_id,
                    "seed_ids": seed_ids,
                    "rel_types": list(_STRUCTURAL_REVERSE_RELS),
                },
            ).all()
        return [(str(r[0]), int(r[1]), str(r[2]), str(r[3])) for r in rows]

    def _select_eval_cases(
        self,
        candidate: SnapshotDetail,
        impacted_version_ids: set[str],
        changes: list[ChangeEventRecord],
    ) -> list[EvalSelectionItem]:
        cand_by_id = {a.version_id: a for a in candidate.artifacts}
        selected_by_id: dict[str, EvalSelectionItem] = {}
        changed_summary = (
            ", ".join(f"{c.artifact_key} ({c.compatibility_class.value})" for c in changes[:3])
            or "snapshot change"
        )
        for edge in candidate.edges:
            if edge.relationship_type != RelationshipType.COVERED_BY:
                continue
            if edge.source_version_id not in impacted_version_ids:
                continue
            eval_art = cand_by_id.get(edge.target_version_id)
            if eval_art is None:
                continue
            nodeid = str(
                eval_art.structured_payload.get("pytest_nodeid")
                or edge.evidence.get("pytest_nodeid")
                or eval_art.artifact_key
            )
            eval_id = eval_art.display_name
            if eval_id not in selected_by_id:
                selected_by_id[eval_id] = EvalSelectionItem(
                    eval_case_id=eval_id,
                    pytest_nodeid=nodeid,
                    covering_artifact_key=edge.source_key,
                    reason=(
                        f"Covers impacted artifact '{edge.source_key}' "
                        f"triggered by {changed_summary}"
                    ),
                )
        return sorted(selected_by_id.values(), key=lambda item: item.eval_case_id)

    def _find_uncovered_workflows(
        self,
        *,
        candidate: SnapshotDetail,
        affected_workflows: list[str],
        impacted_keys: set[str],
        covered_impacted_keys: set[str],
    ) -> list[str]:
        forward_adj: dict[str, list[str]] = {}
        for edge in candidate.edges:
            if (
                edge.relationship_type.value in _STRUCTURAL_REVERSE_RELS
                or edge.relationship_type
                in {
                    RelationshipType.CONTAINS,
                    RelationshipType.EXPOSES,
                }
            ):
                forward_adj.setdefault(edge.source_key, []).append(edge.target_key)

        uncovered: list[str] = []
        for wf_key in affected_workflows:
            visited: set[str] = {wf_key}
            queue: list[str] = [wf_key]
            wf_covered = False
            while queue:
                curr = queue.pop(0)
                if curr in impacted_keys and curr in covered_impacted_keys:
                    wf_covered = True
                    break
                for nxt in forward_adj.get(curr, []):
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append(nxt)
            if not wf_covered:
                uncovered.append(wf_key)
        return uncovered

    def _evaluate_fallback(
        self,
        *,
        candidate: SnapshotDetail,
        changes: list[ChangeEventRecord],
        impacted_items: list[ImpactedArtifactItem],
        unmapped_files: list[str],
        affected_workflows: list[str],
        uncovered_workflows: list[str],
    ) -> tuple[bool, str | None]:
        reasons: list[str] = []
        if unmapped_files:
            reasons.append(f"Unmapped or global shared files modified: {', '.join(unmapped_files)}")
        partial_items = [
            item.artifact_key
            for item in impacted_items
            if item.coverage_status != CoverageStatus.COMPLETE
        ]
        if partial_items:
            reasons.append(
                "Impacted artifacts have partial/unverified static coverage: "
                f"{', '.join(partial_items)}"
            )
        elif (
            changes
            and candidate.snapshot.coverage_status != CoverageStatus.COMPLETE
            and any(
                c.compatibility_class
                not in {CompatibilityClass.METADATA_ONLY, CompatibilityClass.CONTENT_ONLY}
                for c in changes
            )
        ):
            reasons.append(
                "Candidate snapshot has PARTIAL static discovery coverage during structural change"
            )
        if affected_workflows and uncovered_workflows:
            reasons.append(
                "Impacted workflow(s) have no mapped COVERED_BY evaluation cases: "
                f"{', '.join(uncovered_workflows)}"
            )

        if reasons:
            return True, "; ".join(reasons)
        return False, None
