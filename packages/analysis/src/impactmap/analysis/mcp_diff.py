"""Deterministic 5-category MCP tool schema compatibility classifier."""

from __future__ import annotations

from typing import Any

from impactmap.core.enums import CompatibilityClass

_ANNOTATION_KEY_ALIASES = {
    "read_only_hint": "readOnlyHint",
    "readOnlyHint": "readOnlyHint",
    "destructive_hint": "destructiveHint",
    "destructiveHint": "destructiveHint",
    "idempotent_hint": "idempotentHint",
    "idempotentHint": "idempotentHint",
    "open_world_hint": "openWorldHint",
    "openWorldHint": "openWorldHint",
}


def _normalize_annotations(raw_ann: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in raw_ann.items():
        if v is None:
            continue
        out[_ANNOTATION_KEY_ALIASES.get(str(k), str(k))] = v
    return out


def _normalize_types(prop_schema: dict[str, Any]) -> set[str]:
    raw_type = prop_schema.get("type")
    if isinstance(raw_type, str):
        return {raw_type}
    if isinstance(raw_type, list):
        return {str(t) for t in raw_type}
    any_of = prop_schema.get("anyOf")
    if isinstance(any_of, list):
        types: set[str] = set()
        for item in any_of:
            if isinstance(item, dict):
                types.update(_normalize_types(item))
        return types
    return set()


def classify_mcp_schema_change(
    base_payload: dict[str, Any] | None,
    candidate_payload: dict[str, Any] | None,
) -> tuple[CompatibilityClass, list[str]]:
    """Classify MCP tool/schema changes into 5 compatibility categories."""
    if base_payload is None and candidate_payload is not None:
        return CompatibilityClass.BACKWARD_COMPATIBLE, ["New MCP tool or schema added"]
    if base_payload is not None and candidate_payload is None:
        return CompatibilityClass.BREAKING, ["MCP tool or schema removed"]
    assert base_payload is not None and candidate_payload is not None

    base_ann = _normalize_annotations(base_payload.get("annotations") or {})
    cand_ann = _normalize_annotations(candidate_payload.get("annotations") or {})
    base_in = base_payload.get("input_schema") or {}
    cand_in = candidate_payload.get("input_schema") or {}
    base_out = base_payload.get("output_schema") or {}
    cand_out = candidate_payload.get("output_schema") or {}

    reasons: list[str] = []

    # 1. Check security-relevant annotation or additionalProperties relaxation first
    security_keys = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")
    for skey in security_keys:
        if base_ann.get(skey) != cand_ann.get(skey):
            reasons.append(
                f"Security annotation '{skey}' changed: "
                f"{base_ann.get(skey)!r} -> {cand_ann.get(skey)!r}"
            )
    if (
        base_in.get("additionalProperties") is False
        and cand_in.get("additionalProperties") is not False
    ):
        reasons.append("Input schema relaxed additionalProperties=false")
    if reasons:
        return CompatibilityClass.SECURITY_RELEVANT, reasons

    base_props: dict[str, Any] = dict(base_in.get("properties") or {})
    cand_props: dict[str, Any] = dict(cand_in.get("properties") or {})
    base_req = set(base_in.get("required") or [])
    cand_req = set(cand_in.get("required") or [])

    # 2. Check breaking input changes
    added_req = sorted(cand_req - base_req)
    if added_req:
        reasons.append(f"New required input parameter(s) added: {', '.join(added_req)}")

    removed_props = sorted(set(base_props) - set(cand_props))
    if removed_props:
        reasons.append(f"Existing input parameter(s) removed/renamed: {', '.join(removed_props)}")

    shared_props = sorted(set(base_props) & set(cand_props))
    tightened_constraints: list[str] = []
    relaxed_or_added_optional: list[str] = []

    for prop in shared_props:
        bp = base_props[prop] if isinstance(base_props[prop], dict) else {}
        cp = cand_props[prop] if isinstance(cand_props[prop], dict) else {}
        btypes = _normalize_types(bp)
        ctypes = _normalize_types(cp)
        if btypes and ctypes and not btypes.issubset(ctypes):
            reasons.append(
                f"Parameter '{prop}' type narrowed/incompatible: "
                f"{sorted(btypes)} -> {sorted(ctypes)}"
            )
        elif btypes and ctypes and btypes < ctypes:
            relaxed_or_added_optional.append(
                f"Parameter '{prop}' type widened: {sorted(btypes)} -> {sorted(ctypes)}"
            )

        if "enum" in bp and "enum" in cp:
            benum = set(bp["enum"])
            cenum = set(cp["enum"])
            if benum - cenum:
                reasons.append(
                    f"Parameter '{prop}' enum restricted "
                    f"(removed values: {sorted(map(str, benum - cenum))})"
                )
            elif cenum - benum:
                relaxed_or_added_optional.append(f"Parameter '{prop}' enum expanded")

        for bound_key, is_upper in (
            ("maxLength", True),
            ("maximum", True),
            ("minLength", False),
            ("minimum", False),
        ):
            if bound_key in bp and bound_key in cp:
                bval = bp[bound_key]
                cval = cp[bound_key]
                if isinstance(bval, int | float) and isinstance(cval, int | float):
                    if (is_upper and cval < bval) or (not is_upper and cval > bval):
                        tightened_constraints.append(
                            f"Parameter '{prop}' tightened '{bound_key}': {bval} -> {cval}"
                        )
                    elif (is_upper and cval > bval) or (not is_upper and cval < bval):
                        relaxed_or_added_optional.append(
                            f"Parameter '{prop}' relaxed '{bound_key}': {bval} -> {cval}"
                        )
            elif bound_key not in bp and bound_key in cp:
                tightened_constraints.append(f"Parameter '{prop}' added constraint '{bound_key}'")

        if bp.get("pattern") != cp.get("pattern") and "pattern" in cp:
            tightened_constraints.append(f"Parameter '{prop}' regex pattern changed")
        if bp.get("format") != cp.get("format") and "format" in cp:
            tightened_constraints.append(f"Parameter '{prop}' format constraint changed")

    if reasons:
        return CompatibilityClass.BREAKING, reasons

    # 3. Output schema breaking/narrowing checks -> POTENTIALLY_BREAKING
    base_out_props = set((base_out.get("properties") or {}).keys())
    cand_out_props = set((cand_out.get("properties") or {}).keys())
    if base_out_props - cand_out_props:
        tightened_constraints.append(
            f"Output schema removed field(s): {', '.join(sorted(base_out_props - cand_out_props))}"
        )
    if tightened_constraints:
        return CompatibilityClass.POTENTIALLY_BREAKING, tightened_constraints

    # 4. Backward-compatible additions / relaxations
    added_optional = sorted((set(cand_props) - set(base_props)) - cand_req)
    if added_optional:
        relaxed_or_added_optional.append(
            f"Added optional input parameter(s): {', '.join(added_optional)}"
        )
    removed_req = sorted(base_req - cand_req)
    if removed_req:
        relaxed_or_added_optional.append(
            f"Made required parameter(s) optional: {', '.join(removed_req)}"
        )
    if cand_out_props - base_out_props:
        relaxed_or_added_optional.append(
            f"Output schema added field(s): {', '.join(sorted(cand_out_props - base_out_props))}"
        )
    if relaxed_or_added_optional:
        return CompatibilityClass.BACKWARD_COMPATIBLE, relaxed_or_added_optional

    # 5. Description/title-only or canonical payload cosmetic edits
    return CompatibilityClass.METADATA_ONLY, [
        "Metadata (description/title/examples) updated without schema contract changes"
    ]
