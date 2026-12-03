"""Dependency graph analysis, MCP contract diffing, and impact traversal."""

from __future__ import annotations

from impactmap.analysis.change_detector import detect_snapshot_changes
from impactmap.analysis.impact_analyzer import ImpactAnalyzer
from impactmap.analysis.mcp_diff import classify_mcp_schema_change

__all__ = [
    "ImpactAnalyzer",
    "classify_mcp_schema_change",
    "detect_snapshot_changes",
]
