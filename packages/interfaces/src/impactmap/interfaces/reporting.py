"""Self-contained HTML (autoescape=True, CSP script-src 'none'), Markdown, and JSON reports."""

from __future__ import annotations

import json
from typing import Any

from impactmap.core.models import EvaluationRunRecord, ImpactReportRecord
from jinja2 import Environment, select_autoescape

_CSP_HEADER = (
    "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none';"
)

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta http-equiv="Content-Security-Policy" content="{{ csp }}">
  <title>Impact Map Report - {{ report.report_id }}</title>
  <style>
    :root {
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --bad: #ef4444;
      --accent: #38bdf8;
    }
    body {
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, sans-serif;
      background: var(--bg);
      color: var(--text);
      margin: 0;
      padding: 24px;
      line-height: 1.5;
    }
    .container { max-width: 1100px; margin: 0 auto; }
    h1, h2 { margin-top: 0; font-weight: 600; }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 18px 20px;
      margin-bottom: 18px;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 12px;
    }
    .metric {
      background: #0b1220;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
    }
    .metric-label { font-size: 12px; color: var(--muted); text-transform: uppercase; }
    .metric-val { font-size: 22px; font-weight: 700; margin-top: 4px; }
    .badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 600;
    }
    .pass { background: rgba(34, 197, 94, 0.2); color: #86efac; }
    .block { background: rgba(239, 68, 68, 0.2); color: #fca5a5; }
    .warn-badge { background: rgba(245, 158, 11, 0.2); color: #fcd34d; }
    .info-badge { background: rgba(56, 189, 248, 0.2); color: #7dd3fc; }
    table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 14px; }
    th, td {
      border-bottom: 1px solid var(--border);
      padding: 8px 10px;
      text-align: left;
      vertical-align: top;
    }
    th { color: var(--muted); font-weight: 600; }
    code {
      background: #0b1220;
      padding: 2px 5px;
      border-radius: 4px;
      font-size: 13px;
    }
    .muted { color: var(--muted); font-size: 13px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>Impact Map Change-Impact &amp; Validation Report</h1>
      <p class="muted">
        Report ID: <code>{{ report.report_id }}</code> |
        Base Snapshot: <code>{{ report.base_snapshot_id }}</code> |
        Candidate Snapshot: <code>{{ report.candidate_snapshot_id }}</code>
      </p>
      <p>
        Release Gate:
        {% if verdict == "PASSED" %}
          <span class="badge pass">[PASS] {{ verdict }}</span>
        {% else %}
          <span class="badge block">[BLOCKED] {{ verdict }}</span>
        {% endif %}
        {% if eval_run %}
          <span class="badge info-badge">Mode: {{ eval_run.mode.value }}</span>
        {% elif report.fallback_triggered %}
          <span class="badge warn-badge">Mode: FULL_SUITE_FALLBACK</span>
        {% else %}
          <span class="badge info-badge">Mode: SELECTIVE</span>
        {% endif %}
      </p>
      {% if report.fallback_triggered %}
        <p><span class="badge warn-badge">FALLBACK TRIGGERED</span> {{ report.fallback_reason }}</p>
      {% endif %}
    </div>

    <div class="card">
      <h2>Execution Summary</h2>
      <div class="grid">
        <div class="metric">
          <div class="metric-label">Changed Artifacts</div>
          <div class="metric-val">{{ report.changes | length }}</div>
        </div>
        <div class="metric">
          <div class="metric-label">Affected Workflows</div>
          <div class="metric-val">{{ report.affected_workflows | length }}</div>
        </div>
        <div class="metric">
          <div class="metric-label">Unaffected Workflows</div>
          <div class="metric-val">{{ report.unaffected_workflows | length }}</div>
        </div>
        <div class="metric">
          <div class="metric-label">Selected Tests</div>
          <div class="metric-val">{{ report.selected_eval_cases | length }}</div>
        </div>
        {% if eval_run %}
        <div class="metric">
          <div class="metric-label">Tests Executed (Pass/Fail)</div>
          <div class="metric-val">
            {{ eval_run.total_cases }} ({{ eval_run.passed_cases }}/{{ eval_run.failed_cases }})
          </div>
        </div>
        <div class="metric">
          <div class="metric-label">Test Reduction</div>
          <div class="metric-val">
            {% if eval_run.test_reduction_ratio is not none %}
              {{ "%.1f"|format(eval_run.test_reduction_ratio * 100) }}%
            {% else %}
              N/A
            {% endif %}
          </div>
        </div>
        {% endif %}
      </div>
    </div>

    <div class="card">
      <h2>Changed Artifacts &amp; Compatibility Classification</h2>
      {% if report.changes %}
      <table>
        <thead>
          <tr><th>Artifact</th><th>Kind</th><th>Compatibility</th><th>Summary</th></tr>
        </thead>
        <tbody>
          {% for chg in report.changes %}
          <tr>
            <td><code>{{ chg.artifact_key }}</code></td>
            <td>{{ chg.change_kind.value }}</td>
            <td><span class="badge info-badge">{{ chg.compatibility_class.value }}</span></td>
            <td>{{ chg.summary }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p class="muted">No changed artifacts detected.</p>
      {% endif %}
    </div>

    <div class="card">
      <h2>Workflow Impact Breakdown</h2>
      <p><strong>Direct Workflows:</strong>
        {% if report.direct_workflows %}
          {{ report.direct_workflows | join(", ") }}
        {% else %}None{% endif %}
      </p>
      <p><strong>Transitive Workflows:</strong>
        {% if report.transitive_workflows %}
          {{ report.transitive_workflows | join(", ") }}
        {% else %}None{% endif %}
      </p>
      <p><strong>Unaffected Workflows:</strong>
        {% if report.unaffected_workflows %}
          {{ report.unaffected_workflows | join(", ") }}
        {% else %}None{% endif %}
      </p>
    </div>

    <div class="card">
      <h2>Selected Evaluation Cases</h2>
      {% if report.selected_eval_cases %}
      <table>
        <thead>
          <tr><th>Case ID</th><th>Pytest Node ID</th><th>Covering Artifact</th><th>Reason</th></tr>
        </thead>
        <tbody>
          {% for sel in report.selected_eval_cases %}
          <tr>
            <td><code>{{ sel.eval_case_id }}</code></td>
            <td><code>{{ sel.pytest_nodeid }}</code></td>
            <td><code>{{ sel.covering_artifact_key }}</code></td>
            <td>{{ sel.reason }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
      {% else %}
      <p class="muted">No targeted evaluation cases matched.</p>
      {% endif %}
    </div>

    {% if eval_run and eval_run.failures %}
    <div class="card">
      <h2>Deterministic Failure Attribution ({{ eval_run.failures | length }})</h2>
      <table>
        <thead>
          <tr>
            <th>Case</th>
            <th>Root Cause (Broad / Status)</th>
            <th>Scope</th>
            <th>Confidence</th>
            <th>Contributing Causes</th>
            <th>Redacted Evidence</th>
            <th>Suggested Investigation</th>
          </tr>
        </thead>
        <tbody>
          {% for fail in eval_run.failures %}
          <tr>
            <td><code>{{ fail.eval_case_id }}</code></td>
            <td>
              <span class="badge block">{{ fail.root_cause_category.value }}</span>
              ({{ fail.broad_category.value }} / {{ fail.attribution_status.value }})
            </td>
            <td>
              wf=<code>{{ fail.workflow_artifact_key or "n/a" }}</code><br>
              node=<code>{{ fail.node_artifact_key or "n/a" }}</code>
            </td>
            <td>{{ "%.2f"|format(fail.confidence) }}</td>
            <td>
              {% if fail.contributing_causes %}
                {% for cc in fail.contributing_causes %}
                <div>
                  <code>{{ cc.root_cause_category.value }}</code>
                  ({{ "%.2f"|format(cc.confidence) }})
                </div>
                {% endfor %}
              {% else %}
                <span class="muted">none</span>
              {% endif %}
            </td>
            <td><code>{{ fail.evidence.get("error_summary", "") }}</code></td>
            <td>{{ fail.suggested_investigation }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
    {% endif %}

    {% if benchmark_summary %}
    <div class="card">
      <h2>Controlled Benchmark Metrics</h2>
      <table>
        <thead>
          <tr><th>Metric</th><th>Value</th></tr>
        </thead>
        <tbody>
          {% for k, v in benchmark_summary.items() %}
          <tr><td><code>{{ k }}</code></td><td>{{ v }}</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
    {% endif %}
  </div>
</body>
</html>
"""


def _verdict(report: ImpactReportRecord, eval_run: EvaluationRunRecord | None) -> str:
    if eval_run is not None:
        return "PASSED" if eval_run.gate_passed else "BLOCKED"
    if any(
        c.compatibility_class.value in {"BREAKING", "SECURITY_RELEVANT"} for c in report.changes
    ):
        return "BLOCKED"
    return "PASSED"


def render_html_report(
    report: ImpactReportRecord,
    eval_run: EvaluationRunRecord | None = None,
    *,
    benchmark_summary: dict[str, Any] | None = None,
) -> str:
    """Render a self-contained HTML report with Jinja2 autoescape=True and strict CSP."""
    env = Environment(
        autoescape=select_autoescape(["html", "xml"], default_for_string=True),
    )
    template = env.from_string(_HTML_TEMPLATE)
    return template.render(
        csp=_CSP_HEADER,
        report=report,
        eval_run=eval_run,
        verdict=_verdict(report, eval_run),
        benchmark_summary=benchmark_summary,
    )


def render_markdown_report(
    report: ImpactReportRecord,
    eval_run: EvaluationRunRecord | None = None,
) -> str:
    """Render concise ASCII Markdown report suitable for PR summaries."""
    verdict = _verdict(report, eval_run)
    lines = [
        "# Impact Map PR Impact & Validation Report",
        "",
        f"- Report ID: `{report.report_id}`",
        f"- Verdict: `[{verdict}]`",
        f"- Base Snapshot: `{report.base_snapshot_id}`",
        f"- Candidate Snapshot: `{report.candidate_snapshot_id}`",
        f"- Fallback Triggered: `{report.fallback_triggered}`",
    ]
    if report.fallback_reason:
        lines.append(f"- Fallback Reason: {report.fallback_reason}")
    lines.extend(
        [
            f"- Changed Artifacts: {len(report.changes)}",
            f"- Affected Workflows: {report.affected_workflows}",
            f"- Direct Workflows: {report.direct_workflows}",
            f"- Transitive Workflows: {report.transitive_workflows}",
            f"- Unaffected Workflows: {report.unaffected_workflows}",
            f"- Selected Evaluation Cases: {len(report.selected_eval_cases)}",
        ]
    )
    if report.changes:
        lines.append("- Change Details:")
        for chg in report.changes:
            lines.append(
                f"  - `{chg.artifact_key}` [{chg.change_kind.value} / "
                f"{chg.compatibility_class.value}]: {chg.summary}"
            )
    if report.selected_eval_cases:
        lines.append("- Selected Tests:")
        for sel in report.selected_eval_cases:
            lines.append(
                f"  - `{sel.eval_case_id}` (`{sel.pytest_nodeid}`, "
                f"cover=`{sel.covering_artifact_key}`): {sel.reason}"
            )
    if eval_run is not None:
        lines.extend(
            [
                f"- Execution Mode: `{eval_run.mode.value}`",
                f"- Cases: {eval_run.total_cases} "
                f"(passed={eval_run.passed_cases}, failed={eval_run.failed_cases})",
            ]
        )
        if eval_run.failures:
            lines.append("- Failures:")
            for f in eval_run.failures:
                contrib = ", ".join(
                    f"{c.root_cause_category.value}@{c.confidence:.2f}"
                    for c in f.contributing_causes
                )
                lines.append(
                    f"  - `{f.eval_case_id}` -> `{f.root_cause_category.value}` "
                    f"({f.broad_category.value}, status={f.attribution_status.value}, "
                    f"confidence={f.confidence:.2f}, wf={f.workflow_artifact_key}, "
                    f"node={f.node_artifact_key})"
                )
                if contrib:
                    lines.append(f"    - Contributing: {contrib}")
                lines.append(f"    - Investigation: {f.suggested_investigation}")
    return "\n".join(lines) + "\n"


def render_json_report(
    report: ImpactReportRecord,
    eval_run: EvaluationRunRecord | None = None,
) -> str:
    """Render machine-readable JSON impact + evaluation payload."""
    payload: dict[str, Any] = {
        "verdict": _verdict(report, eval_run),
        "impact_report": report.model_dump(mode="json"),
        "evaluation_run": eval_run.model_dump(mode="json") if eval_run else None,
    }
    return json.dumps(payload, indent=2, ensure_ascii=True)
