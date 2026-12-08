"""Terminal and static HTML report generators for the maintainer dashboard."""

from __future__ import annotations

import argparse
import html
import sys
from collections.abc import Sequence
from pathlib import Path

from dashboard.collector import CollectedMetrics, DashboardCollector, MetricValue
from dashboard.eligibility import EligibilitySummary, evaluate_eligibility


def _fmt_metric(name: str, metric: MetricValue) -> str:
    val = metric.value if metric.value is not None else "N/A"
    badge = f"[{metric.status.upper()}]"
    note = f" ({metric.note})" if metric.note else ""
    return f"  - {name:<28} {val!s:<16} {badge:<13} src={metric.source}{note}"


def render_terminal_report(metrics: CollectedMetrics, summary: EligibilitySummary) -> str:
    """Render an ASCII/UTF-8 terminal summary with explicit verification tags."""
    lines = [
        f"cloakline Maintainer Dashboard — {metrics.repo} (PyPI: {metrics.package_name})",
        f"Collected at: {metrics.collected_at}",
        "",
        "Collected Metrics:",
        _fmt_metric("Stars", metrics.stars),
        _fmt_metric("Forks", metrics.forks),
        _fmt_metric("Open Issues", metrics.open_issues),
        _fmt_metric("Contributors", metrics.contributors_count),
        _fmt_metric("External Merged PRs", metrics.external_prs_merged),
        _fmt_metric("PyPI Version", metrics.pypi_version),
        _fmt_metric("PyPI Downloads (30d)", metrics.pypi_recent_downloads),
        _fmt_metric("Dependent Repos", metrics.dependent_repos_count),
        _fmt_metric("Dependent Packages", metrics.dependent_packages_count),
        _fmt_metric("OpenSSF Criticality", metrics.openssf_criticality_score),
        "",
        f"5-Category Tracker (Met: {summary.met_count}/5, Verified: {summary.verified_count}/5):",
    ]
    for cat in summary.categories:
        state = "MET" if cat.met else "PENDING"
        lines.append(
            f"  [{cat.category_id}] {cat.name}: {state} "
            f"[{cat.verification.upper()}] -> {cat.progress_label}"
        )
    return "\n".join(lines)


def render_html_report(metrics: CollectedMetrics, summary: EligibilitySummary) -> str:
    """Render a self-contained static HTML dashboard with escaped dynamic values."""
    metric_rows = [
        ("Stars", metrics.stars),
        ("Forks", metrics.forks),
        ("Open Issues", metrics.open_issues),
        ("Contributors", metrics.contributors_count),
        ("External Merged PRs", metrics.external_prs_merged),
        ("PyPI Version", metrics.pypi_version),
        ("PyPI Downloads (30d)", metrics.pypi_recent_downloads),
        ("Dependent Repos", metrics.dependent_repos_count),
        ("Dependent Packages", metrics.dependent_packages_count),
        ("OpenSSF Criticality", metrics.openssf_criticality_score),
    ]
    metric_html = "\n".join(
        f"<tr><td>{html.escape(label)}</td>"
        f"<td>{html.escape(str(m.value if m.value is not None else 'N/A'))}</td>"
        f"<td><span class='badge badge-{html.escape(m.status)}'>"
        f"{html.escape(m.status.upper())}</span></td>"
        f"<td>{html.escape(m.source)}</td></tr>"
        for label, m in metric_rows
    )

    cat_html = "\n".join(
        f"<tr><td>{c.category_id}</td>"
        f"<td>{html.escape(c.name)}</td>"
        f"<td>{html.escape(c.progress_label)}</td>"
        f"<td>{'MET' if c.met else 'PENDING'}</td>"
        f"<td><span class='badge badge-{html.escape(c.verification)}'>"
        f"{html.escape(c.verification.upper())}</span></td></tr>"
        for c in summary.categories
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>cloakline Maintainer Dashboard</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #1f2937; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; }}
    th, td {{ border: 1px solid #d1d5db; padding: 0.5rem 0.75rem; text-align: left; }}
    th {{ background: #f3f4f6; }}
    .badge {{ padding: 0.15rem 0.45rem; border-radius: 4px; font-size: 0.8rem; font-weight: 600; }}
    .badge-verified {{ background: #dcfce7; color: #166534; }}
    .badge-estimated {{ background: #fef3c7; color: #92400e; }}
    .badge-unavailable {{ background: #f3f4f6; color: #4b5563; }}
  </style>
</head>
<body>
  <h1>cloakline Maintainer Dashboard</h1>
  <p>
    Repository: <strong>{html.escape(metrics.repo)}</strong> |
    PyPI: <strong>{html.escape(metrics.package_name)}</strong> |
    Collected: {html.escape(metrics.collected_at)}
  </p>
  <h2>Collected Signals</h2>
  <table>
    <thead><tr><th>Metric</th><th>Value</th><th>Status</th><th>Source</th></tr></thead>
    <tbody>{metric_html}</tbody>
  </table>
  <h2>
    5-Category Eligibility Tracker
    (Met: {summary.met_count}/5, Verified: {summary.verified_count}/5)
  </h2>
  <table>
    <thead>
      <tr><th>#</th><th>Category</th><th>Progress</th><th>State</th><th>Verification</th></tr>
    </thead>
    <tbody>{cat_html}</tbody>
  </table>
</body>
</html>
"""


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for running the maintainer progress dashboard."""
    parser = argparse.ArgumentParser(description="cloakline Maintainer Progress Dashboard")
    parser.add_argument("--repo", default="cloakline/cloakline", help="GitHub owner/repo.")
    parser.add_argument("--package", default="cloakline", help="PyPI package name.")
    parser.add_argument(
        "--github-user", default=None, help="GitHub username for external PR count."
    )
    parser.add_argument("--openssf-json", default=None, help="Path to OpenSSF Criticality JSON.")
    parser.add_argument("--html-out", default=None, help="Optional path to write static HTML.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    collector = DashboardCollector()
    metrics = collector.collect(
        repo=args.repo,
        package_name=args.package,
        github_username=args.github_user,
        openssf_json_path=args.openssf_json,
    )
    summary = evaluate_eligibility(metrics)
    sys.stdout.write(render_terminal_report(metrics, summary) + "\n")
    if args.html_out:
        Path(args.html_out).write_text(render_html_report(metrics, summary), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
