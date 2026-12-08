"""Optional Maintainer Progress Dashboard for cloakline."""

from __future__ import annotations

from dashboard.collector import CollectedMetrics, DashboardCollector, MetricValue
from dashboard.eligibility import CategoryStatus, EligibilitySummary, evaluate_eligibility
from dashboard.report import render_html_report, render_terminal_report

__all__ = [
    "CategoryStatus",
    "CollectedMetrics",
    "DashboardCollector",
    "EligibilitySummary",
    "MetricValue",
    "evaluate_eligibility",
    "render_html_report",
    "render_terminal_report",
]
