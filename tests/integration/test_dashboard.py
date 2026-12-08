"""Integration tests for the optional maintainer dashboard using mocked HTTP."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlparse

import pytest
from dashboard import (
    DashboardCollector,
    evaluate_eligibility,
    render_html_report,
    render_terminal_report,
)


def test_dashboard_collects_with_backoff_and_separates_verified_vs_estimated(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_mocked_token_value_12345")
    openssf_file = tmp_path / "criticality.json"
    openssf_file.write_text(json.dumps({"default_score": 0.4521}), encoding="utf-8")

    attempts: dict[str, int] = {}
    sleeps: list[float] = []
    seen_auth_headers: list[str] = []

    def mock_fetch(url: str, headers: Mapping[str, str]) -> tuple[int, Mapping[str, str], bytes]:
        if "Authorization" in headers:
            seen_auth_headers.append(headers["Authorization"])
        attempts[url] = attempts.get(url, 0) + 1

        if url == "https://api.github.com/repos/cloakline/cloakline":
            if attempts[url] == 1:
                return 429, {"Retry-After": "1"}, b'{"message":"rate limit"}'
            return (
                200,
                {},
                json.dumps(
                    {"stargazers_count": 140, "forks_count": 18, "open_issues_count": 5}
                ).encode("utf-8"),
            )

        if "contributors" in url:
            return 200, {}, json.dumps([{"login": f"u{i}"} for i in range(22)]).encode("utf-8")
        if "search/issues" in url:
            return 200, {}, json.dumps({"total_count": 104}).encode("utf-8")
        hostname = urlparse(url).hostname
        if hostname == "pypi.org":
            return 200, {}, json.dumps({"info": {"version": "0.1.0"}}).encode("utf-8")
        if hostname == "pypistats.org":
            return 200, {}, json.dumps({"data": {"last_month": 15200}}).encode("utf-8")
        return 404, {}, b"{}"

    collector = DashboardCollector(
        fetch_fn=mock_fetch,
        sleep_fn=sleeps.append,
    )
    metrics = collector.collect(
        repo="cloakline/cloakline",
        package_name="cloakline",
        github_username="maintainer",
        openssf_json_path=openssf_file,
        estimated_dependent_repos=60,
    )

    assert sleeps == [1.0]
    assert any(h == "Bearer ghp_mocked_token_value_12345" for h in seen_auth_headers)
    assert metrics.stars.status == "verified"
    assert metrics.stars.value == 140
    assert metrics.contributors_count.value == 22
    assert metrics.external_prs_merged.value == 104
    assert metrics.dependent_repos_count.status == "estimated"
    assert metrics.dependent_packages_count.status == "unavailable"
    assert metrics.openssf_criticality_score.status == "verified"

    summary = evaluate_eligibility(metrics)
    assert summary.met_count == 5
    # Category 1 combines verified pypistats + estimated dependents -> "estimated"
    assert summary.categories[0].verification == "estimated"
    assert summary.verified_count == 4

    terminal_out = render_terminal_report(metrics, summary)
    html_out = render_html_report(metrics, summary)
    assert "[VERIFIED]" in terminal_out
    assert "[ESTIMATED]" in terminal_out
    assert "ghp_mocked_token_value_12345" not in terminal_out
    assert "ghp_mocked_token_value_12345" not in html_out
    assert "badge-verified" in html_out
    assert "badge-estimated" in html_out


def test_dashboard_handles_unavailable_apis_and_escapes_html(tmp_path: Path) -> None:
    def failing_fetch(url: str, headers: Mapping[str, str]) -> tuple[int, Mapping[str, str], bytes]:
        del url, headers
        return 404, {}, b"{}"

    collector = DashboardCollector(fetch_fn=failing_fetch, sleep_fn=lambda _s: None)
    metrics = collector.collect(
        repo="<script>alert(1)</script>/repo",
        openssf_json_path=tmp_path / "missing.json",
    )
    summary = evaluate_eligibility(metrics)
    assert summary.met_count == 0
    assert summary.verified_count == 0

    rendered_html = render_html_report(metrics, summary)
    assert "<script>alert(1)</script>" not in rendered_html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in rendered_html
