"""Rate-limit-aware GitHub, PyPI/pypistats, and local OpenSSF Criticality collector."""

from __future__ import annotations

import datetime
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cloakline.exceptions import CloaklineError

FetchFn = Callable[[str, Mapping[str, str]], tuple[int, Mapping[str, str], bytes]]


@dataclass(frozen=True)
class MetricValue:
    """Single collected metric tagged with explicit verification provenance."""

    value: Any
    status: str  # "verified" | "estimated" | "unavailable"
    source: str
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize metric into JSON-safe dictionary."""
        return {
            "value": self.value,
            "status": self.status,
            "source": self.source,
            "note": self.note,
        }


@dataclass(frozen=True)
class CollectedMetrics:
    """Snapshot of repository, package, and criticality signals."""

    repo: str
    package_name: str
    collected_at: str
    stars: MetricValue
    forks: MetricValue
    open_issues: MetricValue
    contributors_count: MetricValue
    external_prs_merged: MetricValue
    pypi_version: MetricValue
    pypi_recent_downloads: MetricValue
    dependent_repos_count: MetricValue
    dependent_packages_count: MetricValue
    openssf_criticality_score: MetricValue


def _default_https_fetch(
    url: str, headers: Mapping[str, str]
) -> tuple[int, Mapping[str, str], bytes]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise CloaklineError(f"Refusing non-HTTPS URL: {url!r}")
    req = urllib.request.Request(url, headers=dict(headers), method="GET")  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310  # nosec B310
            return int(resp.status), dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read() if exc.fp is not None else b""
        return int(exc.code), dict(exc.headers.items()) if exc.headers else {}, body


class DashboardCollector:
    """Collect verified GitHub, PyPI, and local OpenSSF metrics with backoff."""

    def __init__(
        self,
        *,
        github_token_env: str = "GITHUB_TOKEN",  # noqa: S107 - env var name, not a secret
        max_retries: int = 3,
        base_backoff_seconds: float = 1.0,
        fetch_fn: FetchFn | None = None,
        sleep_fn: Callable[[float], None] | None = None,
    ) -> None:
        self._github_token_env = github_token_env
        self._max_retries = max_retries
        self._base_backoff_seconds = base_backoff_seconds
        self._fetch_fn: FetchFn = fetch_fn or _default_https_fetch
        self._sleep_fn: Callable[[float], None] = sleep_fn or time.sleep

    def _github_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "cloakline-maintainer-dashboard/0.1",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        token = os.environ.get(self._github_token_env)
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _compute_retry_delay(self, headers: Mapping[str, str], attempt: int) -> float:
        lowered = {k.lower(): v for k, v in headers.items()}
        retry_after = lowered.get("retry-after")
        if retry_after and retry_after.isdigit():
            return min(60.0, float(int(retry_after)))
        remaining = lowered.get("x-ratelimit-remaining")
        reset_ts = lowered.get("x-ratelimit-reset")
        if remaining == "0" and reset_ts and reset_ts.isdigit():
            delta = max(0.0, float(int(reset_ts)) - time.time())
            return min(60.0, delta + 1.0)
        return float(min(30.0, self._base_backoff_seconds * (2.0**attempt)))

    def _get_json(self, url: str, headers: Mapping[str, str]) -> Any | None:
        for attempt in range(self._max_retries):
            status, resp_headers, body = self._fetch_fn(url, headers)
            if status == 200:
                return json.loads(body.decode("utf-8", errors="replace"))
            if status in {403, 429, 500, 502, 503} and attempt < self._max_retries - 1:
                self._sleep_fn(self._compute_retry_delay(resp_headers, attempt))
                continue
            return None
        return None

    @staticmethod
    def load_openssf_criticality(json_path: Path | str | None) -> MetricValue:
        """Read a local OpenSSF Criticality Score JSON report without fabricating data."""
        if json_path is None:
            return MetricValue(
                value=None,
                status="unavailable",
                source="openssf-criticality-score (local)",
                note="No local criticality JSON path supplied.",
            )
        path = Path(json_path)
        if not path.exists():
            return MetricValue(
                value=None,
                status="unavailable",
                source=str(path),
                note="Criticality JSON file not found.",
            )
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return MetricValue(
                value=None,
                status="unavailable",
                source=str(path),
                note=f"Failed to parse criticality JSON: {exc}",
            )
        score = payload.get("default_score", payload.get("criticality_score"))
        if isinstance(score, (int, float)):
            return MetricValue(
                value=round(float(score), 4),
                status="verified",
                source=f"local:{path.name}",
            )
        return MetricValue(
            value=None,
            status="unavailable",
            source=str(path),
            note="Criticality score field missing from JSON.",
        )

    def collect(
        self,
        *,
        repo: str,
        package_name: str = "cloakline",
        github_username: str | None = None,
        openssf_json_path: Path | str | None = None,
        estimated_dependent_repos: int | None = None,
        estimated_dependent_packages: int | None = None,
    ) -> CollectedMetrics:
        """Collect metrics across GitHub REST API, PyPI/pypistats, and local OpenSSF JSON."""
        gh_headers = self._github_headers()
        repo_data = self._get_json(f"https://api.github.com/repos/{repo}", gh_headers)
        contributors_data = self._get_json(
            f"https://api.github.com/repos/{repo}/contributors?per_page=100&anon=false",
            gh_headers,
        )

        if isinstance(repo_data, dict):
            stars = MetricValue(
                int(repo_data.get("stargazers_count", 0)),
                "verified",
                f"github:{repo}",
            )
            forks = MetricValue(int(repo_data.get("forks_count", 0)), "verified", f"github:{repo}")
            open_issues = MetricValue(
                int(repo_data.get("open_issues_count", 0)),
                "verified",
                f"github:{repo}",
            )
        else:
            stars = MetricValue(None, "unavailable", f"github:{repo}", "GitHub repo unavailable")
            forks = MetricValue(None, "unavailable", f"github:{repo}", "GitHub repo unavailable")
            open_issues = MetricValue(
                None, "unavailable", f"github:{repo}", "GitHub repo unavailable"
            )

        if isinstance(contributors_data, list):
            contributors_count = MetricValue(
                len(contributors_data),
                "verified",
                f"github:{repo}/contributors",
            )
        else:
            contributors_count = MetricValue(
                None,
                "unavailable",
                f"github:{repo}/contributors",
                "Contributors list unavailable",
            )

        if github_username:
            query = urllib.parse.quote(f"is:pr is:merged author:{github_username} -repo:{repo}")
            search_data = self._get_json(
                f"https://api.github.com/search/issues?q={query}&per_page=1",
                gh_headers,
            )
            if isinstance(search_data, dict) and isinstance(search_data.get("total_count"), int):
                external_prs_merged = MetricValue(
                    int(search_data["total_count"]),
                    "verified",
                    "github:search/issues",
                )
            else:
                external_prs_merged = MetricValue(
                    None,
                    "unavailable",
                    "github:search/issues",
                    "PR search unavailable",
                )
        else:
            external_prs_merged = MetricValue(
                None,
                "unavailable",
                "github:search/issues",
                "No github_username provided",
            )

        pypi_data = self._get_json(f"https://pypi.org/pypi/{package_name}/json", {})
        if isinstance(pypi_data, dict) and isinstance(pypi_data.get("info"), dict):
            pypi_version = MetricValue(
                str(pypi_data["info"].get("version", "")),
                "verified",
                f"pypi:{package_name}",
            )
        else:
            pypi_version = MetricValue(
                None, "unavailable", f"pypi:{package_name}", "PyPI JSON unavailable"
            )

        stats_data = self._get_json(
            f"https://pypistats.org/api/packages/{package_name}/recent",
            {},
        )
        if isinstance(stats_data, dict) and isinstance(stats_data.get("data"), dict):
            last_month = stats_data["data"].get("last_month")
            pypi_recent_downloads = MetricValue(
                int(last_month) if isinstance(last_month, int) else None,
                "verified" if isinstance(last_month, int) else "unavailable",
                f"pypistats:{package_name}",
            )
        else:
            pypi_recent_downloads = MetricValue(
                None,
                "unavailable",
                f"pypistats:{package_name}",
                "pypistats unavailable",
            )

        # GitHub REST API does not expose dependency graph counts directly.
        dependent_repos_count = (
            MetricValue(
                estimated_dependent_repos,
                "estimated",
                "manual_input",
                "GitHub REST API does not expose dependency graph totals.",
            )
            if estimated_dependent_repos is not None
            else MetricValue(
                None,
                "unavailable",
                "github:dependency-graph",
                "Not exposed by GitHub REST API.",
            )
        )
        dependent_packages_count = (
            MetricValue(
                estimated_dependent_packages,
                "estimated",
                "manual_input",
                "GitHub REST API does not expose dependent package totals.",
            )
            if estimated_dependent_packages is not None
            else MetricValue(
                None,
                "unavailable",
                "github:dependency-graph",
                "Not exposed by GitHub REST API.",
            )
        )

        openssf_score = self.load_openssf_criticality(openssf_json_path)

        return CollectedMetrics(
            repo=repo,
            package_name=package_name,
            collected_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            stars=stars,
            forks=forks,
            open_issues=open_issues,
            contributors_count=contributors_count,
            external_prs_merged=external_prs_merged,
            pypi_version=pypi_version,
            pypi_recent_downloads=pypi_recent_downloads,
            dependent_repos_count=dependent_repos_count,
            dependent_packages_count=dependent_packages_count,
            openssf_criticality_score=openssf_score,
        )
