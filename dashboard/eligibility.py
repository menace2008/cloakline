"""Honest 5-category eligibility tracker separating verified vs. estimated metrics."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from dashboard.collector import CollectedMetrics, MetricValue


@dataclass(frozen=True)
class CategoryStatus:
    """Evaluation status for one eligibility category."""

    category_id: int
    name: str
    progress_label: str
    met: bool
    verification: str  # "verified" | "estimated" | "unavailable"
    details: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize category status into a JSON-safe dictionary."""
        return {
            "category_id": self.category_id,
            "name": self.name,
            "progress_label": self.progress_label,
            "met": self.met,
            "verification": self.verification,
            "details": self.details,
        }


@dataclass(frozen=True)
class EligibilitySummary:
    """Aggregated eligibility report across all 5 tracked categories."""

    categories: tuple[CategoryStatus, ...]

    @property
    def verified_count(self) -> int:
        """Return count of categories backed by verified metrics."""
        return sum(1 for c in self.categories if c.verification == "verified")

    @property
    def met_count(self) -> int:
        """Return count of categories currently meeting their target threshold."""
        return sum(1 for c in self.categories if c.met)

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary into a JSON-safe dictionary."""
        return {
            "met_count": self.met_count,
            "verified_count": self.verified_count,
            "categories": [c.to_dict() for c in self.categories],
        }


def _combine_verification(*values: MetricValue) -> str:
    statuses = {v.status for v in values}
    if statuses == {"verified"}:
        return "verified"
    if "verified" in statuses or "estimated" in statuses:
        return "estimated"
    return "unavailable"


def evaluate_eligibility(
    metrics: CollectedMetrics,
    *,
    target_downloads: int = 10_000,
    target_dependent_repos: int = 50,
    target_external_prs: int = 100,
    target_contributors: int = 20,
    target_criticality: float = 0.4,
) -> EligibilitySummary:
    """Evaluate 5 adoption/contribution categories with strict verification labeling."""
    # Category 1: Package & repository adoption
    dl_val = metrics.pypi_recent_downloads.value
    dep_repos_val = metrics.dependent_repos_count.value
    c1_met = bool(
        isinstance(dl_val, int)
        and dl_val >= target_downloads
        and isinstance(dep_repos_val, int)
        and dep_repos_val >= target_dependent_repos
    )
    cat1 = CategoryStatus(
        category_id=1,
        name="Organic Package & Repository Adoption",
        progress_label=(
            f"downloads(30d)={dl_val if dl_val is not None else 'N/A'}/{target_downloads}, "
            f"dependents={dep_repos_val if dep_repos_val is not None else 'N/A'}/"
            f"{target_dependent_repos}"
        ),
        met=c1_met,
        verification=_combine_verification(
            metrics.pypi_recent_downloads,
            metrics.dependent_repos_count,
        ),
        details=(
            "PyPI stats come from pypistats; GitHub dependent counts require manual "
            "verification in the repository Dependency Graph."
        ),
    )

    # Category 2: Published package & repository traction
    stars_val = metrics.stars.value
    version_val = metrics.pypi_version.value
    c2_met = bool(
        isinstance(version_val, str)
        and version_val
        and isinstance(stars_val, int)
        and stars_val >= 100
    )
    cat2 = CategoryStatus(
        category_id=2,
        name="Published Release & Community Traction",
        progress_label=(
            f"pypi={version_val or 'unpublished'}, "
            f"stars={stars_val if stars_val is not None else 'N/A'}/100"
        ),
        met=c2_met,
        verification=_combine_verification(metrics.pypi_version, metrics.stars),
        details="Tracks verified PyPI release presence and GitHub repository traction.",
    )

    # Category 3: External PRs merged across upstream OSS repositories
    ext_prs = metrics.external_prs_merged.value
    c3_met = bool(isinstance(ext_prs, int) and ext_prs >= target_external_prs)
    cat3 = CategoryStatus(
        category_id=3,
        name="External Merged Pull Requests",
        progress_label=(
            f"merged_prs={ext_prs if ext_prs is not None else 'N/A'}/{target_external_prs}"
        ),
        met=c3_met,
        verification=metrics.external_prs_merged.status,
        details="Verified via GitHub Search API when github_username is provided.",
    )

    # Category 4: Unique external contributors
    contrib_val = metrics.contributors_count.value
    c4_met = bool(isinstance(contrib_val, int) and contrib_val >= target_contributors)
    cat4 = CategoryStatus(
        category_id=4,
        name="External Contributor Community",
        progress_label=(
            f"contributors={contrib_val if contrib_val is not None else 'N/A'}/"
            f"{target_contributors}"
        ),
        met=c4_met,
        verification=metrics.contributors_count.status,
        details="Tracks authenticated contributors returned by GitHub /contributors.",
    )

    # Category 5: OpenSSF Criticality Score
    score_val = metrics.openssf_criticality_score.value
    c5_met = bool(isinstance(score_val, (int, float)) and float(score_val) >= target_criticality)
    cat5 = CategoryStatus(
        category_id=5,
        name="OpenSSF Criticality Score",
        progress_label=(
            f"score={score_val if score_val is not None else 'N/A'}/{target_criticality}"
        ),
        met=c5_met,
        verification=metrics.openssf_criticality_score.status,
        details="Requires local OpenSSF Criticality Score CLI JSON export.",
    )

    return EligibilitySummary(categories=(cat1, cat2, cat3, cat4, cat5))
