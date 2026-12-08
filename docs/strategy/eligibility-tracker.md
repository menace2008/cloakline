# 5-Category Eligibility Tracker

> **Integrity Notice**: `cloakline` is currently pre-launch in the local workspace and has **not** yet been published to GitHub or PyPI. All live external adoption, contributor, PR, and OpenSSF Criticality metrics below are **unverified / pending** until collected from live APIs after launch.

Use `python -m dashboard.report --repo <owner/repo> --package cloakline --github-user <user> --openssf-json <path>` to generate an automated report with strict `VERIFIED` vs. `ESTIMATED` vs. `UNAVAILABLE` labeling.

| Category | Signal / Target | Current Status | Verification State | Measurement Source |
| -------- | --------------- | -------------- | ------------------ | ------------------ |
| 1. Organic Package & Repository Adoption | PyPI 30d downloads (`>= 10,000`) & dependent repos/packages (`>= 50`) | Pre-launch (`0`) | `UNAVAILABLE` (not published) | `pypistats.org` + GitHub Dependency Graph (manual verification) |
| 2. Published Release & Community Traction | Published PyPI release & GitHub repository traction (`>= 100` stars) | Local `0.1.0` wheel verified | `UNAVAILABLE` (not published) | `pypi.org/pypi/cloakline/json` + GitHub REST `/repos` |
| 3. External Merged Pull Requests | `100` legitimate merged PRs across external OSS repos | `0` (plan initialized) | `UNAVAILABLE` | GitHub Search API (`is:pr is:merged author:<user> -repo:<repo>`) |
| 4. External Contributor Community | `20+` unique external contributors | `0` (backlog prepared) | `UNAVAILABLE` | GitHub REST `/repos/{owner}/{repo}/contributors` |
| 5. OpenSSF Criticality Score | Local CLI evaluation (`>= 0.40`) | Not run (repo not yet pushed) | `UNAVAILABLE` | Local `criticality_score` CLI JSON export |

## Updating This Tracker

1. Push the repository to GitHub and publish `v0.1.0` to PyPI per [Launch Guide](launch-guide.md).
2. Run the OpenSSF Criticality Score CLI locally and export JSON.
3. Execute `dashboard/report.py --html-out dashboard.html` with `GITHUB_TOKEN` exported in your shell environment to inspect live verified counts.
