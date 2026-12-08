# 12-Month External Open-Source Contribution Plan

This plan targets **100 legitimate, high-signal merged pull requests** across active Python, JavaScript, and TypeScript open-source repositories over 12 months (~8–9 merged PRs per month), supporting Category 3 while building authentic domain expertise.

## Strict Quality Guardrails

- **Zero spam or drive-by PRs**: Never submit typo-only, formatting-only, or unrequested AI-generated boilerplate PRs.
- **Issue-first & maintainer-respectful**: Read each repository's `CONTRIBUTING.md`, comment on open issues when appropriate, and keep diffs minimal and well-tested.
- **High-value problem domains**: Focus on areas directly aligned with `cloakline`'s engineering rigor:
  1. Log/URL/header credential & PII leakage fixes
  2. ReDoS / regex backtracking fixes & input-bounds guards
  3. Strict typing (`mypy` / `pyright` / TypeScript) & Python 3.10–3.13 compatibility fixes
  4. Missing edge-case unit/integration tests & CI workflow hardening (SHA pinning, least-privilege permissions)
  5. Optional companion integration guides/examples where maintainers welcome them

## Quarterly Cadence (100 Merged PRs Target)

| Quarter | Target PRs | Ecosystem Focus | Primary Contribution Types |
| ------- | ---------- | --------------- | -------------------------- |
| Q1 (Months 1–3) | 20 | Python stdlib-adjacent tools, CLIs, linters, logging utilities | Bug fixes, test coverage gaps, ReDoS/validation edge cases, CI permissions |
| Q2 (Months 4–6) | 25 | Web & HTTP clients (`httpx`, `starlette`, `fastapi`, `flask` plugins) | Header/URL sanitization fixes, async edge cases, typing strictness |
| Q3 (Months 7–9) | 30 | AI/LLM SDKs, agent frameworks, MCP servers (Python & TS/JS) | Tool-call logging safety, streaming edge cases, schema validation, docs |
| Q4 (Months 10–12) | 25 | Telemetry, workflow engines, JS/TS security & developer tooling | Redaction hooks, OpenTelemetry/Sentry fixes, security hardening |

## Weekly Execution Workflow

1. **Triage (2–3 hrs/week)**: Filter `good first issue`, `help wanted`, `bug`, and `security` across starred/targeted repositories.
2. **Reproduce First**: Write a failing test case locally before modifying implementation code.
3. **Verify Completely**: Run the upstream repository's exact test, lint, and type-check suite before opening the PR.
4. **Track Honestly**: Use `dashboard/collector.py` (`github_username=...`) to verify merged external PR counts directly from the GitHub Search API (`is:pr is:merged author:<user> -repo:<owner/repo>`).
