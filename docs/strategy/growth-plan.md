# 6–12 Month Growth & Adoption Plan

## Months 1–2: Launch, Dogfooding & Security Hygiene
- Publish `cloakline 0.1.0` on PyPI with OIDC Trusted Publishing and SLSA provenance attestations.
- Open the first 10–15 `good first issue` detector tickets from [Contributor Backlog](contributor-backlog.md).
- Run `bandit`, `CodeQL`, `pip-audit`, and OpenSSF Scorecard checks continuously on `main`.
- Publish an initial technical walkthrough showing ReDoS-safe redaction and zero-dependency ASGI/logging integration.

## Months 3–6: Dual Adoption Engine (Libraries + Apps)
- Ship `0.2.x` releases with JSON/TOML CLI config, streaming chunk redaction (`StreamRedactor`), and `.pre-commit-hooks.yaml`.
- Build small, clean companion examples or optional integrations for high-priority Tier 1–3 ecosystems (`structlog`, `loguru`, `FastAPI`, `httpx`, `OpenTelemetry`, `Sentry`, `PydanticAI`).
- Track monthly PyPI downloads and contributor growth via `dashboard/report.py`.

## Months 7–12: Community Scaling & v1.0 Stabilization
- Target 20+ unique external contributors via clear detector/adapter issues and timely PR reviews.
- Add pure-Python throughput optimizations (`PrefilterIndex`) and publish reproducible benchmarks.
- Freeze the v1.0.0 public API contract once real-world usage across logs, web middleware, and AI pipelines validates ergonomics.
