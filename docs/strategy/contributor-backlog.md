# 45-Issue Contributor Backlog & Community Growth Playbook

This backlog structures 45 self-contained, testable issues across three difficulty tiers to welcome external contributors organically.

---

## Beginner Issues (20 `good first issue` Detectors & Validators)

1. `feat(detectors)`: Add Twilio Account SID (`AC...`) & Auth Token detector with unit tests.
2. `feat(detectors)`: Add SendGrid API key (`SG.<22>.<43>`) detector with synthetic fixtures.
3. `feat(detectors)`: Add Hugging Face Hub token (`hf_...`) detector.
4. `feat(detectors)`: Add PyPI API token (`pypi-...`) detector.
5. `feat(detectors)`: Add npm automation/granular token (`npm_...`) detector.
6. `feat(detectors)`: Add Discord bot token & webhook URL detector.
7. `feat(detectors)`: Add Telegram Bot API token (`<digits>:<35-char>`) detector.
8. `feat(detectors)`: Add DigitalOcean PAT/OAuth/refresh token (`dop_v1_`, `doo_v1_`, `dor_v1_`) detectors.
9. `feat(detectors)`: Add Cloudflare API token / Global API key context-gated detector.
10. `feat(detectors)`: Add Databricks personal access token (`dapi...`) detector.
11. `feat(detectors)`: Add Mailgun API key (`key-...`) context-gated detector.
12. `feat(detectors)`: Add Shopify access/shared secret token (`shpat_`, `shpss_`, `shppa_`) detectors.
13. `feat(detectors)`: Add HashiCorp Vault token (`hvs.`, `hvb.`, `hvr.`) detector.
14. `feat(detectors)`: Add UK National Insurance Number (NINO) format-validated detector.
15. `feat(detectors)`: Add Canadian Social Insurance Number (SIN) Luhn-validated detector.
16. `feat(detectors)`: Add French NIR / INSEE number mod-97 validated detector.
17. `feat(detectors)`: Add German Steuer-ID (11-digit ISO 7064 mod-11,10) validator & detector.
18. `feat(detectors)`: Add Brazilian CPF (11-digit mod-11 double check digit) validator & detector.
19. `feat(detectors)`: Add MAC address (`XX:XX:XX:XX:XX:XX`) detector under `strict` profile.
20. `docs(examples)`: Add runnable Django `SafeExceptionReporterFilter` integration example.

---

## Intermediate Issues (15 Adapters, CLI & Policy Enhancements)

21. `feat(cli)`: Add `--config` JSON policy file loader (`cloakline.json`) for `scrub`, `scan`, and `check`.
22. `feat(cli)`: Add `--exclude` glob pattern flag to `cloakline scan` and `cloakline check`.
23. `feat(cli)`: Support `.cloaklineignore` file patterns in directory scans.
24. `feat(cli)`: Add `--diff` dry-run preview mode to `cloakline scrub` (showing redacted output without raw secrets).
25. `feat(adapters)`: Add duck-typed OpenTelemetry `SpanProcessor` / log attribute sanitizer helper.
26. `feat(adapters)`: Add duck-typed Sentry `before_send` & `before_breadcrumb` scrubber helper.
27. `feat(adapters)`: Add `httpx` / `requests` sanitized debug-logging hook examples & helpers.
28. `feat(walker)`: Support `collections.deque`, `OrderedDict`, and `UserDict` cleanly with type preservation.
29. `feat(walker)`: Support `zoneinfo.ZoneInfo` and `ipaddress.IPv4Address` / `IPv6Address` passthrough/scrubbing options.
30. `feat(actions)`: Add format-preserving partial mask for phone numbers (`+1 (***) ***-0199`) and SSNs (`***-**-6789`).
31. `feat(actions)`: Add `TemplateAction` supporting `{label}`, `{fingerprint}`, and `{length}` placeholders.
32. `feat(detectors)`: Add context-gated database connection string password detector outside full URLs (e.g. DSN `Password=...;`).
33. `feat(cli)`: Support scanning `git diff` / staged files (`--staged` or `--git-diff`) for pre-commit hooks.
34. `ci(hooks)`: Add `.pre-commit-hooks.yaml` defining a local `cloakline-check` pre-commit hook.
35. `test(fuzz)`: Add property-based edge-case tests for `StructuredWalker` depth/cycle/DAG invariants.

---

## Advanced Issues (10 Architecture, Streaming & Performance Milestones)

36. `feat(streaming)`: Implement chunked overlapping-window stream scrubber (`StreamRedactor`) for SSE LLM responses and large log streams.
37. `feat(detectors)`: Implement Aho-Corasick-style pure-Python prefix prefilter (`PrefilterIndex`) to skip regex execution when no trigger prefixes exist.
38. `feat(walker)`: Add optional `Policy.allowlist_keys` (never redact specified safe keys even if nested under sensitive parent names).
39. `feat(cli)`: Support optional TOML policy files via stdlib `tomllib` on Python 3.11+ (with graceful message on 3.10).
40. `feat(actions)`: Support key-rotation-friendly versioned HMAC pseudonym tags (`[EMAIL:hmac_v2_8f3a1c2d]`).
41. `perf(bench)`: Add stdlib `timeit`/`tracemalloc` benchmark suite tracking MB/s throughput and allocations per 1 KB log event.
42. `feat(detectors)`: Add YAML/JSON/INI-aware assignment context extractor for multi-line config scanning.
43. `feat(detectors)`: Add JWK / EC / Ed25519 JSON private key detector (`"kty"`, `"d"` private exponent field detection).
44. `feat(cli)`: Add SARIF `fixes` metadata suggestions (safe redacted replacement preview) compatible with GitHub Code Scanning.
45. `security(supply-chain)`: Add reproducible build verification script comparing local wheel hashes against CI release artifacts.

---

## Organic Community-Growth Playbook

1. **Maintain a zero-friction first PR path**: Every detector issue links directly to [CONTRIBUTOR_GUIDE.md](../../CONTRIBUTOR_GUIDE.md), lists exact checksum rules, and provides synthetic test vectors.
2. **Fast, constructive maintainer review**: Acknowledge new issues within 48 hours, label clearly (`good first issue`, `detector`, `help wanted`), and run CI automatically for returning contributors.
3. **Credit every contributor**: Record contributors in `CHANGELOG.md` release notes and GitHub Release Notes (`--generate-notes`).
4. **Dogfood & publish benchmarks**: Share honest ReDoS safety and throughput benchmarks comparing zero-dependency `cloakline` against heavier regex/NLP alternatives.
5. **Pre-commit & CI ecosystem distribution**: Publish `.pre-commit-hooks.yaml` and SARIF integration guides so security teams discover `cloakline` in GitHub Code Scanning workflows.
