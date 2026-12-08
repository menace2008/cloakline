# Roadmap

## v0.1.x — Foundation & Ecosystem Stability
- Publish initial `0.1.0` release on PyPI with Trusted Publishing (OIDC) and SLSA provenance attestations.
- Gather community feedback on built-in detector precision and recall.
- Expand regional PII detectors (UK NINO, EU VAT/tax IDs, Canadian SIN) via checksum-validated PRs.

## v0.2.x — Configuration & Streaming Ergonomics
- Optional JSON/TOML policy file loading for CLI `--config` (`cloakline.toml` / `.cloakline.json`).
- Incremental streaming line/chunk redaction helpers for large log streams and SSE LLM responses.
- Additional cloud provider secret formats (Azure, DigitalOcean, Cloudflare, Hugging Face, Twilio, SendGrid).

## v1.0.0 — Long-Term Stability Guarantee
- Frozen public API contract across `cloakline`, `cloakline.adapters`, and CLI SARIF output.
- Comprehensive benchmark suite tracking throughput and memory allocations across Python 3.10–3.14.
