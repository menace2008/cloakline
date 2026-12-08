# Migration Guide

## Adopting `cloakline` from Ad-Hoc Regex Scrubbers

1. Replace custom `re.sub` chains with `Cloakline(profile="default")`.
2. Move sensitive dictionary field lists into `Policy(sensitive_keys=...)`.
3. Replace plain `logging.Formatter` instances with `SanitizingFormatter` (and optionally `CloaklineFilter`).
4. If you previously correlated entities with unsalted MD5/SHA-256 hashes, migrate to `ActionType.PSEUDONYM` with a rotated `hmac_key` (`>= 32` random bytes).

## Enabling `cloakline` in Existing `structlog` or `loguru` Pipelines

- **structlog**: Insert `make_structlog_processor()` immediately before your final JSON or console renderer.
- **loguru**: Pass `make_loguru_patcher()` to `logger.configure(patcher=...)`.
