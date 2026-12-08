# Troubleshooting

## `ConfigurationError: HmacPseudonymizer requires an explicit key`
You configured `ActionType.PSEUDONYM` without passing `hmac_key` to `Cloakline(...)` (or without setting `CLOAKLINE_HMAC_KEY` in the CLI). Provide a `>= 16`-byte key or use `HmacPseudonymizer(ephemeral=True)` in code.

## IP addresses are not redacted under `default` profile
`ipv4` and `ipv6` detectors are excluded from `default` to avoid redacting benign version strings or localhost addresses in general logs. Use `profile="strict"` or `profile="ai"` to enable IP detection.

## Valid-looking 16-digit numbers are not caught by `credit_card`
The `credit_card` detector checks both the Luhn checksum and known BIN/IIN prefixes to keep false positives low on timestamps and numeric IDs.

## Large responses bypass ASGI body scrubbing
`CloaklineASGIMiddleware` skips buffering when a response exceeds `max_body_bytes` (default `1 MiB`) or uses `text/event-stream` SSE streaming.
