# cloakline

Zero-dependency structured secret & PII redaction and deterministic pseudonymization for Python logs, APIs, and AI pipelines.

## Key Features

- **Zero runtime dependencies**: Built exclusively on Python `>=3.10` standard library modules (`re`, `hmac`, `hashlib`, `logging`, `urllib.parse`, `dataclasses`, `json`, `ipaddress`).
- **Cycle-safe structured walker**: Non-mutating traversal over `str`, `bytes`, `dict`, `list`, `tuple`, `NamedTuple`, `set`, `frozenset`, `dataclass`, `logging.LogRecord`, and `Exception` instances with `max_depth`, `max_nodes`, and ancestry cycle detection.
- **Checksums & ReDoS-safe detectors**: Built-in PII (`email`, `credit_card` with IIN + Luhn, `iban` with ISO 13616 length + mod-97, `ssn`, `phone`, `ipv4`, `ipv6`, `pan`, `aadhaar` with Verhoeff) and secrets (`aws_access_key`, `aws_secret_key`, `github_token`, `stripe_key`, `openai_key`, `anthropic_key`, `gcp_api_key`, `slack_token`, `slack_webhook`, `jwt`, `pem_private_key`, `bearer_token`, `high_entropy_secret`).
- **Flexible actions**: `REDACT`, `PARTIAL`, keyed HMAC-SHA256 `PSEUDONYM`, `HASH`, and `CUSTOM` callables.
- **Zero-dependency adapters & CLI**: Stdlib `logging` (`CloaklineFilter`, `SanitizingFormatter`), duck-typed `structlog` & `loguru` helpers, ASGI/WSGI middlewares, and `cloakline` CLI (`scrub`, `scan`, `check` with text, JSON, and SARIF 2.1.0 output).
- **PEP 561 typed**: Includes `py.typed` and passes `mypy --strict`.

## Installation

```bash
pip install cloakline
```

For local development:

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Quickstart

```python
from cloakline import ActionType, Category, Cloakline, Policy

policy = Policy(
    category_actions=((Category.PII, ActionType.PSEUDONYM),),
)
guard = Cloakline(
    profile="default",
    policy=policy,
    hmac_key=b"replace-with-32-byte-secret-key!",
)

payload = {
    "user": "alice@example.com",
    "callback": "https://deploy:s3cr3t@db.internal/app?token=abc123",
    "aws_key": "AKIAIOSFODNN7EXAMPLE",
}

scrubbed, report = guard.scrub_with_report(payload)
print(scrubbed)
print(report.counts_by_category())
```

## CLI Usage

```bash
# Scrub stdin JSON with keyed HMAC pseudonymization
export CLOAKLINE_HMAC_KEY="replace-with-strong-key-material"
echo '{"email": "alice@example.com"}' | cloakline scrub --json --action pseudonym

# Scan a directory and emit SARIF 2.1.0
cloakline scan src/ --profile strict --format sarif --output cloakline.sarif

# Gate CI on medium or higher findings
cloakline check src/ --profile default --fail-on medium
```

## Documentation

- [Getting Started](docs/getting-started.md)
- [Configuration & Policies](docs/configuration.md)
- [API Reference](docs/api-reference.md)
- [CLI Reference](docs/cli-reference.md)
- [Architecture](docs/architecture.md)
- [FAQ](docs/faq.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Migration Guide](docs/migration.md)

## Security & Contributing

- Please report vulnerabilities privately per [SECURITY.md](SECURITY.md).
- Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and [CONTRIBUTOR_GUIDE.md](CONTRIBUTOR_GUIDE.md).
- Licensed under the [MIT License](LICENSE).
