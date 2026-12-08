# Getting Started

## Requirements

- Python `3.10`, `3.11`, `3.12`, or `3.13`
- Zero third-party runtime dependencies

## Install

```bash
pip install cloakline
```

## First Redaction

```python
from cloakline import Cloakline

redactor = Cloakline()
safe = redactor.scrub(
    {
        "email": "alice@example.com",
        "password": "correct-horse-battery-staple",
        "token": "AKIAIOSFODNN7EXAMPLE",
    }
)
# {'email': '[REDACTED:EMAIL]', 'password': '[REDACTED:PASSWORD]', 'token': '[REDACTED:AWS_ACCESS_KEY]'}
```

## Choosing a Profile

| Profile   | Intended Use                                                                  |
| --------- | ----------------------------------------------------------------------------- |
| `default` | Balanced PII + provider secrets (excludes `ipv4`, `ipv6`, `high_entropy_secret`) |
| `strict`  | All built-in detectors including IPv4/IPv6 and context-gated high-entropy tokens |
| `ai`      | LLM prompts/completions: all provider secrets + PII + IPv4/IPv6               |
| `pci`     | Payment and credential focus (`credit_card`, `iban`, `pan`, cloud/JWT/PEM keys) |

## Next Steps

- Configure actions and allowlists in [Configuration](configuration.md).
- Attach logging or ASGI/WSGI adapters via [API Reference](api-reference.md).
- Run CI scans using [CLI Reference](cli-reference.md).
