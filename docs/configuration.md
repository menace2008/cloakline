# Configuration & Policies

`cloakline.Policy` is an immutable dataclass controlling key-name rules, URL/header scrubbing, allowlists, traversal limits, and per-category actions.

## Policy Fields

- `sensitive_keys`: `frozenset[str]` of normalized lowercase key names (default: `DEFAULT_SENSITIVE_KEYS`).
- `sensitive_query_params`: `frozenset[str]` of URL query parameters scrubbed when `scrub_urls=True`.
- `sensitive_headers`: `frozenset[str]` of HTTP header names scrubbed when `scrub_headers=True`.
- `allowlist_patterns`: `tuple[re.Pattern[str], ...]` to suppress known safe values (e.g., `noreply@example.com`).
- `default_action`: `ActionType` (`REDACT`, `PARTIAL`, `PSEUDONYM`, `HASH`, `CUSTOM`).
- `category_actions`: `tuple[tuple[Category, ActionType], ...]` mapping specific categories to distinct actions.
- `max_depth`: Maximum container nesting depth (default `32`).
- `max_nodes`: Maximum visited nodes per `scrub` / `inspect` call (default `10_000`).
- `max_string_length`: Maximum scanned length per string (default `1_000_000`).
- `scrub_urls`: Enable `urllib.parse` URL password and query-param scrubbing (default `True`).
- `scrub_headers`: Enable sensitive HTTP header scrubbing (default `True`).
- `sanitize_control_chars`: Strip ANSI escape sequences and escape `\r` / `\n` (default `False`).

## Deterministic HMAC Pseudonymization

```python
import os
from cloakline import ActionType, Category, Cloakline, Policy

policy = Policy(
    category_actions=((Category.PII, ActionType.PSEUDONYM),),
)
redactor = Cloakline(
    policy=policy,
    hmac_key=os.environ["CLOAKLINE_HMAC_KEY"],
)
```

`HmacPseudonymizer` requires a key of at least `16` bytes (`>= 32` random bytes recommended) or explicit `ephemeral=True` for single-process correlation.
