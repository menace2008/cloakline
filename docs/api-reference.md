# API Reference

## Core Facade (`cloakline.engine`)

- `Cloakline(profile="default", detectors=None, policy=None, actions=None, hmac_key=None)` (alias `Redactor`)
  - `scrub(data) -> Any`: Return a sanitized deep copy without mutating caller inputs.
  - `scrub_text(text: str) -> str`: Scrub a plain string.
  - `scrub_with_report(data) -> tuple[Any, RedactionReport]`: Return sanitized data plus a secret-free audit report.
  - `inspect(data) -> RedactionReport`: Return findings without returning scrubbed output.

## Actions (`cloakline.actions`)

- `RedactAction(template="[REDACTED:{label}]")`
- `PartialMaskAction(mask_char="*", prefix_chars=2, suffix_chars=4)`
- `HmacPseudonymizer(key=None, *, ephemeral=False, digest_length=8, include_label_in_hmac=True)`
- `Sha256HashAction(*, digest_length=8)`
- `CustomAction(func: Callable[[Match], str])`

## Detectors & Registry (`cloakline.detectors`)

- `Detector` (protocol) and `RegexDetector`
- `DetectorRegistry` (`register`, `get`, `list_ids`, `all`, `profile`)
- `build_default_registry()` and `get_profile_detectors(profile="default")`
- `resolve_overlaps(matches)`

## Adapters (`cloakline.adapters`)

- **Logging**: `CloaklineFilter(cloakline=None, *, scrub_extras=True)`, `SanitizingFormatter(fmt=None, datefmt=None, style="%", *, cloakline=None, inner_formatter=None)`
- **Structured logs**: `StructlogProcessor`, `make_structlog_processor`, `make_loguru_patcher`
- **Web**: `CloaklineASGIMiddleware`, `CloaklineWSGIMiddleware`, `sanitize_asgi_scope`, `sanitize_wsgi_environ`, `scrub_asgi_headers`, `scrub_http_body`
