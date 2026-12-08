# Architecture

`cloakline` processes inputs through a four-stage dependency-free pipeline:

1. **Structured Walker (`cloakline.walker`)**
   - Traverses `str`, `bytes`, `Mapping`, `list`, `tuple`, `NamedTuple`, `set`, `frozenset`, `dataclass`, `logging.LogRecord`, and `BaseException` without mutating inputs.
   - Uses an active recursion ancestry set (`active_ids`) so true cycles emit `[CYCLE_DETECTED]` while shared non-cyclic references (DAGs) are scrubbed completely, bounded by `max_depth` and `max_nodes`.
   - Applies key-name, HTTP header, and `urllib.parse` URL credential/query-param scrubbing before regex scanning.
2. **Detection Engine (`cloakline.detectors`)**
   - Runs ReDoS-bounded patterns and linear-time scanners (`IPv6Detector`, `PemPrivateKeyDetector`), validates candidates via `cloakline.validators`, filters allowlists, and resolves overlapping spans deterministically (`resolve_overlaps`).
3. **Actions (`cloakline.actions`)**
   - Transforms each accepted `Match` using `RedactAction`, `PartialMaskAction`, `HmacPseudonymizer`, `Sha256HashAction`, or `CustomAction`, recording secret-free `Finding` entries in `RedactionReport`.
4. **Adapters & CLI (`cloakline.adapters`, `cloakline.cli`)**
   - Exposes stdlib `logging`, duck-typed `structlog`/`loguru`, zero-dep ASGI/WSGI helpers, and CLI `scrub`/`scan`/`check`.
