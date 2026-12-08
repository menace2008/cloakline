# Frequently Asked Questions

**Why zero runtime dependencies?**
Libraries (HTTP clients, agent SDKs, log formatters) can depend on `cloakline` without introducing version conflicts or transitive supply-chain risk.

**Does `cloakline` mutate my dictionaries or `LogRecord` objects?**
`Cloakline.scrub()` and `SanitizingFormatter` never mutate caller objects. `CloaklineFilter` updates the `LogRecord` fields in place as required by Python's `logging.Filter` contract, while `make_loguru_patcher` updates the Loguru per-event record dict.

**Are raw secrets stored in `Finding` or SARIF output?**
No. `Match.__repr__` hides raw text, and `Finding`, `RedactionReport`, JSON reports, and SARIF 2.1.0 outputs only retain offsets, rule IDs, redacted replacement strings, and truncated SHA-256 fingerprints.

**Why does `HmacPseudonymizer` reject short or missing keys?**
Because low-entropy PII (such as SSNs or credit cards) can be brute-forced if hashed with weak or hardcoded keys. Always supply a `>= 16`-byte secret key (or explicitly set `ephemeral=True` for single-process runs).
