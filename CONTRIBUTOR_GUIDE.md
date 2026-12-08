# Contributor Guide

This guide walks through adding new detectors, validators, and duck-typed adapters to `cloakline`.

## Adding a New Detector

1. **Pick the module**:
   - PII patterns belong in `src/cloakline/detectors/pii.py`.
   - API keys, tokens, and cryptographic material belong in `src/cloakline/detectors/secrets.py`.
   - Shared checksum or format helpers belong in `src/cloakline/validators.py`.
2. **Keep regexes ReDoS-safe**:
   - Bound all quantifiers (e.g. `{1,64}` instead of unbounded `+` or `*` where ambiguity can occur).
   - Avoid nested quantifiers and overlapping alternations.
   - For multiline block formats, prefer bounded `str.find()` scanning (see `PemPrivateKeyDetector`).
3. **Add a validator when applicable**:
   - High false-positive formats (cards, national IDs, account numbers) should attach a `validator` callable in `RegexDetector` or implement `Detector` directly.
4. **Register in profiles**:
   - Update `src/cloakline/detectors/registry.py` if the detector should be excluded from `default`, `ai`, or `pci`.
5. **Write tests**:
   - Add true-positive and false-positive assertions in `tests/unit/test_detectors.py` and `tests/unit/test_validators.py`.
   - Run `pytest tests/unit/test_redos.py` to verify linear-time performance on 50 KB adversarial inputs.

## Adding a Duck-Typed Adapter

- Place adapters in `src/cloakline/adapters/`.
- Never import third-party packages at module import time. Accept duck-typed objects/callables (like `StructlogProcessor` or `make_loguru_patcher`) and test with stdlib mocks in `tests/integration/`.
