# Changelog

All notable changes to `cloakline` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-08

### Added
- Core immutable types (`Policy`, `Match`, `Finding`, `RedactionReport`, `Severity`, `Category`, `ActionType`) and exception hierarchy (`CloaklineError`, `ConfigurationError`, `PolicyError`, `DetectionError`).
- Algorithmic validators (`is_luhn_valid`, `is_valid_credit_card`, `is_valid_iban`, `is_valid_verhoeff`, `is_valid_aadhaar`, `is_valid_pan`, `is_valid_ssn`, `is_valid_ip`, `shannon_entropy`, `is_high_entropy_secret`).
- Built-in ReDoS-safe PII and secret detectors with deterministic overlap resolution and preset profiles (`default`, `strict`, `ai`, `pci`).
- Masking and pseudonymization actions (`RedactAction`, `PartialMaskAction`, `HmacPseudonymizer`, `Sha256HashAction`, `CustomAction`).
- Cycle-safe, non-mutating `StructuredWalker` supporting dicts, lists, tuples, sets, dataclasses, URLs, HTTP headers, `logging.LogRecord`, and exceptions.
- Main `Cloakline` / `Redactor` engine facade (`scrub`, `scrub_text`, `scrub_with_report`, `inspect`).
- Zero-dependency adapters for stdlib `logging`, `structlog`, `loguru`, ASGI, and WSGI.
- CLI (`cloakline scrub`, `cloakline scan`, `cloakline check`) with text, JSON, and SARIF 2.1.0 output.
