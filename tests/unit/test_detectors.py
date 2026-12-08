"""Unit tests for built-in PII detectors, secret detectors, overlap resolution, and registry."""

from __future__ import annotations

import re

import pytest

from cloakline.detectors import (
    RegexDetector,
    build_default_registry,
    get_profile_detectors,
    resolve_overlaps,
)
from cloakline.exceptions import ConfigurationError, PolicyError
from cloakline.types import Category, Match, Severity


def test_pii_detectors_detect_valid_inputs_and_reject_noise() -> None:
    registry = build_default_registry()

    assert len(registry.get("email").detect("Contact alice.smith+dev@corp.example.org")) == 1
    assert len(registry.get("credit_card").detect("Card 4111-1111-1111-1111 charged")) == 1
    assert len(registry.get("credit_card").detect("Card 4111-1111-1111-1112 invalid")) == 0
    assert len(registry.get("iban").detect("IBAN DE89 3704 0044 0532 0130 00")) == 1
    assert len(registry.get("ssn").detect("SSN 123-45-6789")) == 1
    assert len(registry.get("ssn").detect("Invalid 666-45-6789")) == 0
    assert len(registry.get("ssn_compact").detect("ssn=123456789")) == 1
    assert len(registry.get("ssn_compact").detect("order=123456789")) == 0
    assert len(registry.get("phone").detect("Call +1 (415) 555-0199 now")) == 1
    # ISO date must not match phone
    assert len(registry.get("phone").detect("Date 2026-12-08 logged")) == 0
    assert len(registry.get("ipv4").detect("Host 10.24.8.12 connected")) == 1
    assert len(registry.get("ipv6").detect("Addr 2001:db8:85a3::8a2e:370:7334 ready")) == 1
    assert len(registry.get("ipv6").detect("Time 12:34:56")) == 0
    assert len(registry.get("pan").detect("PAN ABCPE1234F verified")) == 1
    assert len(registry.get("aadhaar").detect("UID 2345 6789 0124 verified")) == 1
    assert len(registry.get("aadhaar").detect("UID 2345 6789 0125 invalid")) == 0


def test_secret_detectors_cover_supported_providers() -> None:
    registry = build_default_registry()

    assert len(registry.get("aws_access_key").detect("AKIAIOSFODNN7EXAMPLE")) == 1
    assert (
        len(
            registry.get("aws_secret_key").detect(
                "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
            )
        )
        == 1
    )
    aws_secret_sample = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    assert len(registry.get("aws_secret_key").detect(aws_secret_sample)) == 0
    assert len(registry.get("github_token").detect("ghp_" + "A" * 36)) == 1
    assert len(registry.get("github_token").detect("github_pat_" + "a1B2_" * 6)) == 1
    assert len(registry.get("stripe_key").detect("sk_live_" + "1234abcd" * 3)) == 1
    assert len(registry.get("stripe_publishable_key").detect("pk_test_" + "1234abcd" * 3)) == 1
    assert len(registry.get("anthropic_key").detect("sk-ant-api03-" + "AbCdEf1234" * 3)) == 1
    assert len(registry.get("openai_key").detect("sk-proj-" + "XyZ9876543" * 3)) == 1
    # Anthropic prefix should not double-match as OpenAI
    assert len(registry.get("openai_key").detect("sk-ant-api03-" + "AbCdEf1234" * 3)) == 0
    assert len(registry.get("gcp_api_key").detect("AIza" + "A1b2C3d4E5" * 3 + "12345")) == 1
    assert len(registry.get("slack_token").detect("xoxb-1234567890-abcdef123456")) == 1
    assert (
        len(
            registry.get("slack_webhook").detect(
                "https://hooks.slack.com/services/T12345678/B12345678/AbCdEfGhIjKlMnOpQrSt"
            )
        )
        == 1
    )
    assert (
        len(
            registry.get("jwt").detect(
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
            )
        )
        == 1
    )

    pem = (
        "-----BEGIN PRIVATE KEY-----\n"
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtest\n"
        "-----END PRIVATE KEY-----"
    )
    assert len(registry.get("pem_private_key").detect(pem)) == 1

    bearer_matches = registry.get("bearer_token").detect(
        "Authorization: Bearer abcdef1234567890XYZ"
    )
    assert len(bearer_matches) == 1
    assert bearer_matches[0].text == "abcdef1234567890XYZ"

    assert (
        len(registry.get("high_entropy_secret").detect("api_key=K9xP2mQ8vL4nR7tW1zY5bC3fH6jN0sD"))
        == 1
    )


def test_resolve_overlaps_prioritizes_severity_confidence_and_length() -> None:
    low_short = Match(
        detector_id="generic",
        category=Category.PII,
        severity=Severity.LOW,
        start=0,
        end=8,
        text="12345678",
        confidence=0.8,
    )
    high_long = Match(
        detector_id="aws_access_key",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        start=2,
        end=22,
        text="AKIAIOSFODNN7EXAMPLE",
        confidence=0.99,
    )
    adjacent = Match(
        detector_id="email",
        category=Category.PII,
        severity=Severity.MEDIUM,
        start=22,
        end=35,
        text="a@example.com",
        confidence=0.95,
    )
    resolved = resolve_overlaps([low_short, high_long, adjacent])
    assert [m.detector_id for m in resolved] == ["aws_access_key", "email"]


def test_registry_profiles_and_validation() -> None:
    registry = build_default_registry()
    default_ids = {d.detector_id for d in registry.profile("default")}
    strict_ids = {d.detector_id for d in registry.profile("strict")}
    ai_ids = {d.detector_id for d in registry.profile("ai")}
    pci_ids = {d.detector_id for d in registry.profile("pci")}

    assert "email" in default_ids
    assert "ipv4" not in default_ids
    assert {"ipv4", "ipv6", "high_entropy_secret"}.issubset(strict_ids)
    assert "ipv4" in ai_ids
    assert "high_entropy_secret" not in ai_ids
    assert "credit_card" in pci_ids
    assert "email" not in pci_ids
    assert len(get_profile_detectors("default")) == len(default_ids)

    with pytest.raises(PolicyError):
        registry.profile("nonexistent")

    with pytest.raises(PolicyError):
        registry.get("missing")

    with pytest.raises(PolicyError):
        registry.register(registry.get("email"))

    custom = RegexDetector(
        detector_id="custom_tag",
        category=Category.CUSTOM,
        severity=Severity.LOW,
        pattern=re.compile(r"TAG-\d{4}"),
    )
    registry.register(custom)
    assert "custom_tag" in registry.list_ids()


def test_regex_detector_invalid_config_raises() -> None:
    with pytest.raises(ConfigurationError):
        RegexDetector(
            detector_id="",
            category=Category.CUSTOM,
            severity=Severity.LOW,
            pattern=re.compile(r"abc"),
        )
    with pytest.raises(ConfigurationError):
        RegexDetector(
            detector_id="bad_group",
            category=Category.CUSTOM,
            severity=Severity.LOW,
            pattern=re.compile(r"abc"),
            group=2,
        )
    with pytest.raises(ConfigurationError):
        RegexDetector(
            detector_id="missing_kw",
            category=Category.CUSTOM,
            severity=Severity.LOW,
            pattern=re.compile(r"abc"),
            require_context=True,
        )
