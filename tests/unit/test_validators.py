"""Unit tests for cloakline.validators."""

from __future__ import annotations

import pytest

from cloakline.validators import (
    is_high_entropy_secret,
    is_luhn_valid,
    is_valid_aadhaar,
    is_valid_credit_card,
    is_valid_iban,
    is_valid_ip,
    is_valid_ipv4,
    is_valid_ipv6,
    is_valid_pan,
    is_valid_ssn,
    is_valid_verhoeff,
    shannon_entropy,
)


def test_luhn_and_credit_card() -> None:
    assert is_luhn_valid("4111111111111111") is True
    assert is_luhn_valid("4111-1111-1111-1112") is False
    assert is_luhn_valid("0000000000000000") is False
    assert is_luhn_valid("12345") is False

    assert is_valid_credit_card("4111 1111 1111 1111") is True
    assert is_valid_credit_card("3782-822463-10005") is True
    # Luhn-valid but non-card IIN prefix
    assert is_valid_credit_card("1111111111111117") is False


def test_iban_mod97() -> None:
    assert is_valid_iban("DE89 3704 0044 0532 0130 00") is True
    assert is_valid_iban("GB29NWBK60161331926819") is True
    assert is_valid_iban("DE89 3704 0044 0532 0130 01") is False
    assert is_valid_iban("XX89370400440532013000") is False
    assert is_valid_iban("DE893704") is False


def test_verhoeff_and_aadhaar() -> None:
    assert is_valid_verhoeff("234567890124") is True
    assert is_valid_verhoeff("234567890125") is False
    assert is_valid_verhoeff("") is False

    assert is_valid_aadhaar("2345 6789 0124") is True
    assert is_valid_aadhaar("2345-6789-0124") is True
    assert is_valid_aadhaar("2345 6789 0125") is False
    # Aadhaar cannot start with 0 or 1 or be all identical digits
    assert is_valid_aadhaar("034567890120") is False
    assert is_valid_aadhaar("134567890120") is False
    assert is_valid_aadhaar("222222222222") is False


@pytest.mark.parametrize(
    ("pan", "expected"),
    [
        ("ABCPE1234F", True),
        ("ABCP11234F", False),
        ("ABCZE1234F", False),
        ("ABCPE12345", False),
    ],
)
def test_pan(pan: str, expected: bool) -> None:
    assert is_valid_pan(pan) is expected


@pytest.mark.parametrize(
    ("ssn", "expected"),
    [
        ("123-45-6789", True),
        ("000-45-6789", False),
        ("666-45-6789", False),
        ("901-45-6789", False),
        ("123-00-6789", False),
        ("123-45-0000", False),
        ("12345", False),
    ],
)
def test_ssn(ssn: str, expected: bool) -> None:
    assert is_valid_ssn(ssn) is expected


def test_ip_validators() -> None:
    assert is_valid_ipv4("192.168.1.10") is True
    assert is_valid_ipv4("999.1.1.1") is False
    assert is_valid_ipv6("2001:db8::1") is True
    assert is_valid_ipv6("not-an-ip") is False
    assert is_valid_ip("10.0.0.1") is True
    assert is_valid_ip("::1") is True


def test_entropy_and_high_entropy_secret() -> None:
    assert shannon_entropy("") == 0.0
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0

    # Real-looking mixed high-entropy token
    assert is_high_entropy_secret("K9xP2mQ8vL4nR7tW1zY5bC3fH6jN0sD") is True
    # UUID and SHA-256 hex digest should be filtered out
    assert is_high_entropy_secret("550e8400-e29b-41d4-a716-446655440000") is False
    sha256_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert is_high_entropy_secret(sha256_hex) is False
    assert is_high_entropy_secret("short123") is False
    assert is_high_entropy_secret("aaaaaaaaaaaaaaaaaaaaaaaa") is False
