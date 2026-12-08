"""Algorithmic, checksum, format, and entropy validators for cloakline."""

from __future__ import annotations

import ipaddress
import math
import re

# Official ISO 13616 IBAN lengths by two-letter country prefix.
_IBAN_COUNTRY_LENGTHS: dict[str, int] = {
    "AD": 24,
    "AE": 23,
    "AL": 28,
    "AT": 20,
    "AZ": 28,
    "BA": 20,
    "BE": 16,
    "BG": 22,
    "BH": 22,
    "BR": 29,
    "BY": 28,
    "CH": 21,
    "CR": 22,
    "CY": 28,
    "CZ": 24,
    "DE": 22,
    "DK": 18,
    "DO": 28,
    "EE": 20,
    "EG": 29,
    "ES": 24,
    "FI": 18,
    "FO": 18,
    "FR": 27,
    "GB": 22,
    "GE": 22,
    "GI": 23,
    "GL": 18,
    "GR": 27,
    "GT": 28,
    "HR": 21,
    "HU": 28,
    "IE": 22,
    "IL": 23,
    "IQ": 23,
    "IS": 26,
    "IT": 27,
    "JO": 30,
    "KW": 30,
    "KZ": 20,
    "LB": 28,
    "LC": 32,
    "LI": 21,
    "LT": 20,
    "LU": 20,
    "LV": 21,
    "LY": 25,
    "MC": 27,
    "MD": 24,
    "ME": 22,
    "MK": 19,
    "MR": 27,
    "MT": 31,
    "MU": 30,
    "NL": 18,
    "NO": 15,
    "PK": 24,
    "PL": 28,
    "PS": 29,
    "PT": 25,
    "QA": 29,
    "RO": 24,
    "RS": 22,
    "SA": 24,
    "SC": 31,
    "SD": 18,
    "SE": 24,
    "SI": 19,
    "SK": 24,
    "SM": 27,
    "ST": 25,
    "SV": 28,
    "TL": 23,
    "TN": 24,
    "TR": 26,
    "UA": 29,
    "VA": 22,
    "VG": 24,
    "XK": 20,
}

# Verhoeff dihedral D5 multiplication, permutation, and inverse tables.
_VERHOEFF_D: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)

_VERHOEFF_P: tuple[tuple[int, ...], ...] = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_PAN_RE = re.compile(r"^[A-Z]{3}[ABCFGHLJPT][A-Z][0-9]{4}[A-Z]$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_IIN_PREFIX_RE = re.compile(
    r"^(?:"
    r"4\d{5}|"  # Visa
    r"5[1-5]\d{4}|"  # Mastercard 51-55
    r"2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{2}|"  # Mastercard 2221-2720
    r"3[47]\d{4}|"  # Amex
    r"6(?:011|5\d{2}|4[4-9]\d)\d{2}|"  # Discover
    r"3(?:0[0-5]|[68]\d)\d{3}|"  # Diners Club
    r"35(?:2[89]|[3-8]\d)\d{2}|"  # JCB
    r"62\d{4}|"  # UnionPay
    r"(?:50|5[6-9]|6[0-9])\d{4}"  # Maestro / RuPay ranges
    r")"
)


def _strip_separators(value: str) -> str:
    """Remove spaces and hyphens commonly used in formatted identifiers."""
    return value.replace(" ", "").replace("-", "")


def is_luhn_valid(value: str) -> bool:
    """Return True if ``value`` passes the Luhn mod-10 checksum."""
    digits = _strip_separators(value)
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False

    total = 0
    for idx, ch in enumerate(reversed(digits)):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


def is_valid_credit_card(value: str) -> bool:
    """Validate a candidate payment card number using BIN/IIN prefix, length, and Luhn."""
    digits = _strip_separators(value)
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    if _IIN_PREFIX_RE.match(digits) is None:
        return False
    return is_luhn_valid(digits)


def is_valid_iban(value: str) -> bool:
    """Validate an IBAN string using country length rules and ISO 7064 mod-97."""
    normalized = _strip_separators(value).upper()
    if len(normalized) < 15 or len(normalized) > 34:
        return False
    country = normalized[:2]
    expected_len = _IBAN_COUNTRY_LENGTHS.get(country)
    if expected_len is None or len(normalized) != expected_len:
        return False
    if not (normalized[2:4].isdigit() and normalized[4:].isalnum()):
        return False

    rearranged = normalized[4:] + normalized[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            remainder = (remainder * 10 + int(ch)) % 97
        else:
            code = ord(ch) - ord("A") + 10
            remainder = (remainder * 100 + code) % 97
    return remainder == 1


def is_valid_verhoeff(digits: str) -> bool:
    """Return True if a numeric string satisfies the Verhoeff checksum."""
    if not digits or not digits.isdigit():
        return False
    checksum = 0
    for idx, ch in enumerate(reversed(digits)):
        checksum = _VERHOEFF_D[checksum][_VERHOEFF_P[idx % 8][int(ch)]]
    return checksum == 0


def is_valid_aadhaar(value: str) -> bool:
    """Validate a 12-digit Indian Aadhaar number using format and Verhoeff rules."""
    digits = _strip_separators(value)
    if len(digits) != 12 or not digits.isdigit():
        return False
    if digits[0] in {"0", "1"}:
        return False
    if len(set(digits)) == 1:
        return False
    return is_valid_verhoeff(digits)


def is_valid_pan(value: str) -> bool:
    """Validate an Indian Permanent Account Number (PAN)."""
    return _PAN_RE.match(value.strip().upper()) is not None


def is_valid_ssn(value: str) -> bool:
    """Validate a US Social Security Number against SSA allocation exclusions."""
    digits = _strip_separators(value)
    if len(digits) != 9 or not digits.isdigit():
        return False
    area = int(digits[:3])
    group = int(digits[3:5])
    serial = int(digits[5:])
    if area in {0, 666} or area >= 900:
        return False
    return group != 0 and serial != 0


def is_valid_ipv4(value: str) -> bool:
    """Return True if ``value`` is a canonical IPv4 address."""
    try:
        ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return True


def is_valid_ipv6(value: str) -> bool:
    """Return True if ``value`` is a valid IPv6 address (excluding trivial non-IP forms)."""
    if ":" not in value:
        return False
    try:
        ipaddress.IPv6Address(value)
    except ValueError:
        return False
    return True


def is_valid_ip(value: str) -> bool:
    """Return True if ``value`` is a valid IPv4 or IPv6 address."""
    return is_valid_ipv4(value) or is_valid_ipv6(value)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) of ``value``."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def is_high_entropy_secret(
    value: str,
    *,
    min_length: int = 20,
    min_entropy: float = 3.5,
) -> bool:
    """Heuristic check for high-entropy secret tokens while filtering UUIDs/hashes."""
    if len(value) < min_length:
        return False
    if _UUID_RE.match(value) is not None:
        return False
    # Filter pure lowercase/uppercase hex strings of standard digest lengths (MD5/SHA1/SHA256)
    if _HEX_ONLY_RE.match(value) is not None and len(value) in {32, 40, 64, 128}:
        return False
    has_lower = any("a" <= ch <= "z" for ch in value)
    has_upper = any("A" <= ch <= "Z" for ch in value)
    has_digit = any("0" <= ch <= "9" for ch in value)
    if (has_lower + has_upper + has_digit) < 2:
        return False
    return shannon_entropy(value) >= min_entropy
