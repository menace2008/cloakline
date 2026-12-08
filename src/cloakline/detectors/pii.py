"""Built-in ReDoS-safe PII detectors."""

from __future__ import annotations

import re

from cloakline.detectors.base import Detector, RegexDetector
from cloakline.types import Category, Match, Severity
from cloakline.validators import (
    is_valid_aadhaar,
    is_valid_credit_card,
    is_valid_iban,
    is_valid_ipv4,
    is_valid_ipv6,
    is_valid_pan,
    is_valid_ssn,
)

_ISO_DATE_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _is_plausible_phone(value: str) -> bool:
    """Validate phone candidate digit length and reject ISO dates/timestamps."""
    stripped = value.strip()
    if _ISO_DATE_PREFIX_RE.match(stripped) is not None:
        return False
    digits = "".join(ch for ch in stripped if ch.isdigit())
    return 10 <= len(digits) <= 15


class IPv6Detector:
    """Linear-time IPv6 detector using flat token extraction and ipaddress validation."""

    detector_id: str = "ipv6"
    category: Category = Category.PII
    severity: Severity = Severity.LOW
    _token_re: re.Pattern[str] = re.compile(r"(?<![A-Za-z0-9:])[0-9A-Fa-f:]{3,45}(?![A-Za-z0-9:])")

    def detect(self, text: str) -> list[Match]:
        """Find valid IPv6 addresses in ``text`` without regex backtracking."""
        if ":" not in text:
            return []
        matches: list[Match] = []
        for candidate in self._token_re.finditer(text):
            token = candidate.group(0)
            if token.count(":") < 2:
                continue
            if not is_valid_ipv6(token):
                continue
            matches.append(
                Match(
                    detector_id=self.detector_id,
                    category=self.category,
                    severity=self.severity,
                    start=candidate.start(),
                    end=candidate.end(),
                    text=token,
                    confidence=0.9,
                    label="IPV6",
                )
            )
        return matches


def build_pii_detectors() -> tuple[Detector, ...]:
    """Instantiate and return all built-in PII detectors."""
    email = RegexDetector(
        detector_id="email",
        category=Category.PII,
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}\b"
        ),
        confidence=0.95,
        label="EMAIL",
    )

    credit_card = RegexDetector(
        detector_id="credit_card",
        category=Category.PII,
        severity=Severity.HIGH,
        pattern=re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
        validator=is_valid_credit_card,
        confidence=0.98,
        label="CREDIT_CARD",
    )

    iban = RegexDetector(
        detector_id="iban",
        category=Category.PII,
        severity=Severity.HIGH,
        pattern=re.compile(r"\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]){11,30}\b"),
        validator=is_valid_iban,
        confidence=0.98,
        label="IBAN",
    )

    ssn_hyphenated = RegexDetector(
        detector_id="ssn",
        category=Category.PII,
        severity=Severity.HIGH,
        pattern=re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
        validator=is_valid_ssn,
        confidence=0.95,
        label="SSN",
        context_keywords=("ssn", "social", "tax_id", "tin"),
    )

    ssn_compact = RegexDetector(
        detector_id="ssn_compact",
        category=Category.PII,
        severity=Severity.HIGH,
        pattern=re.compile(r"(?<!\d)\d{9}(?!\d)"),
        validator=is_valid_ssn,
        confidence=0.90,
        label="SSN",
        context_keywords=("ssn", "social_security", "social security"),
        require_context=True,
    )

    phone = RegexDetector(
        detector_id="phone",
        category=Category.PII,
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"(?<!\w)(?:"
            r"\+[1-9]\d{0,2}[ -.]?\(?\d{1,4}\)?(?:[ -.]?\d{2,4}){2,4}"
            r"|"
            r"(?:\(\d{3}\)[ -.]?|\d{3}[ -.])\d{3}[ -.]\d{4}"
            r")(?!\w)"
        ),
        validator=_is_plausible_phone,
        confidence=0.85,
        label="PHONE",
    )

    ipv4 = RegexDetector(
        detector_id="ipv4",
        category=Category.PII,
        severity=Severity.LOW,
        pattern=re.compile(
            r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
            r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\d.])"
        ),
        validator=is_valid_ipv4,
        confidence=0.85,
        label="IPV4",
    )

    pan = RegexDetector(
        detector_id="pan",
        category=Category.PII,
        severity=Severity.HIGH,
        pattern=re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
        validator=is_valid_pan,
        confidence=0.95,
        label="PAN",
    )

    aadhaar = RegexDetector(
        detector_id="aadhaar",
        category=Category.PII,
        severity=Severity.HIGH,
        pattern=re.compile(r"(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)"),
        validator=is_valid_aadhaar,
        confidence=0.95,
        label="AADHAAR",
    )

    return (
        email,
        credit_card,
        iban,
        ssn_hyphenated,
        ssn_compact,
        phone,
        ipv4,
        IPv6Detector(),
        pan,
        aadhaar,
    )
