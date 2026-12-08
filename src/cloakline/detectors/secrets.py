"""Built-in ReDoS-safe secret, API key, and cryptographic material detectors."""

from __future__ import annotations

import re

from cloakline.detectors.base import Detector, RegexDetector
from cloakline.types import Category, Match, Severity
from cloakline.validators import is_high_entropy_secret


class PemPrivateKeyDetector:
    """Linear-time PEM private key block detector without multiline backtracking."""

    detector_id: str = "pem_private_key"
    category: Category = Category.SECRET
    severity: Severity = Severity.CRITICAL
    _begin_marker: str = "-----BEGIN "
    _end_marker: str = "-----END "
    _max_block_chars: int = 16_384

    def detect(self, text: str) -> list[Match]:
        """Locate PEM private key blocks using bounded substring scanning."""
        if self._begin_marker not in text or self._end_marker not in text:
            return []

        matches: list[Match] = []
        cursor = 0
        text_len = len(text)
        while cursor < text_len:
            begin_idx = text.find(self._begin_marker, cursor)
            if begin_idx == -1:
                break
            header_end = text.find("-----", begin_idx + len(self._begin_marker))
            if header_end == -1 or header_end - begin_idx > 80:
                cursor = begin_idx + len(self._begin_marker)
                continue
            header_line = text[begin_idx : header_end + 5]
            if "PRIVATE KEY" not in header_line:
                cursor = header_end + 5
                continue

            search_limit = min(text_len, begin_idx + self._max_block_chars)
            end_idx = text.find(self._end_marker, header_end + 5, search_limit)
            if end_idx == -1:
                cursor = header_end + 5
                continue
            footer_end = text.find("-----", end_idx + len(self._end_marker), search_limit)
            if footer_end == -1 or footer_end - end_idx > 80:
                cursor = end_idx + len(self._end_marker)
                continue
            footer_line = text[end_idx : footer_end + 5]
            if "PRIVATE KEY" not in footer_line:
                cursor = footer_end + 5
                continue

            block_end = footer_end + 5
            matches.append(
                Match(
                    detector_id=self.detector_id,
                    category=self.category,
                    severity=self.severity,
                    start=begin_idx,
                    end=block_end,
                    text=text[begin_idx:block_end],
                    confidence=1.0,
                    label="PEM_PRIVATE_KEY",
                )
            )
            cursor = block_end
        return matches


def build_secret_detectors() -> tuple[Detector, ...]:
    """Instantiate and return all built-in secret detectors."""
    aws_access_key = RegexDetector(
        detector_id="aws_access_key",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        confidence=0.99,
        label="AWS_ACCESS_KEY",
    )

    aws_secret_key = RegexDetector(
        detector_id="aws_secret_key",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{38}[A-Za-z0-9/+=]{2}(?![A-Za-z0-9/+=])"
        ),
        validator=lambda v: is_high_entropy_secret(v, min_length=40, min_entropy=3.4),
        confidence=0.95,
        label="AWS_SECRET_KEY",
        context_keywords=("aws_secret", "secret_access_key", "aws_secret_access_key"),
        context_window=64,
        require_context=True,
    )

    github_token = RegexDetector(
        detector_id="github_token",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"
        ),
        confidence=0.99,
        label="GITHUB_TOKEN",
    )

    stripe_key = RegexDetector(
        detector_id="stripe_key",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,99}\b"),
        confidence=0.99,
        label="STRIPE_KEY",
    )

    stripe_publishable_key = RegexDetector(
        detector_id="stripe_publishable_key",
        category=Category.SECRET,
        severity=Severity.MEDIUM,
        pattern=re.compile(r"\bpk_(?:live|test)_[A-Za-z0-9]{16,99}\b"),
        confidence=0.95,
        label="STRIPE_PUBLISHABLE_KEY",
    )

    anthropic_key = RegexDetector(
        detector_id="anthropic_key",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{20,160}\b"),
        confidence=0.99,
        label="ANTHROPIC_API_KEY",
    )

    openai_key = RegexDetector(
        detector_id="openai_key",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,160}\b"),
        confidence=0.98,
        label="OPENAI_API_KEY",
    )

    gcp_api_key = RegexDetector(
        detector_id="gcp_api_key",
        category=Category.SECRET,
        severity=Severity.HIGH,
        pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        confidence=0.98,
        label="GCP_API_KEY",
    )

    slack_token = RegexDetector(
        detector_id="slack_token",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        pattern=re.compile(r"\bxox(?:b|p|a|r|s)-[0-9A-Za-z-]{10,120}\b"),
        confidence=0.99,
        label="SLACK_TOKEN",
    )

    slack_webhook = RegexDetector(
        detector_id="slack_webhook",
        category=Category.SECRET,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,12}/B[A-Z0-9]{8,12}/[A-Za-z0-9]{16,40}"
        ),
        confidence=0.99,
        label="SLACK_WEBHOOK",
    )

    jwt = RegexDetector(
        detector_id="jwt",
        category=Category.SECRET,
        severity=Severity.HIGH,
        pattern=re.compile(
            r"\beyJ[A-Za-z0-9_-]{4,256}\.eyJ[A-Za-z0-9_-]{4,512}\.[A-Za-z0-9_-]{16,512}\b"
        ),
        confidence=0.97,
        label="JWT",
    )

    bearer_token = RegexDetector(
        detector_id="bearer_token",
        category=Category.SECRET,
        severity=Severity.HIGH,
        pattern=re.compile(r"(?i)\bBearer\s+([A-Za-z0-9._~+/=-]{16,512})"),
        group=1,
        confidence=0.92,
        label="BEARER_TOKEN",
    )

    high_entropy_secret = RegexDetector(
        detector_id="high_entropy_secret",
        category=Category.SECRET,
        severity=Severity.MEDIUM,
        pattern=re.compile(
            r"(?<![A-Za-z0-9_+/\-])[A-Za-z0-9_+/\-]{20,126}={0,2}(?![A-Za-z0-9_+/\-=])"
        ),
        validator=lambda v: is_high_entropy_secret(v, min_length=20, min_entropy=3.8),
        confidence=0.80,
        label="HIGH_ENTROPY_SECRET",
        context_keywords=(
            "secret",
            "token",
            "api_key",
            "apikey",
            "password",
            "passwd",
            "auth",
            "credential",
            "private_key",
        ),
        context_window=48,
        require_context=True,
    )

    return (
        aws_access_key,
        aws_secret_key,
        github_token,
        stripe_key,
        stripe_publishable_key,
        anthropic_key,
        openai_key,
        gcp_api_key,
        slack_token,
        slack_webhook,
        jwt,
        PemPrivateKeyDetector(),
        bearer_token,
        high_entropy_secret,
    )
