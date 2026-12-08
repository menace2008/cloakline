"""Unit tests for Milestone 1 core types, exceptions, and package exports."""

from __future__ import annotations

import re

import pytest

import cloakline
from cloakline import (
    ActionType,
    Category,
    CloaklineError,
    ConfigurationError,
    DetectionError,
    Finding,
    Match,
    Policy,
    PolicyError,
    RedactionReport,
    Severity,
)
from cloakline.types import fingerprint_value


def test_version_and_exports() -> None:
    assert cloakline.__version__ == "0.1.0"
    assert issubclass(ConfigurationError, CloaklineError)
    assert issubclass(PolicyError, CloaklineError)
    assert issubclass(DetectionError, CloaklineError)


def test_match_repr_never_exposes_raw_secret() -> None:
    secret = "sk_live_super_secret_value_12345"
    match = Match(
        detector_id="stripe_live_key",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        start=0,
        end=len(secret),
        text=secret,
        confidence=0.99,
    )
    rendered = repr(match)
    assert secret not in rendered
    assert f"length={len(secret)}" in rendered
    assert match.effective_label == "STRIPE_LIVE_KEY"


@pytest.mark.parametrize(
    ("start", "end", "confidence"),
    [
        (-1, 5, 1.0),
        (5, 3, 1.0),
        (0, 4, -0.1),
        (0, 4, 1.1),
    ],
)
def test_match_rejects_invalid_span_or_confidence(
    start: int,
    end: int,
    confidence: float,
) -> None:
    with pytest.raises(PolicyError):
        Match(
            detector_id="test",
            category=Category.PII,
            severity=Severity.LOW,
            start=start,
            end=end,
            text="abcd",
            confidence=confidence,
        )


def test_finding_and_report_summaries() -> None:
    f1 = Finding(
        detector_id="email",
        category=Category.PII,
        severity=Severity.MEDIUM,
        action=ActionType.PARTIAL,
        start=0,
        end=16,
        replacement="a***@example.com",
        path="user.email",
        fingerprint=fingerprint_value("alice@example.com"),
    )
    f2 = Finding(
        detector_id="aws_access_key",
        category=Category.SECRET,
        severity=Severity.CRITICAL,
        action=ActionType.REDACT,
        start=0,
        end=20,
        replacement="[REDACTED:AWS_ACCESS_KEY]",
        path="env.AWS_ACCESS_KEY_ID",
    )
    report = RedactionReport(findings=(f1, f2), nodes_visited=5)

    assert report.has_findings is True
    assert report.total_findings == 2
    assert report.counts_by_category() == {"pii": 1, "secret": 1}
    assert report.counts_by_severity() == {"medium": 1, "critical": 1}

    serialized = report.to_dict()
    assert serialized["total_findings"] == 2
    assert serialized["nodes_visited"] == 5
    assert len(serialized["findings"]) == 2
    assert "alice@example.com" not in str(serialized)


def test_policy_normalizes_keys_and_validates_bounds() -> None:
    policy = Policy(
        sensitive_keys=frozenset({" API_KEY ", "Password", ""}),
        category_actions=((Category.PII, ActionType.PARTIAL),),
        allowlist_patterns=(re.compile(r"example\.com$"),),
    )

    assert policy.sensitive_keys == frozenset({"api_key", "password"})
    assert policy.action_for(Category.PII) == ActionType.PARTIAL
    assert policy.action_for(Category.SECRET) == ActionType.REDACT
    assert policy.is_allowlisted("noreply@example.com") is True
    assert policy.is_allowlisted("user@corp.io") is False


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_depth": 0},
        {"max_nodes": 0},
        {"max_string_length": 0},
    ],
)
def test_policy_rejects_non_positive_limits(kwargs: dict[str, int]) -> None:
    with pytest.raises(PolicyError):
        Policy(**kwargs)
