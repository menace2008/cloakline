"""Unit tests for the main Cloakline / Redactor engine facade."""

from __future__ import annotations

import re

import pytest

from cloakline import (
    ActionType,
    Category,
    Cloakline,
    CustomAction,
    Policy,
    Redactor,
)
from cloakline.exceptions import ConfigurationError


def test_cloakline_scrub_inspect_and_secret_free_reports() -> None:
    secret_stripe = "sk_live_" + "AbCdEf123456" * 2
    client = Cloakline()
    assert Redactor is Cloakline

    payload = {
        "user": "alice@example.com",
        "stripe_secret": secret_stripe,
    }
    report = client.inspect(payload)
    assert report.total_findings == 2
    serialized = str(report.to_dict())
    assert "alice@example.com" not in serialized
    assert secret_stripe not in serialized

    scrubbed, scrub_report = client.scrub_with_report(payload)
    assert scrubbed["user"] == "[REDACTED:EMAIL]"
    assert scrubbed["stripe_secret"] == "[REDACTED:STRIPE_KEY]"
    assert scrub_report.total_findings == 2
    assert client.scrub_text("Email bob@example.com") == "Email [REDACTED:EMAIL]"


def test_cloakline_category_actions_pseudonymization_and_allowlists() -> None:
    hmac_key = b"super-strong-hmac-key-for-tests-123"
    policy = Policy(
        category_actions=(
            (Category.PII, ActionType.PSEUDONYM),
            (Category.SECRET, ActionType.HASH),
            (Category.CUSTOM, ActionType.CUSTOM),
        ),
        allowlist_patterns=(re.compile(r"@safe\.example\.com$"),),
    )
    client = Cloakline(
        profile="default",
        policy=policy,
        hmac_key=hmac_key,
        actions={ActionType.CUSTOM: CustomAction(lambda m: f"[CUSTOM:{m.effective_label}]")},
    )

    msg = "User alice@corp.io and noreply@safe.example.com used AKIAIOSFODNN7EXAMPLE"
    out1 = client.scrub_text(msg)
    out2 = client.scrub_text("Different log with alice@corp.io")

    assert "noreply@safe.example.com" in out1
    assert "alice@corp.io" not in out1
    assert "[EMAIL:hmac_" in out1
    assert "[SHA256:" in out1

    # Extract pseudonym token and verify deterministic correlation across messages
    token_1 = next(part for part in out1.split() if part.startswith("[EMAIL:hmac_"))
    token_2 = next(part for part in out2.split() if part.startswith("[EMAIL:hmac_"))
    assert token_1 == token_2


def test_cloakline_requires_hmac_key_when_pseudonym_configured() -> None:
    policy = Policy(default_action=ActionType.PSEUDONYM)
    with pytest.raises(ConfigurationError):
        Cloakline(policy=policy)
