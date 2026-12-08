"""Unit tests for cloakline.actions."""

from __future__ import annotations

import pytest

from cloakline.actions import (
    CustomAction,
    HmacPseudonymizer,
    PartialMaskAction,
    RedactAction,
    Sha256HashAction,
)
from cloakline.exceptions import ConfigurationError
from cloakline.types import Category, Match, Severity


def _make_match(
    text: str,
    *,
    detector_id: str = "generic",
    category: Category = Category.SECRET,
    label: str = "",
) -> Match:
    return Match(
        detector_id=detector_id,
        category=category,
        severity=Severity.HIGH,
        start=0,
        end=len(text),
        text=text,
        label=label,
    )


def test_redact_action() -> None:
    action = RedactAction()
    assert action.apply(_make_match("alice@example.com", label="EMAIL")) == "[REDACTED:EMAIL]"
    custom = RedactAction(template="<MASKED:{label}>")
    assert custom.apply(_make_match("secret", label="API_KEY")) == "<MASKED:API_KEY>"
    with pytest.raises(ConfigurationError):
        RedactAction(template="INVALID")


def test_partial_mask_action() -> None:
    action = PartialMaskAction()
    assert (
        action.apply(
            _make_match(
                "alice@example.com",
                detector_id="email",
                category=Category.PII,
                label="EMAIL",
            )
        )
        == "a***@example.com"
    )
    assert (
        action.apply(
            _make_match("ab@example.com", detector_id="email", category=Category.PII, label="EMAIL")
        )
        == "***@example.com"
    )
    assert (
        action.apply(
            _make_match(
                "4111-1111-1111-4242",
                detector_id="credit_card",
                category=Category.PII,
                label="CREDIT_CARD",
            )
        )
        == "****-****-****-4242"
    )
    # Short secrets must be masked in full without leaking characters
    assert action.apply(_make_match("abc123")) == "******"

    masked_token = action.apply(_make_match("sk_live_abcdefghijklmnop"))
    assert masked_token.startswith("sk")
    assert masked_token.endswith("mnop")
    assert "*" in masked_token

    with pytest.raises(ConfigurationError):
        PartialMaskAction(mask_char="**")
    with pytest.raises(ConfigurationError):
        PartialMaskAction(prefix_chars=-1)


def test_hmac_pseudonymizer() -> None:
    key = b"0123456789abcdef0123456789abcdef"
    pseudo_a = HmacPseudonymizer(key=key)
    pseudo_b = HmacPseudonymizer(key=key)
    pseudo_other = HmacPseudonymizer(key="different-secret-key-0123456789")

    m = _make_match("alice@example.com", detector_id="email", category=Category.PII, label="EMAIL")
    tag_a = pseudo_a.apply(m)
    tag_b = pseudo_b.apply(m)
    tag_other = pseudo_other.apply(m)

    assert tag_a.startswith("[EMAIL:hmac_")
    assert tag_a == tag_b
    assert tag_a != tag_other

    ephemeral_pseudo = HmacPseudonymizer(ephemeral=True)
    assert ephemeral_pseudo.apply(m).startswith("[EMAIL:hmac_")

    with pytest.raises(ConfigurationError):
        HmacPseudonymizer()
    with pytest.raises(ConfigurationError):
        HmacPseudonymizer(key=b"too-short")
    with pytest.raises(ConfigurationError):
        HmacPseudonymizer(key=key, digest_length=4)


def test_sha256_hash_and_custom_actions() -> None:
    hasher = Sha256HashAction(digest_length=8)
    tag = hasher.apply(_make_match("test-secret-value"))
    assert tag.startswith("[SHA256:")
    assert len(tag) == len("[SHA256:12345678]")

    custom = CustomAction(lambda m: f"<{m.effective_label}:{len(m.text)}>")
    assert custom.apply(_make_match("secret123", label="TOKEN")) == "<TOKEN:9>"

    bad_custom = CustomAction(lambda _m: 123)  # type: ignore[arg-type, return-value]
    with pytest.raises(ConfigurationError):
        bad_custom.apply(_make_match("x"))
    with pytest.raises(ConfigurationError):
        CustomAction("not-callable")  # type: ignore[arg-type]
    with pytest.raises(ConfigurationError):
        Sha256HashAction(digest_length=100)
