"""Masking, hashing, and keyed HMAC pseudonymization actions for cloakline."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable

from cloakline.exceptions import ConfigurationError
from cloakline.types import Action, ActionType, Match


class RedactAction:
    """Replace matched spans with a structured placeholder tag."""

    action_type: ActionType = ActionType.REDACT

    def __init__(self, template: str = "[REDACTED:{label}]") -> None:
        if "{label}" not in template:
            raise ConfigurationError("RedactAction template must include '{label}'.")
        self._template = template

    def apply(self, match: Match) -> str:
        """Return a placeholder containing the match label."""
        return self._template.format(label=match.effective_label)


class PartialMaskAction:
    """Mask most characters while preserving limited non-sensitive structure."""

    action_type: ActionType = ActionType.PARTIAL

    def __init__(
        self,
        *,
        mask_char: str = "*",
        prefix_chars: int = 2,
        suffix_chars: int = 4,
    ) -> None:
        if len(mask_char) != 1:
            raise ConfigurationError("mask_char must be a single character.")
        if prefix_chars < 0 or suffix_chars < 0:
            raise ConfigurationError("prefix_chars and suffix_chars must be non-negative.")
        self._mask_char = mask_char
        self._prefix_chars = prefix_chars
        self._suffix_chars = suffix_chars

    def _mask_email(self, value: str) -> str:
        local, _, domain = value.partition("@")
        if not domain:
            return self._mask_generic(value)
        if len(local) <= 2:
            return f"{self._mask_char * max(3, len(local))}@{domain}"
        return f"{local[0]}{self._mask_char * 3}@{domain}"

    def _mask_credit_card(self, value: str) -> str:
        digits = [ch for ch in value if ch.isdigit()]
        if len(digits) <= 4:
            return self._mask_char * len(value)
        remaining_to_mask = len(digits) - 4
        out: list[str] = []
        masked_count = 0
        for ch in value:
            if ch.isdigit() and masked_count < remaining_to_mask:
                out.append(self._mask_char)
                masked_count += 1
            else:
                out.append(ch)
        return "".join(out)

    def _mask_generic(self, value: str) -> str:
        length = len(value)
        if length <= 6:
            return self._mask_char * length

        # Keep visible characters strictly below 40% of total length.
        max_visible = max(1, (length * 2) // 5)
        prefix = min(self._prefix_chars, max_visible)
        suffix = min(self._suffix_chars, max(0, max_visible - prefix))
        if prefix + suffix == 0:
            return self._mask_char * length
        masked_len = max(3, length - prefix - suffix)
        suffix_part = value[length - suffix :] if suffix > 0 else ""
        return f"{value[:prefix]}{self._mask_char * masked_len}{suffix_part}"

    def apply(self, match: Match) -> str:
        """Apply format-aware partial masking to ``match.text``."""
        text = match.text
        label = match.effective_label
        if label == "EMAIL" or match.detector_id == "email":
            return self._mask_email(text)
        if label == "CREDIT_CARD" or match.detector_id == "credit_card":
            return self._mask_credit_card(text)
        return self._mask_generic(text)


class HmacPseudonymizer:
    """Deterministic keyed HMAC-SHA256 pseudonymization for correlation across logs."""

    action_type: ActionType = ActionType.PSEUDONYM
    _MIN_KEY_BYTES: int = 16

    def __init__(
        self,
        key: bytes | str | None = None,
        *,
        ephemeral: bool = False,
        digest_length: int = 8,
        include_label_in_hmac: bool = True,
    ) -> None:
        if digest_length < 8 or digest_length > 64:
            raise ConfigurationError("digest_length must be between 8 and 64 hex characters.")

        if key is None:
            if not ephemeral:
                raise ConfigurationError(
                    "HmacPseudonymizer requires an explicit key (>= 16 bytes) or ephemeral=True."
                )
            key_bytes = secrets.token_bytes(32)
        else:
            key_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
            if len(key_bytes) < self._MIN_KEY_BYTES:
                raise ConfigurationError(
                    f"HMAC key must be at least {self._MIN_KEY_BYTES} bytes long."
                )

        self._key = key_bytes
        self._digest_length = digest_length
        self._include_label_in_hmac = include_label_in_hmac

    def apply(self, match: Match) -> str:
        """Return a deterministic keyed pseudonym tag for ``match``."""
        label = match.effective_label
        payload = f"{label}:{match.text}" if self._include_label_in_hmac else match.text
        digest = hmac.new(self._key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"[{label}:hmac_{digest[: self._digest_length]}]"


class Sha256HashAction:
    """Replace matched spans with a truncated SHA-256 digest tag."""

    action_type: ActionType = ActionType.HASH

    def __init__(self, *, digest_length: int = 8) -> None:
        if digest_length < 8 or digest_length > 64:
            raise ConfigurationError("digest_length must be between 8 and 64 hex characters.")
        self._digest_length = digest_length

    def apply(self, match: Match) -> str:
        """Return a non-keyed truncated SHA-256 tag."""
        digest = hashlib.sha256(match.text.encode("utf-8", errors="replace")).hexdigest()
        return f"[SHA256:{digest[: self._digest_length]}]"


class CustomAction:
    """Delegate masking to a user-provided callable ``(Match) -> str``."""

    action_type: ActionType = ActionType.CUSTOM

    def __init__(self, func: Callable[[Match], str]) -> None:
        if not callable(func):
            raise ConfigurationError("CustomAction requires a callable accepting a Match.")
        self._func = func

    def apply(self, match: Match) -> str:
        """Invoke the user-supplied masking function."""
        result = self._func(match)
        if not isinstance(result, str):
            raise ConfigurationError(
                f"CustomAction callable must return str, got {type(result).__name__}."
            )
        return result


def build_default_actions(hmac_key: bytes | str | None = None) -> dict[ActionType, Action]:
    """Create the default action registry, adding PSEUDONYM when ``hmac_key`` is given."""
    actions: dict[ActionType, Action] = {
        ActionType.REDACT: RedactAction(),
        ActionType.PARTIAL: PartialMaskAction(),
        ActionType.HASH: Sha256HashAction(),
    }
    if hmac_key is not None:
        actions[ActionType.PSEUDONYM] = HmacPseudonymizer(key=hmac_key)
    return actions
