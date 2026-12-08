"""Main Cloakline redaction and pseudonymization facade."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from cloakline.actions import build_default_actions
from cloakline.detectors.base import Detector
from cloakline.detectors.registry import get_profile_detectors
from cloakline.types import Action, ActionType, Policy, RedactionReport
from cloakline.walker import StructuredWalker


class Cloakline:
    """High-level entry point for structured secret/PII inspection and scrubbing."""

    def __init__(
        self,
        *,
        profile: str = "default",
        detectors: Sequence[Detector] | None = None,
        policy: Policy | None = None,
        actions: Mapping[ActionType, Action] | None = None,
        hmac_key: bytes | str | None = None,
    ) -> None:
        self._policy = policy if policy is not None else Policy()
        self._detectors = (
            tuple(detectors) if detectors is not None else get_profile_detectors(profile)
        )
        resolved_actions = build_default_actions(hmac_key=hmac_key)
        if actions is not None:
            resolved_actions.update(actions)
        self._actions = resolved_actions
        self._walker = StructuredWalker(
            detectors=self._detectors,
            policy=self._policy,
            actions=self._actions,
        )

    @property
    def policy(self) -> Policy:
        """Return the active redaction policy."""
        return self._policy

    @property
    def detectors(self) -> tuple[Detector, ...]:
        """Return the active tuple of detectors."""
        return self._detectors

    def scrub_with_report(self, data: Any) -> tuple[Any, RedactionReport]:
        """Scrub ``data`` and return ``(sanitized_data, RedactionReport)``."""
        return self._walker.walk(data)

    def scrub(self, data: Any) -> Any:
        """Scrub ``data`` and return only the sanitized structure."""
        sanitized, _ = self._walker.walk(data)
        return sanitized

    def scrub_text(self, text: str) -> str:
        """Scrub a plain string value and return the sanitized string."""
        sanitized, _ = self._walker.walk(text)
        return str(sanitized)

    def inspect(self, data: Any) -> RedactionReport:
        """Inspect ``data`` and return a secret-free ``RedactionReport``."""
        _, report = self._walker.walk(data)
        return report


Redactor = Cloakline
