"""Detector protocol, ReDoS-bounded RegexDetector base, and span overlap resolution."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from cloakline.exceptions import ConfigurationError
from cloakline.types import Category, Match, Severity

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@runtime_checkable
class Detector(Protocol):
    """Protocol implemented by all secret and PII detectors."""

    @property
    def detector_id(self) -> str:
        """Unique stable identifier for this detector."""

    @property
    def category(self) -> Category:
        """Category assigned to findings produced by this detector."""

    @property
    def severity(self) -> Severity:
        """Default severity assigned to matches from this detector."""

    def detect(self, text: str) -> list[Match]:
        """Scan ``text`` and return all candidate matches."""


@dataclass(frozen=True)
class RegexDetector:
    """ReDoS-conscious regex detector with optional validator and context gating."""

    detector_id: str
    category: Category
    severity: Severity
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None
    confidence: float = 0.95
    label: str = ""
    group: int = 0
    context_keywords: tuple[str, ...] = ()
    context_window: int = 48
    require_context: bool = False
    max_text_length: int = 1_000_000

    def __post_init__(self) -> None:
        if not self.detector_id.strip():
            raise ConfigurationError("detector_id must be a non-empty string.")
        if self.group < 0 or self.group > self.pattern.groups:
            raise ConfigurationError(
                f"Capture group {self.group} out of range for detector {self.detector_id!r}."
            )
        if self.require_context and not self.context_keywords:
            raise ConfigurationError(
                f"Detector {self.detector_id!r} requires context_keywords "
                "when require_context=True."
            )

    def _has_context(self, text: str, start: int) -> bool:
        if not self.context_keywords:
            return True
        window_start = max(0, start - self.context_window)
        prefix = text[window_start:start].lower()
        return any(keyword in prefix for keyword in self.context_keywords)

    def detect(self, text: str) -> list[Match]:
        """Return validated matches within ``text`` (capped at ``max_text_length``)."""
        if not text:
            return []
        target = text[: self.max_text_length] if len(text) > self.max_text_length else text
        matches: list[Match] = []
        for regex_match in self.pattern.finditer(target):
            start, end = regex_match.span(self.group)
            if start < 0 or end <= start:
                continue
            value = regex_match.group(self.group)
            if self.require_context and not self._has_context(target, start):
                continue
            if self.validator is not None and not self.validator(value):
                continue
            confidence = self.confidence
            has_optional_ctx = (
                not self.require_context
                and self.context_keywords
                and self._has_context(target, start)
            )
            if has_optional_ctx:
                confidence = min(1.0, confidence + 0.05)
            matches.append(
                Match(
                    detector_id=self.detector_id,
                    category=self.category,
                    severity=self.severity,
                    start=start,
                    end=end,
                    text=value,
                    confidence=confidence,
                    label=self.label,
                )
            )
        return matches


def resolve_overlaps(matches: Sequence[Match]) -> list[Match]:
    """Resolve overlapping candidate spans deterministically.

    Higher severity, higher confidence, and longer spans take precedence.
    Accepted non-overlapping matches are returned ordered by ``(start, end)``.
    """
    if len(matches) <= 1:
        return list(matches)

    prioritized = sorted(
        matches,
        key=lambda m: (
            -_SEVERITY_RANK[m.severity],
            -m.confidence,
            -(m.end - m.start),
            m.start,
            m.detector_id,
        ),
    )

    accepted: list[Match] = []
    for candidate in prioritized:
        overlaps = any(
            candidate.start < existing.end and existing.start < candidate.end
            for existing in accepted
        )
        if not overlaps:
            accepted.append(candidate)

    accepted.sort(key=lambda m: (m.start, m.end, m.detector_id))
    return accepted
