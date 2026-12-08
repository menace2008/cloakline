"""Core immutable data models, enums, and protocols for cloakline."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from cloakline.exceptions import PolicyError


class Severity(str, Enum):
    """Severity level assigned to a detected secret or PII finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Category(str, Enum):
    """Logical classification of a detected finding."""

    PII = "pii"
    SECRET = "secret"  # noqa: S105  # nosec B105 - enum category label, not a credential
    KEY_POLICY = "key_policy"
    URL = "url"
    HEADER = "header"
    CUSTOM = "custom"


class ActionType(str, Enum):
    """Supported transformation actions applied to matched values."""

    REDACT = "redact"
    PARTIAL = "partial"
    PSEUDONYM = "pseudonym"
    HASH = "hash"
    CUSTOM = "custom"


DEFAULT_SENSITIVE_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret",
        "secret_key",
        "client_secret",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer",
        "authorization",
        "cookie",
        "set_cookie",
        "session",
        "session_id",
        "ssn",
        "credit_card",
        "card_number",
        "cvv",
        "cvc",
        "pin",
    }
)

DEFAULT_SENSITIVE_QUERY_PARAMS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "signature",
        "sig",
        "auth",
        "authorization",
        "code",
        "session",
        "session_id",
        "x-amz-security-token",
        "x-amz-signature",
        "x-amz-credential",
    }
)

DEFAULT_SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)


def _normalize_key_set(values: frozenset[str] | tuple[str, ...] | set[str]) -> frozenset[str]:
    """Normalize key names to lowercase stripped tokens."""
    return frozenset(item.strip().lower() for item in values if item.strip())


def fingerprint_value(value: str) -> str:
    """Return a short non-reversible SHA-256 prefix for correlation without storing raw data."""
    digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
    return digest[:12]


@dataclass(frozen=True)
class Match:
    """Candidate secret/PII span inside a string prior to masking.

    Note: ``__repr__`` deliberately omits the raw ``text`` to prevent accidental
    secret exposure in logs, tracebacks, or debugger output.
    """

    detector_id: str
    category: Category
    severity: Severity
    start: int
    end: int
    text: str
    confidence: float = 1.0
    label: str = ""
    metadata: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if self.start < 0 or self.end < self.start:
            raise PolicyError(f"Invalid match span [{self.start}, {self.end}).")
        if not 0.0 <= self.confidence <= 1.0:
            raise PolicyError(f"Confidence must be in [0.0, 1.0], got {self.confidence}.")

    @property
    def effective_label(self) -> str:
        """Return explicit label or uppercase detector identifier."""
        return (self.label or self.detector_id).upper()

    def __repr__(self) -> str:
        return (
            f"Match(detector_id={self.detector_id!r}, category={self.category.value!r}, "
            f"severity={self.severity.value!r}, start={self.start}, end={self.end}, "
            f"length={len(self.text)}, confidence={self.confidence:.2f})"
        )


@dataclass(frozen=True)
class Finding:
    """Secret-free audit record describing a detected and handled span."""

    detector_id: str
    category: Category
    severity: Severity
    action: ActionType
    start: int
    end: int
    replacement: str
    path: str = ""
    confidence: float = 1.0
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding into a JSON-safe dictionary."""
        return {
            "detector_id": self.detector_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "action": self.action.value,
            "start": self.start,
            "end": self.end,
            "replacement": self.replacement,
            "path": self.path,
            "confidence": self.confidence,
            "fingerprint": self.fingerprint,
        }


@dataclass(frozen=True)
class RedactionReport:
    """Aggregated summary of all findings from a scrub or inspect pass."""

    findings: tuple[Finding, ...] = ()
    nodes_visited: int = 0
    max_depth_reached: bool = False
    truncated: bool = False
    cycles_detected: int = 0

    @property
    def total_findings(self) -> int:
        """Return total number of recorded findings."""
        return len(self.findings)

    @property
    def has_findings(self) -> bool:
        """Return True if at least one finding was recorded."""
        return bool(self.findings)

    def counts_by_category(self) -> dict[str, int]:
        """Count findings grouped by category value."""
        counts: dict[str, int] = {}
        for finding in self.findings:
            key = finding.category.value
            counts[key] = counts.get(key, 0) + 1
        return counts

    def counts_by_severity(self) -> dict[str, int]:
        """Count findings grouped by severity value."""
        counts: dict[str, int] = {}
        for finding in self.findings:
            key = finding.severity.value
            counts[key] = counts.get(key, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-safe dictionary."""
        return {
            "total_findings": self.total_findings,
            "nodes_visited": self.nodes_visited,
            "max_depth_reached": self.max_depth_reached,
            "truncated": self.truncated,
            "cycles_detected": self.cycles_detected,
            "counts_by_category": self.counts_by_category(),
            "counts_by_severity": self.counts_by_severity(),
            "findings": [finding.to_dict() for finding in self.findings],
        }


@runtime_checkable
class Action(Protocol):
    """Protocol implemented by masking and pseudonymization actions."""

    @property
    def action_type(self) -> ActionType:
        """Return the action category identifier."""

    def apply(self, match: Match) -> str:
        """Transform a matched secret/PII span into its safe replacement string."""


@dataclass(frozen=True)
class Policy:
    """Immutable configuration controlling traversal limits, keys, and actions."""

    sensitive_keys: frozenset[str] = DEFAULT_SENSITIVE_KEYS
    sensitive_query_params: frozenset[str] = DEFAULT_SENSITIVE_QUERY_PARAMS
    sensitive_headers: frozenset[str] = DEFAULT_SENSITIVE_HEADERS
    allowlist_patterns: tuple[re.Pattern[str], ...] = ()
    default_action: ActionType = ActionType.REDACT
    category_actions: tuple[tuple[Category, ActionType], ...] = ()
    max_depth: int = 32
    max_nodes: int = 10_000
    max_string_length: int = 1_000_000
    scrub_urls: bool = True
    scrub_headers: bool = True
    sanitize_control_chars: bool = False
    _category_action_map: Mapping[Category, ActionType] = field(
        init=False,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        if self.max_depth < 1:
            raise PolicyError(f"max_depth must be >= 1, got {self.max_depth}.")
        if self.max_nodes < 1:
            raise PolicyError(f"max_nodes must be >= 1, got {self.max_nodes}.")
        if self.max_string_length < 1:
            raise PolicyError(f"max_string_length must be >= 1, got {self.max_string_length}.")

        object.__setattr__(self, "sensitive_keys", _normalize_key_set(self.sensitive_keys))
        object.__setattr__(
            self,
            "sensitive_query_params",
            _normalize_key_set(self.sensitive_query_params),
        )
        object.__setattr__(self, "sensitive_headers", _normalize_key_set(self.sensitive_headers))
        object.__setattr__(self, "_category_action_map", dict(self.category_actions))

    def action_for(self, category: Category) -> ActionType:
        """Return configured ActionType for ``category``, falling back to ``default_action``."""
        return self._category_action_map.get(category, self.default_action)

    def is_allowlisted(self, text: str) -> bool:
        """Return True if ``text`` matches any configured allowlist pattern."""
        return any(pattern.search(text) is not None for pattern in self.allowlist_patterns)
