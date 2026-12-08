"""Custom exception hierarchy for cloakline."""

from __future__ import annotations


class CloaklineError(Exception):
    """Base exception for all cloakline errors."""


class ConfigurationError(CloaklineError):
    """Raised when cloakline components are configured with invalid arguments."""


class PolicyError(CloaklineError):
    """Raised when a redaction policy or rule definition is invalid."""


class DetectionError(CloaklineError):
    """Raised when a detector encounters an unrecoverable runtime failure."""
