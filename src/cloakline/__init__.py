"""cloakline: Zero-dependency secret & PII redaction and pseudonymization."""

from __future__ import annotations

from cloakline.actions import (
    CustomAction,
    HmacPseudonymizer,
    PartialMaskAction,
    RedactAction,
    Sha256HashAction,
)
from cloakline.detectors import (
    VALID_PROFILES,
    Detector,
    DetectorRegistry,
    RegexDetector,
    build_default_registry,
    get_profile_detectors,
)
from cloakline.engine import Cloakline, Redactor
from cloakline.exceptions import (
    CloaklineError,
    ConfigurationError,
    DetectionError,
    PolicyError,
)
from cloakline.types import (
    DEFAULT_SENSITIVE_HEADERS,
    DEFAULT_SENSITIVE_KEYS,
    DEFAULT_SENSITIVE_QUERY_PARAMS,
    Action,
    ActionType,
    Category,
    Finding,
    Match,
    Policy,
    RedactionReport,
    Severity,
)
from cloakline.walker import StructuredWalker

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_SENSITIVE_HEADERS",
    "DEFAULT_SENSITIVE_KEYS",
    "DEFAULT_SENSITIVE_QUERY_PARAMS",
    "VALID_PROFILES",
    "Action",
    "ActionType",
    "Category",
    "Cloakline",
    "CloaklineError",
    "ConfigurationError",
    "CustomAction",
    "DetectionError",
    "Detector",
    "DetectorRegistry",
    "Finding",
    "HmacPseudonymizer",
    "Match",
    "PartialMaskAction",
    "Policy",
    "PolicyError",
    "RedactAction",
    "RedactionReport",
    "Redactor",
    "RegexDetector",
    "Severity",
    "Sha256HashAction",
    "StructuredWalker",
    "__version__",
    "build_default_registry",
    "get_profile_detectors",
]
