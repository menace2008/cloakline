"""Detection engine modules, built-in detectors, and preset profiles."""

from __future__ import annotations

from cloakline.detectors.base import Detector, RegexDetector, resolve_overlaps
from cloakline.detectors.pii import IPv6Detector, build_pii_detectors
from cloakline.detectors.registry import (
    VALID_PROFILES,
    DetectorRegistry,
    build_default_registry,
    get_profile_detectors,
)
from cloakline.detectors.secrets import PemPrivateKeyDetector, build_secret_detectors

__all__ = [
    "VALID_PROFILES",
    "Detector",
    "DetectorRegistry",
    "IPv6Detector",
    "PemPrivateKeyDetector",
    "RegexDetector",
    "build_default_registry",
    "build_pii_detectors",
    "build_secret_detectors",
    "get_profile_detectors",
    "resolve_overlaps",
]
