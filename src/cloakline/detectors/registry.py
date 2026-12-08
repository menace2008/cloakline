"""Built-in detector registry and preset detection profiles."""

from __future__ import annotations

from collections.abc import Iterable

from cloakline.detectors.base import Detector
from cloakline.detectors.pii import build_pii_detectors
from cloakline.detectors.secrets import build_secret_detectors
from cloakline.exceptions import PolicyError

_DEFAULT_EXCLUDED: frozenset[str] = frozenset({"ipv4", "ipv6", "high_entropy_secret"})
_AI_EXCLUDED: frozenset[str] = frozenset({"high_entropy_secret"})
_PCI_IDS: frozenset[str] = frozenset(
    {
        "credit_card",
        "iban",
        "pan",
        "aws_access_key",
        "aws_secret_key",
        "stripe_key",
        "stripe_publishable_key",
        "pem_private_key",
        "jwt",
        "bearer_token",
    }
)

VALID_PROFILES: frozenset[str] = frozenset({"default", "strict", "ai", "pci"})


class DetectorRegistry:
    """Registry managing built-in and custom detectors."""

    def __init__(self, detectors: Iterable[Detector] = ()) -> None:
        self._detectors: dict[str, Detector] = {}
        for detector in detectors:
            self.register(detector)

    def register(self, detector: Detector, *, overwrite: bool = False) -> None:
        """Register a detector instance under its ``detector_id``."""
        if not overwrite and detector.detector_id in self._detectors:
            raise PolicyError(f"Detector {detector.detector_id!r} is already registered.")
        self._detectors[detector.detector_id] = detector

    def get(self, detector_id: str) -> Detector:
        """Retrieve a detector by ``detector_id`` or raise ``PolicyError``."""
        try:
            return self._detectors[detector_id]
        except KeyError as exc:
            raise PolicyError(f"Unknown detector: {detector_id!r}.") from exc

    def list_ids(self) -> tuple[str, ...]:
        """Return registered detector identifiers in registration order."""
        return tuple(self._detectors.keys())

    def all(self) -> tuple[Detector, ...]:
        """Return all registered detectors."""
        return tuple(self._detectors.values())

    def profile(self, name: str) -> tuple[Detector, ...]:
        """Return detectors belonging to a named preset profile."""
        normalized = name.strip().lower()
        if normalized not in VALID_PROFILES:
            available = ", ".join(sorted(VALID_PROFILES))
            raise PolicyError(f"Unknown profile {name!r}. Valid profiles: {available}.")

        if normalized == "strict":
            return self.all()
        if normalized == "default":
            return tuple(
                d for d in self._detectors.values() if d.detector_id not in _DEFAULT_EXCLUDED
            )
        if normalized == "ai":
            return tuple(d for d in self._detectors.values() if d.detector_id not in _AI_EXCLUDED)
        return tuple(d for d in self._detectors.values() if d.detector_id in _PCI_IDS)


def build_default_registry() -> DetectorRegistry:
    """Build a DetectorRegistry pre-populated with all built-in PII and secret detectors."""
    registry = DetectorRegistry()
    for detector in (*build_secret_detectors(), *build_pii_detectors()):
        registry.register(detector)
    return registry


def get_profile_detectors(profile: str = "default") -> tuple[Detector, ...]:
    """Convenience helper returning detectors for a preset profile name."""
    return build_default_registry().profile(profile)
