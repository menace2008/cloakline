"""Adversarial ReDoS timing regression tests for all built-in detectors."""

from __future__ import annotations

import time

from cloakline.detectors import get_profile_detectors

_ADVERSARIAL_INPUTS: tuple[str, ...] = (
    "a" * 50_000,
    "a." * 25_000 + "!",
    "user@" + "sub." * 12_000 + "invalid!",
    "1234-" * 10_000,
    "0:" * 25_000 + "zz",
    "AKIA" + "A" * 50_000,
    "Bearer " + "x" * 50_000,
    "eyJ" + "a" * 25_000 + ".eyJ" + "b" * 25_000,
    "-----BEGIN RSA PRIVATE KEY-----\n" + "ABCD" * 12_500,
    "DE89 " + "AB12 " * 10_000,
)


def test_all_strict_detectors_are_redos_safe() -> None:
    detectors = get_profile_detectors("strict")
    for detector in detectors:
        for payload in _ADVERSARIAL_INPUTS:
            start = time.perf_counter()
            detector.detect(payload)
            elapsed = time.perf_counter() - start
            assert elapsed < 0.5, (
                f"Detector {detector.detector_id!r} took {elapsed:.3f}s on adversarial input"
            )
