"""Quickstart example demonstrating cloakline with stdlib logging."""

from __future__ import annotations

import logging
import sys

from cloakline import ActionType, Category, Cloakline, Policy
from cloakline.adapters import CloaklineFilter, SanitizingFormatter


def main() -> None:
    """Configure a logger with CloaklineFilter and SanitizingFormatter."""
    policy = Policy(
        category_actions=((Category.PII, ActionType.PARTIAL),),
        sanitize_control_chars=True,
    )
    redactor = Cloakline(profile="default", policy=policy)

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        SanitizingFormatter(
            "%(levelname)s %(name)s: %(message)s",
            cloakline=redactor,
        )
    )
    handler.addFilter(CloaklineFilter(redactor))

    logger = logging.getLogger("cloakline.example")
    logger.setLevel(logging.INFO)
    logger.handlers = [handler]
    logger.propagate = False

    logger.info(
        "Auth attempt for %s using key %s",
        "alice@example.com",
        "AKIAIOSFODNN7EXAMPLE",
    )


if __name__ == "__main__":
    main()
