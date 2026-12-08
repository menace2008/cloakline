"""Integration tests for stdlib logging Filter and SanitizingFormatter."""

from __future__ import annotations

import io
import logging

from cloakline import Cloakline
from cloakline.adapters import CloaklineFilter, SanitizingFormatter


def test_logging_filter_and_formatter_scrub_args_extras_and_exceptions() -> None:
    stream = io.StringIO()
    client = Cloakline()
    handler = logging.StreamHandler(stream)
    handler.addFilter(CloaklineFilter(client))
    handler.setFormatter(
        SanitizingFormatter(
            "%(levelname)s %(message)s user=%(user_email)s",
            cloakline=client,
        )
    )

    logger = logging.getLogger("cloakline.test.logging")
    logger.setLevel(logging.INFO)
    logger.handlers = [handler]
    logger.propagate = False

    try:
        raise ValueError("Database failed for token AKIAIOSFODNN7EXAMPLE")
    except ValueError:
        logger.exception(
            "Request failed for %s",
            "alice@example.com",
            extra={"user_email": "bob@example.com"},
        )

    output = stream.getvalue()
    assert "alice@example.com" not in output
    assert "bob@example.com" not in output
    assert "AKIAIOSFODNN7EXAMPLE" not in output
    assert "[REDACTED:EMAIL]" in output
    assert "[REDACTED:AWS_ACCESS_KEY]" in output
