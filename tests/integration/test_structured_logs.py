"""Integration tests for duck-typed structlog and loguru adapters."""

from __future__ import annotations

from cloakline import Cloakline
from cloakline.adapters import make_loguru_patcher, make_structlog_processor


def test_structlog_processor_scrubs_without_mutating_input() -> None:
    processor = make_structlog_processor(Cloakline())
    original = {
        "event": "user_login",
        "email": "alice@example.com",
        "password": "my-secret-password",
    }
    processed = processor(None, "info", original)

    assert original["email"] == "alice@example.com"
    assert processed["email"] == "[REDACTED:EMAIL]"
    assert processed["password"] == "[REDACTED:PASSWORD]"


def test_loguru_patcher_scrubs_message_and_extra() -> None:
    patcher = make_loguru_patcher(Cloakline())
    record = {
        "message": "Token ghp_" + "A" * 36 + " leaked",
        "extra": {
            "user_email": "alice@example.com",
            "api_key": "secret-123",
        },
    }
    patcher(record)

    assert "ghp_" not in str(record["message"])
    assert "[REDACTED:GITHUB_TOKEN]" in str(record["message"])
    assert record["extra"]["user_email"] == "[REDACTED:EMAIL]"
    assert record["extra"]["api_key"] == "[REDACTED:API_KEY]"
