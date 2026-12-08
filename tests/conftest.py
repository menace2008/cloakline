"""Shared pytest fixtures for cloakline test suite."""

from __future__ import annotations

import pytest

from cloakline.types import Policy


@pytest.fixture
def default_policy() -> Policy:
    """Return a fresh default Policy instance."""
    return Policy()
