"""Zero-dependency adapters for logging, structured logs, and ASGI/WSGI."""

from __future__ import annotations

from cloakline.adapters.logging_adapter import CloaklineFilter, SanitizingFormatter
from cloakline.adapters.structured_logs import (
    StructlogProcessor,
    make_loguru_patcher,
    make_structlog_processor,
)
from cloakline.adapters.web import (
    CloaklineASGIMiddleware,
    CloaklineWSGIMiddleware,
    sanitize_asgi_scope,
    sanitize_wsgi_environ,
    scrub_asgi_headers,
    scrub_http_body,
)

__all__ = [
    "CloaklineASGIMiddleware",
    "CloaklineFilter",
    "CloaklineWSGIMiddleware",
    "SanitizingFormatter",
    "StructlogProcessor",
    "make_loguru_patcher",
    "make_structlog_processor",
    "sanitize_asgi_scope",
    "sanitize_wsgi_environ",
    "scrub_asgi_headers",
    "scrub_http_body",
]
